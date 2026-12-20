import AppKit
import Darwin
import SQLite3
import CodeIslandCore

/// Process-side half of host-harness support (#321): reads the agent's
/// ancestry, verifies the harness server, and performs the jump. The matching
/// rules themselves live in `HostHarnessResolver` (CodeIslandCore) so they
/// stay pure and tested.
enum HostHarnessSupport {
    /// Outcome of one ancestry probe. `conclusive` is false when the walk
    /// could not even read the starting process (it exited before we looked);
    /// only conclusive results are worth caching.
    struct ProbeResult: Sendable {
        let harness: HostHarness?
        let conclusive: Bool
    }

    private static let environmentKeys: Set<String> = ["T3CODE_HOME"]

    struct T3ThreadTarget: Sendable, Equatable {
        let environmentId: String
        let threadId: String
        let isSubagent: Bool
        let runtimeMode: String?
    }

    /// Walk `cliPid`'s ancestry and resolve the hosting harness, if any.
    /// Blocking (sysctl + a small file read) — call off the main actor.
    /// When the session identity is supplied, T3's thread mapping is resolved
    /// in the same pass so callers can tell a main thread from a subagent one.
    nonisolated static func probe(
        cliPid: pid_t,
        sessionId: String? = nil,
        source: String? = nil,
        providerSessionId: String? = nil
    ) -> ProbeResult {
        let ancestry = collectAncestry(from: cliPid)
        guard !ancestry.isEmpty else { return ProbeResult(harness: nil, conclusive: false) }
        guard var harness = HostHarnessResolver.detect(
            ancestry: ancestry,
            homeDirectory: NSHomeDirectory()
        ) else {
            return ProbeResult(harness: nil, conclusive: true)
        }
        if case .browser = harness.surface {
            verifyBrowserOrigin(&harness)
        }
        if harness.kind == .t3Code,
           let target = t3ThreadTarget(
               harness: harness,
               sessionId: sessionId,
               source: source,
               providerSessionId: providerSessionId
           ) {
            harness.t3EnvironmentId = target.environmentId
            harness.t3ThreadId = target.threadId
            harness.t3ThreadIsSubagent = target.isSubagent
            harness.t3RuntimeMode = target.runtimeMode
        }
        return ProbeResult(harness: harness, conclusive: true)
    }

    // MARK: - Ancestry

    private nonisolated static func collectAncestry(from pid: pid_t) -> [ProcessAncestor] {
        var result: [ProcessAncestor] = []
        var current = pid
        var visited = Set<pid_t>()
        while current > 1, !visited.contains(current), result.count < HostHarnessResolver.maxAncestryDepth {
            visited.insert(current)
            guard let parent = parentPID(of: current) else { break }
            let path = executablePath(for: current)
            let parsed = procArgs(for: current)
            result.append(ProcessAncestor(
                pid: current,
                executablePath: path,
                arguments: parsed?.arguments ?? [],
                environment: parsed?.environment ?? [:],
                bundleIdentifier: path.flatMap(bundleIdentifier(forExecutable:))
            ))
            current = parent
        }
        return result
    }

    private nonisolated static func parentPID(of pid: pid_t) -> pid_t? {
        var info = proc_bsdinfo()
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard ret > 0 else { return nil }
        return pid_t(info.pbi_ppid)
    }

    private nonisolated static func executablePath(for pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    private nonisolated static func procArgs(for pid: pid_t) -> (arguments: [String], environment: [String: String])? {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0 else { return nil }
        return ProcArgsParser.parse(Array(buffer.prefix(size)), environmentKeys: environmentKeys)
    }

    private nonisolated static func bundleIdentifier(forExecutable path: String) -> String? {
        guard let appPath = HostHarnessResolver.outermostAppBundlePath(forExecutable: path) else { return nil }
        return Bundle(path: appPath)?.bundleIdentifier
    }

    // MARK: - T3 browser server

    /// Pin the browser origin to the state directory whose runtime file was
    /// written by this very server process. Without a match the harness stays
    /// un-jumpable (hidden affordance) instead of guessing a port.
    private nonisolated static func verifyBrowserOrigin(_ harness: inout HostHarness) {
        for directory in harness.stateDirectories {
            let path = (directory as NSString).appendingPathComponent("server-runtime.json")
            guard let data = FileManager.default.contents(atPath: path),
                  let origin = HostHarnessResolver.t3BrowserOrigin(runtimeJSON: data, expectedPid: harness.serverPid) else {
                continue
            }
            harness.browserOrigin = origin
            harness.stateDirectories = [directory]
            return
        }
    }

    /// Thread URL when T3's state maps this agent session to a thread, else
    /// T3's root (its thread list). The mapping is read at click time — the
    /// harness records it lazily — from T3's state database; a schema change
    /// there degrades to the root URL, never to a wrong thread.
    nonisolated static func t3BrowserURL(
        harness: HostHarness,
        sessionId: String?,
        session: SessionSnapshot
    ) -> URL? {
        guard let origin = harness.browserOrigin else { return nil }
        let target = t3ThreadTarget(
            harness: harness,
            sessionId: sessionId,
            source: session.source,
            providerSessionId: session.providerSessionId
        )
        return HostHarnessResolver.t3BrowserURL(
            origin: origin,
            environmentId: target?.environmentId,
            threadId: target?.threadId
        )
    }

    /// Deep link for a T3 Code desktop thread, or nil when the mapping is
    /// unknown (then the caller just brings the app forward).
    nonisolated static func t3DesktopURL(
        harness: HostHarness,
        sessionId: String?,
        session: SessionSnapshot
    ) -> URL? {
        guard let target = t3ThreadTarget(
            harness: harness,
            sessionId: sessionId,
            source: session.source,
            providerSessionId: session.providerSessionId
        ) else { return nil }
        return HostHarnessResolver.t3DesktopURL(
            environmentId: target.environmentId,
            threadId: target.threadId
        )
    }

    /// Resolve the T3 state directory that has both an environment id and a
    /// thread row for this agent session. Checks the current `statev2.sqlite`
    /// schema (`orchestration_v2_projection_provider_threads`) before the
    /// legacy `state.sqlite` layout.
    nonisolated static func t3ThreadTarget(
        harness: HostHarness,
        sessionId: String?,
        source: String?,
        providerSessionId: String?
    ) -> T3ThreadTarget? {
        guard let sessionId else { return nil }
        let candidates = HostHarnessResolver.providerSessionIdCandidates(
            sessionId: sessionId,
            source: source ?? "",
            providerSessionId: providerSessionId
        )
        guard !candidates.isEmpty else { return nil }
        for directory in harness.stateDirectories {
            guard let environmentId = trimmedFileContents(
                (directory as NSString).appendingPathComponent("environment-id")
            ) else { continue }
            for databaseName in ["statev2.sqlite", "state.sqlite"] {
                let databasePath = (directory as NSString).appendingPathComponent(databaseName)
                guard let match = lookupT3Thread(databasePath: databasePath, providerSessionIds: candidates) else {
                    continue
                }
                return T3ThreadTarget(
                    environmentId: environmentId,
                    threadId: match.threadId,
                    isSubagent: match.isSubagent,
                    runtimeMode: match.runtimeMode
                )
            }
        }
        return nil
    }

    private nonisolated static func trimmedFileContents(_ path: String) -> String? {
        guard let raw = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? nil : value
    }

    private nonisolated static func lookupT3Thread(
        databasePath: String,
        providerSessionIds: [String]
    ) -> (threadId: String, isSubagent: Bool, runtimeMode: String?)? {
        guard !providerSessionIds.isEmpty, FileManager.default.fileExists(atPath: databasePath) else { return nil }
        var db: OpaquePointer?
        guard sqlite3_open_v2(databasePath, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, nil) == SQLITE_OK,
              let db else {
            if let db { sqlite3_close_v2(db) }
            return nil
        }
        defer { sqlite3_close_v2(db) }
        sqlite3_busy_timeout(db, 500)
        if let match = lookupModernT3Thread(db: db, providerSessionIds: providerSessionIds) {
            return match
        }
        return lookupLegacyT3Thread(db: db, providerSessionIds: providerSessionIds)
    }

    /// T3 Code 0.1.18+ stores the provider thread's native session id inside
    /// `orchestration_v2_projection_provider_threads.payload_json`
    /// (`nativeThreadRef.nativeId`), with the user-facing thread metadata —
    /// including `lineage.relationshipToParent == "subagent"` — in
    /// `orchestration_v2_projection_threads`.
    private nonisolated static func lookupModernT3Thread(
        db: OpaquePointer,
        providerSessionIds: [String]
    ) -> (threadId: String, isSubagent: Bool, runtimeMode: String?)? {
        let sql = """
            SELECT pt.thread_id,
                   MAX(CASE WHEN COALESCE(json_extract(t.payload_json, '$.lineage.relationshipToParent'), '') = 'subagent'
                                  OR pt.thread_id LIKE 'thread:delegated-task:%'
                            THEN 1 ELSE 0 END),
                   MAX(COALESCE(t.runtime_mode, ''))
            FROM orchestration_v2_projection_provider_threads AS pt
            LEFT JOIN orchestration_v2_projection_threads AS t ON t.thread_id = pt.thread_id
            WHERE json_extract(pt.payload_json, '$.nativeThreadRef.nativeId') = ?1
            GROUP BY pt.thread_id
            LIMIT 2;
            """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            if let statement { sqlite3_finalize(statement) }
            return nil
        }
        defer { sqlite3_finalize(statement) }

        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for candidate in providerSessionIds {
            sqlite3_reset(statement)
            sqlite3_clear_bindings(statement)
            sqlite3_bind_text(statement, 1, candidate, -1, transient)
            var matches: [(String, Bool, String?)] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                if let text = sqlite3_column_text(statement, 0) {
                    let mode = sqlite3_column_text(statement, 2).map { String(cString: $0) }
                    matches.append((
                        String(cString: text),
                        sqlite3_column_int(statement, 1) != 0,
                        mode?.isEmpty == false ? mode : nil
                    ))
                }
            }
            if matches.count == 1 { return (matches[0].0, matches[0].1, matches[0].2) }
        }
        return nil
    }

    /// Older T3 Code builds: `state.sqlite` + `provider_session_runtime`.
    /// Claude records its session id as `resume`, OpenCode/Cursor as
    /// `sessionId`, Codex its thread id as `threadId`. LIMIT 2 so an
    /// ambiguous match is detected and refused rather than guessed.
    private nonisolated static func lookupLegacyT3Thread(
        db: OpaquePointer,
        providerSessionIds: [String]
    ) -> (threadId: String, isSubagent: Bool, runtimeMode: String?)? {
        let sql = """
            SELECT thread_id, COALESCE(runtime_mode, '') FROM provider_session_runtime
            WHERE json_extract(resume_cursor_json, '$.resume') = ?1
               OR json_extract(resume_cursor_json, '$.sessionId') = ?1
               OR json_extract(resume_cursor_json, '$.threadId') = ?1
            LIMIT 2;
            """
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            if let statement { sqlite3_finalize(statement) }
            return nil
        }
        defer { sqlite3_finalize(statement) }

        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        for candidate in providerSessionIds {
            sqlite3_reset(statement)
            sqlite3_clear_bindings(statement)
            sqlite3_bind_text(statement, 1, candidate, -1, transient)
            var matches: [(String, String?)] = []
            while sqlite3_step(statement) == SQLITE_ROW {
                if let text = sqlite3_column_text(statement, 0) {
                    let mode = sqlite3_column_text(statement, 1).map { String(cString: $0) }
                    matches.append((String(cString: text), mode?.isEmpty == false ? mode : nil))
                }
            }
            if matches.count == 1 { return (matches[0].0, false, matches[0].1) }
        }
        return nil
    }

    // MARK: - Jump

    /// Bring the harness forward for this session. Returns false when there
    /// is nowhere verified to go (callers hide the affordance in that case,
    /// so this is a safety net, not a user-visible path).
    @discardableResult
    static func activate(harness: HostHarness, session: SessionSnapshot, sessionId: String?) -> Bool {
        switch harness.surface {
        case .desktopApp(let bundleId):
            if let app = NSWorkspace.shared.runningApplications.first(where: { $0.bundleIdentifier == bundleId }) {
                if app.isHidden { app.unhide() }
                app.activate()
            }
            if let sessionId {
                // The sqlite read is small but still I/O; resolve the thread
                // off the main actor, then open T3's deep link (or just
                // launch the app when the mapping is unknown).
                DispatchQueue.global(qos: .userInitiated).async {
                    if let url = t3DesktopURL(harness: harness, sessionId: sessionId, session: session) {
                        DispatchQueue.main.async { NSWorkspace.shared.open(url) }
                    } else if let url = TerminalActivator.appURL(forBundleId: bundleId) {
                        DispatchQueue.main.async {
                            NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
                        }
                    }
                }
                return true
            }
            if let url = TerminalActivator.appURL(forBundleId: bundleId) {
                NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
                return true
            }
            return false
        case .browser:
            guard harness.browserOrigin != nil else { return false }
            // The sqlite read is small but still I/O; keep it off the main actor.
            DispatchQueue.global(qos: .userInitiated).async {
                guard let url = t3BrowserURL(harness: harness, sessionId: sessionId, session: session) else { return }
                DispatchQueue.main.async { NSWorkspace.shared.open(url) }
            }
            return true
        }
    }

    /// Did the jump land? Desktop: the harness app is frontmost. Browser: the
    /// default web browser is frontmost — which tab is showing is not
    /// observable, so this is app-level only (like Warp/Alacritty).
    static func isFrontmost(_ harness: HostHarness) -> Bool {
        guard let front = NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.lowercased() else { return false }
        switch harness.surface {
        case .desktopApp(let bundleId):
            return front == bundleId.lowercased()
        case .browser:
            guard let probe = URL(string: "http://localhost"),
                  let browserURL = NSWorkspace.shared.urlForApplication(toOpen: probe),
                  let browserId = Bundle(url: browserURL)?.bundleIdentifier?.lowercased() else {
                return false
            }
            return front == browserId
        }
    }
}
