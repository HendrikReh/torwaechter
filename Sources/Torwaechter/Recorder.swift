import Foundation
import SwiftUI

// MARK: - Persisted Session Metadata

struct SessionMetadataRecord: Codable, Sendable, Equatable {
    let session: String
    let label: String?
    let records: Int?
    let firstTime: Int64?
    let lastTime: Int64?

    enum CodingKeys: String, CodingKey {
        case session, label, records
        case firstTime = "first_time"
        case lastTime = "last_time"
    }

    static func decodeList(_ data: Data) throws -> [SessionMetadataRecord] {
        try JSONDecoder().decode([SessionMetadataRecord].self, from: data)
    }
}

// MARK: - Recorder State Model

@MainActor final class Recorder: ObservableObject {
    @Published var rows: [Row] = []
    @Published var stats: StatsReport?
    @Published var inflight: InFlightSnapshot?
    @Published var lostRecords = 0
    @Published var directSockets: DirectSocketSummary?
    @Published var viewMode: ViewMode = .visualize
    @Published var showTerminalDrawer: Bool = false
    @Published var showInspector: Bool = true
    @Published var selectedApp: String?
    @Published var running = false {
        didSet {
            if running {
                if recordingStartedAt == nil {
                    recordingStartedAt = Date()
                }
            } else {
                recordingStartedAt = nil
            }
        }
    }
    @Published var recordingStartedAt: Date?
    @Published var paused = false
    @Published var message = "Ready"
    @Published var filter = ""
    @Published var error = ""
    @Published var profile = UserDefaults.standard.string(forKey: "defaultProfile") ?? "audit"
    @Published var redactionEnabled = UserDefaults.standard.bool(forKey: "defaultRedaction")
    @Published var appLabel = ""
    @Published var rootURL: URL?
    @Published var expires: Date?
    @Published var activeSessionID: String?
    @Published var sessionLabels: [String: String] = [:]
    @Published var redactions = ""
    @Published var include = ""
    @Published var hosts = ""
    @Published var port = "8877"
    @Published var proxyMode: ProxyMode = .forward
    @Published var reverseUpstream = "https://api.anthropic.com"
    @Published var certMode: CertMode = .ca
    @Published var tunnelWithoutUA = ""
    @Published var selectedPreset: LaunchPresetKind = .custom
    @Published var customTargetPath = ""
    @Published var savedProfiles: [AppProfile] = []
    @Published var activeProfileID: UUID? = nil
    @Published var targetKind: AppTargetKind = .genericProxy
    @Published var appendElectronProxyFlag: Bool = false
    @Published var selected: String?
    @Published var session: String?
    @Published var saved = UserDefaults.standard.stringArray(forKey: "filters") ?? []
    @Published var requestRecordSetup = false
    @Published var requestClaudeWizard = false
    @Published var appearance = AppearanceMode(rawValue: UserDefaults.standard.string(forKey: "appearance") ?? "") ?? .system {
        didSet { UserDefaults.standard.set(appearance.rawValue, forKey: "appearance") }
    }

    let terminal = ScopedTerminalSession()
    private let profileStore: AppProfileStore
    private var child: Process?
    private var reading = false
    private var lastQueryKey: String?
    private var lastWrite: Date?
    private var stdoutBuffer = ""
    private var openTerminalOnStart = false
    private var statsAvailable = true
    private var sessionsCommandAvailable = true
    private var socketWatchTask: Task<Void, Never>?
    private var knownSessions: Set<String> = []

    init(profileStore: AppProfileStore = AppProfileStore()) {
        self.profileStore = profileStore
        self.savedProfiles = Self.sortedProfiles(profileStore.load())
    }

    var activeProfile: AppProfile? {
        guard let activeProfileID else { return nil }
        return savedProfiles.first { $0.id == activeProfileID }
    }

    func toggleAppearance(current: ColorScheme) {
        appearance = appearance.toggled(from: current)
    }

    func applyPreset(_ preset: LaunchPresetKind) {
        activeProfileID = nil
        selectedPreset = preset
        let config = preset.defaults
        appLabel = config.appLabel
        profile = config.profile
        hosts = config.hosts
        certMode = config.certMode
        tunnelWithoutUA = config.tunnelWithoutUA
        switch preset {
        case .claudeDesktop:
            proxyMode = .forward
            targetKind = .macOSApp
            customTargetPath = "/Applications/Claude.app"
            appendElectronProxyFlag = true
        case .claudeCode:
            targetKind = .cliCommand
            customTargetPath = "claude"
            appendElectronProxyFlag = false
        case .custom:
            targetKind = .genericProxy
            appendElectronProxyFlag = false
        }
    }

    // MARK: - App Profile Management

    func applyAppProfile(_ profile: AppProfile) {
        activeProfileID = profile.id
        appLabel = profile.name
        targetKind = profile.targetKind
        customTargetPath = profile.targetPath
        appendElectronProxyFlag = profile.appendElectronProxyFlag
        proxyMode = profile.proxyMode
        reverseUpstream = profile.reverseUpstream
        hosts = profile.hosts
        certMode = profile.certMode
        tunnelWithoutUA = profile.tunnelWithoutUA
        self.profile = profile.captureProfile
        redactionEnabled = profile.redactionEnabled
        redactions = profile.extraRedactions
        include = profile.customInclude
        port = profile.port
        selectedPreset = .custom
    }

    func currentSettingsAsProfile(id: UUID? = nil, name: String) -> AppProfile {
        let existing = id.flatMap { targetID in savedProfiles.first { $0.id == targetID } }
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackName = appLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedName = !trimmedName.isEmpty
            ? trimmedName
            : (!fallbackName.isEmpty ? fallbackName : "Untitled Profile")

        return AppProfile(
            id: id ?? UUID(),
            name: resolvedName,
            targetKind: targetKind,
            targetPath: customTargetPath,
            appendElectronProxyFlag: appendElectronProxyFlag,
            proxyMode: proxyMode,
            reverseUpstream: reverseUpstream,
            hosts: hosts,
            certMode: certMode,
            tunnelWithoutUA: tunnelWithoutUA,
            captureProfile: profile,
            redactionEnabled: redactionEnabled,
            extraRedactions: redactions,
            customInclude: include,
            port: port,
            createdAt: existing?.createdAt ?? Date(),
            lastUsedAt: existing?.lastUsedAt
        )
    }

    @discardableResult
    func saveAppProfile(_ profile: AppProfile) -> AppProfile {
        if let idx = savedProfiles.firstIndex(where: { $0.id == profile.id }) {
            savedProfiles[idx] = profile
        } else {
            savedProfiles.append(profile)
        }
        savedProfiles = Self.sortedProfiles(savedProfiles)
        activeProfileID = profile.id
        persistProfiles()
        return profile
    }

    func deleteAppProfile(id: UUID) {
        savedProfiles.removeAll { $0.id == id }
        if activeProfileID == id {
            activeProfileID = nil
        }
        persistProfiles()
    }

    @discardableResult
    func duplicateAppProfile(id: UUID) -> AppProfile? {
        guard let original = savedProfiles.first(where: { $0.id == id }) else { return nil }
        var copy = original
        copy.id = UUID()
        copy.name = "\(original.name) Copy"
        copy.createdAt = Date()
        copy.lastUsedAt = nil
        savedProfiles.append(copy)
        savedProfiles = Self.sortedProfiles(savedProfiles)
        persistProfiles()
        return copy
    }

    func markProfileUsed(id: UUID) {
        guard let idx = savedProfiles.firstIndex(where: { $0.id == id }) else { return }
        savedProfiles[idx].lastUsedAt = Date()
        savedProfiles = Self.sortedProfiles(savedProfiles)
        persistProfiles()
    }

    @discardableResult
    func addHost(_ host: String, toProfileID id: UUID) -> AppProfile? {
        guard let normalized = AppProfile.normalizeHost(host),
              let idx = savedProfiles.firstIndex(where: { $0.id == id }) else {
            return nil
        }
        var updated = savedProfiles[idx]
        var list = updated.hostList
        if !list.contains(where: { $0.caseInsensitiveCompare(normalized) == .orderedSame }) {
            list.append(normalized)
            updated.hosts = list.joined(separator: ",")
        }
        savedProfiles[idx] = updated
        persistProfiles()
        if activeProfileID == id {
            self.hosts = updated.hosts
        }
        return updated
    }

    private func persistProfiles() {
        do {
            try profileStore.save(savedProfiles)
        } catch {
            self.error = error.localizedDescription
        }
    }

    private static func sortedProfiles(_ profiles: [AppProfile]) -> [AppProfile] {
        profiles.sorted { lhs, rhs in
            let lhsDate = lhs.lastUsedAt ?? lhs.createdAt
            let rhsDate = rhs.lastUsedAt ?? rhs.createdAt
            if lhsDate != rhsDate {
                return lhsDate > rhsDate
            }
            let nameOrder = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
            if nameOrder != .orderedSame {
                return nameOrder == .orderedAscending
            }
            return lhs.id.uuidString < rhs.id.uuidString
        }
    }

    var current: Row? {
        rows.first { $0.id == selected }
    }

    var visibleRows: [Row] {
        rows.filter { row in
            if let session, row.session != session { return false }
            if let selectedApp {
                let rowApp = row.client?.app ?? "Unattributed"
                if rowApp.caseInsensitiveCompare(selectedApp) != .orderedSame { return false }
            }
            return true
        }
    }

    var effectiveStats: StatsReport {
        if let stats { return stats }
        return StatsReport.synthesized(from: visibleRows)
    }

    var allApps: [AppStat] {
        if let stats, !stats.apps.isEmpty {
            return stats.apps
        }
        return StatsReport.synthesized(from: rows).apps
    }

    var sessions: [String] {
        var set = knownSessions.union(rows.map(\.session))
        if let activeSessionID, !activeSessionID.isEmpty {
            set.insert(activeSessionID)
        }
        return set.sorted()
    }

    var scopedLaunchCommand: String {
        let effectiveCertPath = (proxyMode == .reverse || hosts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            ? nil
            : rootURL?.path
        if activeProfileID != nil || targetKind != .genericProxy || selectedPreset == .custom {
            let trimmedTarget = customTargetPath.trimmingCharacters(in: .whitespacesAndNewlines)
            let effectiveTargetKind: AppTargetKind
            if targetKind == .genericProxy && !trimmedTarget.isEmpty {
                effectiveTargetKind = trimmedTarget.hasSuffix(".app") ? .macOSApp : .cliCommand
            } else {
                effectiveTargetKind = targetKind
            }
            return AppProfile.buildScopedLaunchCommand(
                port: port,
                certPath: effectiveCertPath,
                targetKind: effectiveTargetKind,
                targetPath: customTargetPath,
                appendElectronProxyFlag: appendElectronProxyFlag,
                proxyMode: proxyMode
            )
        }
        return ScopedLauncher.launchCommand(
            port: port,
            certPath: effectiveCertPath,
            certMode: certMode,
            preset: selectedPreset,
            customTarget: customTargetPath,
            proxyMode: proxyMode
        )
    }

    func loadProfile(for label: String) {
        let defaults = UserDefaults.standard
        profile = defaults.string(forKey: "profile." + label) ?? defaults.string(forKey: "defaultProfile") ?? "audit"
        if let savedRedaction = defaults.object(forKey: "redaction." + label) as? Bool {
            redactionEnabled = savedRedaction
        } else {
            redactionEnabled = defaults.bool(forKey: "defaultRedaction")
        }
        redactions = defaults.string(forKey: "redact." + label) ?? defaults.string(forKey: "defaultRedact") ?? ""
        include = defaults.string(forKey: "include." + label) ?? defaults.string(forKey: "defaultInclude") ?? ""
    }

    func rememberProfile() {
        let defaults = UserDefaults.standard
        defaults.set(profile, forKey: appLabel.isEmpty ? "defaultProfile" : "profile." + appLabel)
        defaults.set(redactionEnabled, forKey: appLabel.isEmpty ? "defaultRedaction" : "redaction." + appLabel)
        defaults.set(redactions, forKey: appLabel.isEmpty ? "defaultRedact" : "redact." + appLabel)
        defaults.set(include, forKey: appLabel.isEmpty ? "defaultInclude" : "include." + appLabel)
    }

    func clearPublicRoot() {
        if let rootURL { try? FileManager.default.removeItem(at: rootURL) }
        rootURL = nil
        expires = nil
    }

    func certificateExpiryStatus(now: Date = Date()) -> CertificateExpiryStatus? {
        CertificateExpiryStatus.evaluate(expires: expires, now: now)
    }

    func buildRecordArguments(certURL: URL?) -> [String] {
        var args = ["record", "--port", port, "--profile", profile, "--live-progress"]
        if redactionEnabled {
            args.append("--redaction")
            let trimmedRedactions = redactions.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedRedactions.isEmpty { args += ["--redact", trimmedRedactions] }
        }
        if profile == "custom" && !include.isEmpty { args += ["--include", include] }
        if proxyMode == .reverse {
            let trimmedUpstream = reverseUpstream.trimmingCharacters(in: .whitespacesAndNewlines)
            let upstream = trimmedUpstream.isEmpty ? "https://api.anthropic.com" : trimmedUpstream
            args += ["--reverse-upstream", upstream]
            return args
        }
        let trimmedHosts = hosts.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedHosts.isEmpty {
            args += ["--inspect", trimmedHosts]
            if let certURL {
                args += [certMode.flag, certURL.path]
            }
            let trimmedBypass = tunnelWithoutUA.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedBypass.isEmpty {
                args += ["--tunnel-without-user-agent", trimmedBypass]
            }
        }
        return args
    }

    func start(openTerminalOnReady: Bool = false) {
        guard child == nil else { return }
        openTerminalOnStart = openTerminalOnReady
        do {
            try FileManager.default.createDirectory(
                at: Engine.directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            clearPublicRoot()
            stdoutBuffer = ""
            recordingStartedAt = nil
            inflight = nil
            lostRecords = 0
            directSockets = nil
            let trimmedHosts = hosts.trimmingCharacters(in: .whitespacesAndNewlines)
            let certURL: URL?
            if proxyMode == .reverse {
                certURL = nil
                let upstream = reverseUpstream.trimmingCharacters(in: .whitespacesAndNewlines)
                message = "Reverse proxy → \(upstream.isEmpty ? "https://api.anthropic.com" : upstream) · No cert needed"
            } else if !trimmedHosts.isEmpty {
                let root = Engine.directory.appending(path: UUID().uuidString + ".pem")
                rootURL = root
                expires = Date().addingTimeInterval(86400)
                certURL = root
                let hostCount = max(
                    1,
                    trimmedHosts
                        .split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }
                        .count
                )
                message = "Inspecting \(hostCount) \(hostCount == 1 ? "host" : "hosts") · 24h session cert ready"
            } else {
                certURL = nil
                message = "HTTPS tunnels only"
            }

            let args = buildRecordArguments(certURL: certURL)
            let p = Engine.command(args)
            let cliPath = p.executableURL?.path ?? Engine.executable.path
            guard FileManager.default.isExecutableFile(atPath: cliPath) else {
                clearPublicRoot()
                self.error = "Recorder CLI not found at \(cliPath)"
                return
            }
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
                let data = handle.availableData
                if data.isEmpty {
                    handle.readabilityHandler = nil
                    return
                }
                Task { @MainActor in
                    self?.consumeProcessOutput(data)
                }
            }
            p.terminationHandler = { [weak self] process in
                Task { @MainActor in
                    self?.stopDirectSocketWatcher()
                    self?.clearPublicRoot()
                    self?.child = nil
                    self?.running = false
                    self?.recordingStartedAt = nil
                    self?.openTerminalOnStart = false
                    self?.inflight = nil
                    self?.message = process.terminationStatus == 0 ? "Stopped" : "Recording failed"
                    await self?.reload(force: true)
                }
            }
            self.error = ""
            try p.run()
            child = p
            if let activeProfileID {
                markProfileUsed(id: activeProfileID)
            }
            startDirectSocketWatcher()
        } catch {
            clearPublicRoot()
            self.error = error.localizedDescription
        }
    }

    func consumeProcessOutput(_ data: Data) {
        stdoutBuffer += String(decoding: data, as: UTF8.self)
        let lines = stdoutBuffer.split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count > 1 else {
            // Handle single complete JSON object without trailing newline
            if let trimmed = parseJSONLineIfComplete(stdoutBuffer) {
                handleProcessLine(trimmed)
                stdoutBuffer = ""
            }
            return
        }
        for line in lines.dropLast() {
            handleProcessLine(String(line))
        }
        stdoutBuffer = String(lines.last ?? "")
    }

    private func parseJSONLineIfComplete(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("{") && trimmed.hasSuffix("}"),
              (try? JSONSerialization.jsonObject(with: Data(trimmed.utf8))) != nil else {
            return nil
        }
        return trimmed
    }

    func handleProcessLine(_ rawLine: String) {
        let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else { return }
        let lineData = Data(line.utf8)
        if let update = InFlightSnapshot.decodeProgress(lineData) {
            inflight = update.snapshot.active > 0 ? update.snapshot : nil
            if let lost = update.lost { lostRecords = lost }
            return
        }
        if let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any] {
            if let sid = obj["session"] as? String {
                activeSessionID = sid
                if !sid.isEmpty {
                    knownSessions.insert(sid)
                }
            }
            if let boundPort = obj["port"] as? Int {
                port = String(boundPort)
                recordingStartedAt = Date()
                running = true
                if openTerminalOnStart {
                    openTerminalOnStart = false
                    runInScopedTerminal()
                }
            }
            return
        }
        error = line
    }

    private func startDirectSocketWatcher() {
        stopDirectSocketWatcher()
        let watchTarget = targetAppForDirectWatcher
        guard !watchTarget.isEmpty else { return }
        let childPID = child?.processIdentifier ?? 0
        socketWatchTask = Task { [weak self] in
            while !Task.isCancelled {
                let target = await MainActor.run { self?.targetAppForDirectWatcher ?? "" }
                if target.isEmpty { break }
                let summary = await Task.detached {
                    DirectSocketWatcher.scan(appName: target, excludingPIDs: [getpid(), childPID])
                }.value
                await MainActor.run {
                    if self?.running == true || self?.child != nil {
                        self?.directSockets = summary
                    }
                }
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func stopDirectSocketWatcher() {
        socketWatchTask?.cancel()
        socketWatchTask = nil
    }

    var targetAppForDirectWatcher: String {
        if let selectedApp, !selectedApp.isEmpty, selectedApp != "Unattributed" {
            return selectedApp
        }
        if !appLabel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return appLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return ""
    }

    func stop() {
        stopDirectSocketWatcher()
        if child?.isRunning == true {
            child?.interrupt()
        } else if child == nil {
            running = false
            recordingStartedAt = nil
        }
    }

    func runInScopedTerminal() {
        showTerminalDrawer = true
        terminal.run(command: scopedLaunchCommand)
    }

    func shutdown() {
        terminal.stop()
        stop()
        child?.waitUntilExit()
        clearPublicRoot()
    }

    func combinedListFilter() -> String {
        let trimmed = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let selectedApp, !selectedApp.isEmpty, selectedApp != "Unattributed" else {
            return trimmed
        }
        let escaped = selectedApp
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let appClause = "app == \"\(escaped)\""
        if trimmed.isEmpty { return appClause }
        if trimmed.localizedCaseInsensitiveContains("app ==") { return trimmed }
        return "\(appClause) and \(trimmed)"
    }

    func applyHostFilter(_ host: String) {
        let clause = "host == \(host)"
        if filter.trimmingCharacters(in: .whitespacesAndNewlines) == clause {
            filter = ""
        } else {
            filter = clause
            if let match = visibleRows.first(where: { $0.host == host }) {
                selected = match.id
            }
        }
        Task { await reload(force: true) }
    }

    func selectExchange(in bucket: TimelineBucket, preferringFindings: Bool, preferringErrors: Bool) {
        let startMs = bucket.bucketMs
        let endMs = bucket.bucketMs + 5000
        let inBucket = visibleRows.filter { $0.time >= startMs && $0.time < endMs }
        if preferringFindings, let found = inBucket.first(where: { !$0.findings.isEmpty }) {
            selected = found.id
            return
        }
        if preferringErrors, let err = inBucket.first(where: {
            $0.visibilityTier == .tlsFailed || $0.visibilityTier == .tunnelError || $0.status >= 400
        }) {
            selected = err.id
            return
        }
        if let first = inBucket.first {
            selected = first.id
        }
    }

    func reload(force: Bool = false) async {
        guard !reading, !paused, FileManager.default.fileExists(atPath: Engine.db.path) else { return }
        let modified = try? Engine.db.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
        let listQuery = combinedListFilter()
        let queryKey = "\(session ?? "")|\(selectedApp ?? "")|\(listQuery)"
        if !force && lastQueryKey == queryKey && modified == lastWrite { return }
        reading = true
        defer { reading = false }

        let activeSession = session
        let activeApp = selectedApp
        let rawFilter = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        let shouldQueryStats = statsAvailable
        let shouldQuerySessions = sessionsCommandAvailable

        do {
            let (decodedRows, decodedStats, statsUnsupported, decodedSessions, sessionsUnsupported) = try await Task.detached { () throws -> ([Row], StatsReport?, Bool, [SessionMetadataRecord]?, Bool) in
                var listArgs = ["list", "--limit", "250", "--filter", listQuery]
                if let activeSession, !activeSession.isEmpty {
                    listArgs += ["--session", activeSession]
                }
                let listData = try Engine.read(listArgs)
                let rows = try Row.decode(listData)

                var sessionRecords: [SessionMetadataRecord]?
                var sessionsCmdMissing = false
                if shouldQuerySessions {
                    do {
                        let sData = try Engine.read(["sessions"])
                        sessionRecords = try SessionMetadataRecord.decodeList(sData)
                    } catch {
                        let msg = error.localizedDescription.lowercased()
                        if msg.contains("unrecognized subcommand") || msg.contains("unknown subcommand") || msg.contains("invalid subcommand") {
                            sessionsCmdMissing = true
                        }
                    }
                }

                if !shouldQueryStats {
                    return (rows, nil, true, sessionRecords, sessionsCmdMissing)
                }

                var statsArgs = ["stats", "--bucket-ms", "5000"]
                if let activeSession, !activeSession.isEmpty {
                    statsArgs += ["--session", activeSession]
                }
                if let activeApp, !activeApp.isEmpty, activeApp != "Unattributed" {
                    statsArgs += ["--app", activeApp]
                }
                if !rawFilter.isEmpty {
                    statsArgs += ["--filter", rawFilter]
                }
                do {
                    let statsData = try Engine.read(statsArgs)
                    let report = try StatsReport.decode(statsData)
                    return (rows, report, false, sessionRecords, sessionsCmdMissing)
                } catch {
                    let msg = error.localizedDescription.lowercased()
                    if msg.contains("unrecognized subcommand") || msg.contains("unknown subcommand") || msg.contains("invalid subcommand") {
                        return (rows, nil, true, sessionRecords, sessionsCmdMissing)
                    }
                    // Gracefully degrade to synthesized stats if stats command fails temporarily
                    return (rows, nil, false, sessionRecords, sessionsCmdMissing)
                }
            }.value

            if queryKey == "\(session ?? "")|\(selectedApp ?? "")|\(combinedListFilter())" {
                knownSessions.formUnion(decodedRows.map(\.session))
                if sessionsUnsupported {
                    sessionsCommandAvailable = false
                }
                if let decodedSessions {
                    var labels: [String: String] = [:]
                    for meta in decodedSessions {
                        knownSessions.insert(meta.session)
                        if let lbl = meta.label?.trimmingCharacters(in: .whitespacesAndNewlines), !lbl.isEmpty {
                            labels[meta.session] = lbl
                        }
                    }
                    sessionLabels = labels
                }
                rows = decodedRows
                if statsUnsupported {
                    statsAvailable = false
                }
                stats = decodedStats ?? StatsReport.synthesized(from: decodedRows)
                lastQueryKey = queryKey
                lastWrite = modified
            }
        } catch {
            self.error = error.localizedDescription
        }
    }

    func save() {
        let trimmed = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !saved.contains(trimmed) else { return }
        saved.append(trimmed)
        UserDefaults.standard.set(saved, forKey: "filters")
    }

    func removeSavedFilter(_ query: String) {
        saved.removeAll { $0 == query }
        UserDefaults.standard.set(saved, forKey: "filters")
    }

    func isActiveRecordingSession(_ sessionID: String) -> Bool {
        running && activeSessionID == sessionID
    }

    func canDeleteSession(_ sessionID: String) -> Bool {
        let trimmed = sessionID.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && !isActiveRecordingSession(trimmed)
    }

    func sessionLabel(for sessionID: String) -> String? {
        guard let label = sessionLabels[sessionID]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !label.isEmpty else { return nil }
        return label
    }

    func displayName(forSession sessionID: String) -> String {
        sessionLabel(for: sessionID) ?? sessionID
    }

    func pickerLabel(forSession sessionID: String) -> String {
        if let label = sessionLabel(for: sessionID) {
            let shortID = String(sessionID.prefix(8))
            return "\(label) (\(shortID))"
        }
        return sessionID
    }

    func applyLocalSessionLabel(_ rawLabel: String, for sessionID: String) {
        let cleaned = rawLabel
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        if cleaned.isEmpty {
            sessionLabels.removeValue(forKey: sessionID)
        } else {
            sessionLabels[sessionID] = String(cleaned.prefix(120))
        }
    }

    func renameSession(_ sessionID: String, to newLabel: String) async {
        let trimmedSession = sessionID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedSession.isEmpty else { return }
        let cleaned = newLabel
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        let capped = String(cleaned.prefix(120))
        do {
            _ = try await Task.detached {
                try Engine.read(["rename", trimmedSession, capped])
            }.value
            applyLocalSessionLabel(capped, for: trimmedSession)
            self.error = ""
            if capped.isEmpty {
                self.message = "Cleared label for session \(trimmedSession)"
            } else {
                self.message = "Renamed session to “\(capped)”"
            }
        } catch {
            self.error = error.localizedDescription
        }
    }

    func removeSessionFromLocalState(_ sessionID: String) {
        knownSessions.remove(sessionID)
        sessionLabels.removeValue(forKey: sessionID)
        if session == sessionID {
            session = nil
        }
        if activeSessionID == sessionID {
            activeSessionID = nil
        }
        rows.removeAll { $0.session == sessionID }
        if let selectedID = selected, !rows.contains(where: { $0.id == selectedID }) {
            selected = nil
        }
        lastQueryKey = nil
        stats = StatsReport.synthesized(from: visibleRows)
    }

    func deleteSession(_ sessionID: String) async {
        let trimmed = sessionID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        guard canDeleteSession(trimmed) else {
            self.error = "Stop recording before deleting the active session."
            return
        }
        do {
            let outputData = try await Task.detached {
                try Engine.read(["delete", trimmed])
            }.value
            let summary = String(decoding: outputData, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            removeSessionFromLocalState(trimmed)
            self.error = ""
            if summary.isEmpty {
                self.message = "Deleted session \(trimmed)"
            } else {
                self.message = "Deleted session \(trimmed) (\(summary))"
            }
            await reload(force: true)
        } catch {
            self.error = error.localizedDescription
        }
    }
}
