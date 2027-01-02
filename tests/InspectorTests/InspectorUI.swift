import AppKit
import Foundation
import SwiftUI
import Testing
@testable import Torwaechter

// MARK: - Offscreen AppKit Helper (True Light & Dark Appearances)

@MainActor private func renderWorkspaceOffscreen<V: View>(
    _ view: V,
    size: CGSize,
    colorScheme: ColorScheme,
    snapshotFilename: String? = nil
) -> NSBitmapImageRep? {
    _ = NSApplication.shared
    let appearanceName: NSAppearance.Name = (colorScheme == .dark) ? .darkAqua : .aqua
    let appearance = NSAppearance(named: appearanceName)

    let host = NSHostingView(rootView: view.preferredColorScheme(colorScheme))
    host.appearance = appearance
    host.frame = NSRect(origin: .zero, size: size)

    let window = NSWindow(
        contentRect: NSRect(origin: .zero, size: size),
        styleMask: [.titled, .closable, .resizable],
        backing: .buffered,
        defer: false
    )
    window.appearance = appearance
    window.contentView = host
    host.layoutSubtreeIfNeeded()
    window.displayIfNeeded()

    guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else {
        return nil
    }
    if let appearance {
        appearance.performAsCurrentDrawingAppearance {
            host.cacheDisplay(in: host.bounds, to: rep)
        }
    } else {
        host.cacheDisplay(in: host.bounds, to: rep)
    }

    if let snapshotFilename,
       let dir = ProcessInfo.processInfo.environment["TORWAECHTER_WORKSPACE_SNAPSHOT_DIR"],
       !dir.isEmpty,
       let pngData = rep.representation(using: .png, properties: [:]) {
        let outURL = URL(fileURLWithPath: dir).appending(path: snapshotFilename)
        try? pngData.write(to: outURL)
    }
    return rep
}

@MainActor private func makeRichWorkspaceModel() throws -> Recorder {
    let model = Recorder()
    model.viewMode = .exchanges
    model.showTerminalDrawer = true
    model.showInspector = true
    model.port = "8877"
    model.running = true
    model.recordingStartedAt = Date().addingTimeInterval(-194)
    model.expires = Date().addingTimeInterval(23 * 3600)
    model.message = "Inspecting 6 hosts · 24h session cert ready"
    model.appLabel = "Claude Code"
    model.selectedPreset = .claudeCode
    model.hosts = LaunchPresetKind.claudeCode.defaults.hosts
    model.saved = [
        #"app == "Claude Code" and privacy.category == fingerprinting"#,
        "response.status >= 400 and duration > 250ms"
    ]

    let apiRow = SyntheticFixtures.apiMessagesRow()
    let siftRow = SyntheticFixtures.siftExchangeRow()
    let tunnelErrRow = SyntheticFixtures.tunnelErrorRow()

    let statsigRow = Row(
        id: "sess-a-1735640007200-statsig-PUT-1",
        session: "sess-2026-claude-a",
        time: 1735640007200,
        host: "statsig.anthropic.com",
        method: "PUT",
        path: "/v1/initialize?sdk=claude-cli",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: #"{"host":"statsig.anthropic.com","method":"PUT","path":"/v1/initialize","status":304}"#,
        status: 304,
        duration: 185,
        client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
        requestBytes: 1420,
        responseBytes: 4280,
        requestState: "json",
        responseState: "json",
        findings: [
            Finding(
                inference: "Feature flag & experiment configuration sync",
                category: "configuration",
                confidence: "medium",
                missingFields: [],
                additionalFields: ["userID", "stableID"],
                evidence: FindingEvidence(
                    host: "statsig.anthropic.com",
                    method: "PUT",
                    path: "/v1/initialize",
                    fields: ["userID", "stableID"],
                    status: 304,
                    coverage: "inspected"
                )
            )
        ]
    )

    let sentryRow = Row(
        id: "sess-a-1735640009400-sentry-POST-1",
        session: "sess-2026-claude-a",
        time: 1735640009400,
        host: "o1158394.ingest.sentry.io",
        method: "POST",
        path: "/api/45071234/envelope/",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: #"{"host":"o1158394.ingest.sentry.io","method":"POST","status":429}"#,
        status: 429,
        duration: 312,
        client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
        requestBytes: 5120,
        responseBytes: 612,
        requestState: "json",
        responseState: "json",
        findings: [
            Finding(
                inference: "Error & crash telemetry envelope",
                category: "error-reporting",
                confidence: "high",
                missingFields: [],
                additionalFields: ["os_build", "device_arch"],
                evidence: FindingEvidence(
                    host: "o1158394.ingest.sentry.io",
                    method: "POST",
                    path: "/api/45071234/envelope/",
                    fields: ["os_build", "device_arch"],
                    status: 429,
                    coverage: "inspected"
                )
            )
        ]
    )

    let deleteErrRow = Row(
        id: "sess-a-1735640011500-claude-DELETE-1",
        session: "sess-2026-claude-b",
        time: 1735640011500,
        host: "claude.ai",
        method: "DELETE",
        path: "/api/organizations/ephemeral/cache",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: #"{"host":"claude.ai","method":"DELETE","status":502}"#,
        status: 502,
        duration: 648,
        client: ClientInfo(app: "Claude", process: "Claude Helper", pid: 49012),
        requestBytes: 420,
        responseBytes: 1180,
        requestState: "empty",
        responseState: "json",
        findings: [
            Finding(
                inference: "Session telemetry endpoint",
                category: "telemetry",
                confidence: "medium",
                missingFields: [],
                additionalFields: [],
                evidence: FindingEvidence(
                    host: "claude.ai",
                    method: "DELETE",
                    path: "/api/organizations/ephemeral/cache",
                    fields: [],
                    status: 502,
                    coverage: "inspected"
                )
            )
        ]
    )

    model.rows = [apiRow, siftRow, statsigRow, sentryRow, deleteErrRow, tunnelErrRow]
    model.selected = apiRow.id
    model.stats = try StatsReport.decode(Data(SyntheticFixtures.statsJSON.utf8))

    model.terminal.lastCommand = "HTTP_PROXY=http://127.0.0.1:8877 HTTPS_PROXY=http://127.0.0.1:8877 claude"
    model.terminal.rawOutput = [
        "$ HTTP_PROXY=http://127.0.0.1:8877 HTTPS_PROXY=http://127.0.0.1:8877 NODE_EXTRA_CA_CERTS=~/Library/Application\\ Support/Torwaechter/session.pem claude",
        "\u{001B}[1;32m✓\u{001B}[0m Scoped loopback proxy connected on \u{001B}[36m127.0.0.1:8877\u{001B}[0m (ephemeral 24h cert)",
        "INFO  POST https://api.anthropic.com/v1/messages -> \u{001B}[32m200 OK\u{001B}[0m (618 ms, stream=true)",
        "WARN  GET  https://s-cdn.anthropic.com/images/612820.gif -> \u{001B}[33mfingerprinting beacon\u{001B}[0m (74 baseline + 2 extra fields)",
        "ERROR POST https://o1158394.ingest.sentry.io/api/45071234/envelope/ -> \u{001B}[31m429 Too Many Requests\u{001B}[0m"
    ].joined(separator: "\n")
    model.terminal.output = ScopedTerminalSession.stripANSI(model.terminal.rawOutput)

    return model
}

// MARK: - Existing Core UI Tests

@MainActor @Test func inspectorRenders() {
    _ = NSApplication.shared
    let model = Recorder()
    // Render only isolated detail and report views. No real sessions or trust prompts.
    let detail = NSHostingView(rootView: Details(model: model))
    detail.frame = NSRect(x: 0, y: 0, width: 500, height: 420)
    detail.layoutSubtreeIfNeeded()
    #expect(detail.fittingSize.width > 0)
    let reports = NSHostingView(rootView: Reports(model: model))
    reports.frame = NSRect(x: 0, y: 0, width: 950, height: 570)
    reports.layoutSubtreeIfNeeded()
    #expect(reports.fittingSize.height >= 460)
}

@Test func accessibleFilterText() {
    let source = "method == GET and duration > 20ms"
    let text = highlightedQuery(source)
    #expect(String(text.characters) == source)
    #expect(text.runs.count > 3)
}

@MainActor @Test func appearanceToggleCyclesAndRenders() {
    let previous = UserDefaults.standard.object(forKey: "appearance")
    defer {
        if let previous { UserDefaults.standard.set(previous, forKey: "appearance") }
        else { UserDefaults.standard.removeObject(forKey: "appearance") }
    }
    #expect(AppearanceMode.system.colorScheme == nil)
    #expect(AppearanceMode.light.colorScheme == .light)
    #expect(AppearanceMode.dark.colorScheme == .dark)
    #expect(AppearanceMode.system.toggled(from: .light) == .dark)
    #expect(AppearanceMode.system.toggled(from: .dark) == .light)
    #expect(AppearanceMode.light.toggled(from: .light) == .dark)
    #expect(AppearanceMode.dark.toggled(from: .dark) == .light)

    let model = Recorder()
    model.appearance = .light
    model.toggleAppearance(current: .light)
    #expect(model.appearance == .dark)
    #expect(UserDefaults.standard.string(forKey: "appearance") == "dark")

    _ = NSApplication.shared
    for mode in [AppearanceMode.light, AppearanceMode.dark] {
        let host = NSHostingView(rootView: Details(model: model).preferredColorScheme(mode.colorScheme))
        host.frame = NSRect(x: 0, y: 0, width: 500, height: 420)
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.width > 0)
    }
}

// MARK: - Unified Workspace Shell & Recorder State Tests

@Test func unifiedViewModeSidebarDestinationsAndTitles() {
    #expect(ViewMode.sidebarDestinations == [.visualize, .exchanges, .compare, .reports, .monitor])
    #expect(ViewMode.allCases.contains(.terminal))
    #expect(ViewMode.visualize.title == "Overview")
    #expect(ViewMode.exchanges.title == "Traffic")
    #expect(ViewMode.compare.title == "Compare")
    #expect(ViewMode.reports.title == "Audit & Export")
    #expect(ViewMode.monitor.title == "Connection Monitor")
    #expect(ViewMode.terminal.title == "Console")

    #expect(ViewMode.visualize.systemImage == "chart.bar.xaxis")
    #expect(ViewMode.exchanges.systemImage == "list.bullet.rectangle")
    #expect(ViewMode.compare.systemImage == "arrow.left.arrow.right")
    #expect(ViewMode.reports.systemImage == "doc.text.magnifyingglass")
    #expect(ViewMode.monitor.systemImage == "shield.lefthalf.filled")
    #expect(ViewMode.terminal.systemImage == "terminal")

    #expect(ViewMode.visualize.isTrafficDestination)
    #expect(ViewMode.exchanges.isTrafficDestination)
    #expect(ViewMode.compare.isTrafficDestination)
    #expect(!ViewMode.reports.isTrafficDestination)
    #expect(!ViewMode.monitor.isTrafficDestination)
    #expect(!ViewMode.terminal.isTrafficDestination)
}

@MainActor @Test func recorderWorkspaceStateAndElapsedFormatting() {
    let model = Recorder()
    #expect(model.recordingStartedAt == nil)
    #expect(model.requestClaudeWizard == false)
    #expect(model.showInspector == true)

    // Setting running populates recordingStartedAt; stopping clears it
    model.handleProcessLine(#"{"session":"sess-live-1","port":8899}"#)
    #expect(model.running == true)
    #expect(model.port == "8899")
    #expect(model.recordingStartedAt != nil)

    let now = Date()
    #expect(LiveRecordingStatusPill.formattedElapsed(since: nil, now: now) == "00:00")
    #expect(LiveRecordingStatusPill.formattedElapsed(since: now.addingTimeInterval(-65), now: now) == "01:05")
    #expect(LiveRecordingStatusPill.formattedElapsed(since: now.addingTimeInterval(-3661), now: now) == "1:01:01")

    model.stop()
    #expect(model.running == false)
    #expect(model.recordingStartedAt == nil)

    model.showInspector = false
    #expect(model.showInspector == false)

    model.requestClaudeWizard = true
    #expect(model.requestClaudeWizard == true)
}

@MainActor @Test func coloredExchangesTableRendersPopulatedAndEmptyStates() throws {
    let populated = try makeRichWorkspaceModel()
    let empty = Recorder()

    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let populatedRep = renderWorkspaceOffscreen(
            ExchangesTableView(
                model: populated,
                onLaunchWizard: {},
                onStartRecording: {},
                onCopyCommand: {}
            ),
            size: CGSize(width: 820, height: 420),
            colorScheme: scheme
        )
        #expect(populatedRep != nil)
        #expect((populatedRep?.pixelsWide ?? 0) >= 820)

        let emptyRep = renderWorkspaceOffscreen(
            ExchangesTableView(
                model: empty,
                onLaunchWizard: {},
                onStartRecording: {},
                onCopyCommand: {}
            ),
            size: CGSize(width: 820, height: 420),
            colorScheme: scheme
        )
        #expect(emptyRep != nil)
        #expect((emptyRep?.pixelsWide ?? 0) >= 820)
    }
}

@MainActor @Test func workspaceShellRendersFullWindowInLightAndDarkModes() throws {
    let model = try makeRichWorkspaceModel()
    let monitor = Monitor()
    monitor.info = """
    Transparent proxy status: Ready (metadata-only observation)
    Selected signed bundles: com.anthropic.claudefordesktop (3 helpers)
    Observed flows remain strictly in memory — zero payload capture.
    """

    let fullSize = CGSize(width: 1360, height: 820)

    // 1. Traffic workspace (with colored table, open Console Drawer, sidebar Wizard card, right Inspector) — Light & Dark
    model.viewMode = .exchanges
    model.showTerminalDrawer = true
    model.showInspector = true
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderWorkspaceOffscreen(
            Dashboard(model: model, monitor: monitor, allowAutoWizard: false),
            size: fullSize,
            colorScheme: scheme,
            snapshotFilename: "workspace-traffic-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 1360)
        #expect((rep?.pixelsHigh ?? 0) >= 820)
    }

    // 2. Integrated Audit & Export destination — Dark mode
    model.viewMode = .reports
    model.showTerminalDrawer = false
    let reportsRep = renderWorkspaceOffscreen(
        Dashboard(model: model, monitor: monitor, allowAutoWizard: false),
        size: fullSize,
        colorScheme: .dark,
        snapshotFilename: "workspace-reports-dark.png"
    )
    #expect(reportsRep != nil)
    #expect((reportsRep?.pixelsWide ?? 0) >= 1360)

    // 3. Integrated Connection Monitor destination — Dark mode
    model.viewMode = .monitor
    model.showTerminalDrawer = false
    let monitorRep = renderWorkspaceOffscreen(
        Dashboard(model: model, monitor: monitor, allowAutoWizard: false),
        size: fullSize,
        colorScheme: .dark,
        snapshotFilename: "workspace-monitor-dark.png"
    )
    #expect(monitorRep != nil)
    #expect((monitorRep?.pixelsWide ?? 0) >= 1360)

    // 4. Full Console tab & Overview destination smoke render
    model.viewMode = .terminal
    let consoleRep = renderWorkspaceOffscreen(
        Dashboard(model: model, monitor: monitor, allowAutoWizard: false),
        size: fullSize,
        colorScheme: .dark
    )
    #expect(consoleRep != nil)
}

@MainActor @Test func recorderSessionDeletionGuardsActiveSessionAndCleansLocalState() async throws {
    let model = try makeRichWorkspaceModel()
    model.running = true
    model.activeSessionID = "sess-2026-claude-a"
    model.session = "sess-2026-claude-b"

    // Active recording session cannot be deleted until stopped
    #expect(model.isActiveRecordingSession("sess-2026-claude-a"))
    #expect(!model.canDeleteSession("sess-2026-claude-a"))
    #expect(model.canDeleteSession("sess-2026-claude-b"))
    #expect(!model.canDeleteSession("   "))

    await model.deleteSession("sess-2026-claude-a")
    #expect(model.error.contains("Stop recording"))
    #expect(model.rows.contains(where: { $0.session == "sess-2026-claude-a" }))

    // Removing a non-active session clears its rows, scope, and selection cleanly
    let rowFromB = try #require(model.rows.first(where: { $0.session == "sess-2026-claude-b" }))
    model.selected = rowFromB.id
    model.removeSessionFromLocalState("sess-2026-claude-b")
    #expect(model.session == nil)
    #expect(model.selected == nil)
    #expect(!model.rows.contains(where: { $0.session == "sess-2026-claude-b" }))
    #expect(model.rows.contains(where: { $0.session == "sess-2026-claude-a" }))
    #expect(!model.sessions.contains("sess-2026-claude-b"))

    // Once recording stops, the previously active session becomes deletable
    model.stop()
    #expect(!model.isActiveRecordingSession("sess-2026-claude-a"))
    #expect(model.canDeleteSession("sess-2026-claude-a"))
}

@MainActor @Test func sessionLabelMetadataDecodingDisplayAndCleanup() throws {
    let json = #"""
    [
      {"session":"6e75f36bde8b0ff0","label":"Claude Code Cold Start","records":18,"first_time":1735640000000,"last_time":1735640050000},
      {"session":"aed07f7e75e7ad91","records":4}
    ]
    """#
    let decoded = try SessionMetadataRecord.decodeList(Data(json.utf8))
    #expect(decoded.count == 2)
    #expect(decoded[0].session == "6e75f36bde8b0ff0")
    #expect(decoded[0].label == "Claude Code Cold Start")
    #expect(decoded[0].records == 18)
    #expect(decoded[1].label == nil)

    let model = try makeRichWorkspaceModel()
    #expect(model.displayName(forSession: "sess-2026-claude-a") == "sess-2026-claude-a")
    #expect(model.pickerLabel(forSession: "sess-2026-claude-a") == "sess-2026-claude-a")

    model.applyLocalSessionLabel("  Before MCP\nUpdate  ", for: "sess-2026-claude-a")
    #expect(model.sessionLabel(for: "sess-2026-claude-a") == "Before MCP Update")
    #expect(model.displayName(forSession: "sess-2026-claude-a") == "Before MCP Update")
    #expect(model.pickerLabel(forSession: "sess-2026-claude-a") == "Before MCP Update (sess-202)")

    // Deleting a session cleans up its label too
    model.removeSessionFromLocalState("sess-2026-claude-a")
    #expect(model.sessionLabel(for: "sess-2026-claude-a") == nil)

    // Clearing with whitespace removes the label
    model.applyLocalSessionLabel("After MCP", for: "sess-2026-claude-b")
    #expect(model.sessionLabel(for: "sess-2026-claude-b") == "After MCP")
    model.applyLocalSessionLabel("   ", for: "sess-2026-claude-b")
    #expect(model.sessionLabel(for: "sess-2026-claude-b") == nil)
}
