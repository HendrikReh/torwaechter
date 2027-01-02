import AppKit
import SwiftUI

@main struct TorwaechterApp: App {
    @StateObject private var monitor = Monitor()
    @StateObject private var model = Recorder()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("Torwächter", id: "traffic") {
            Dashboard(model: model, monitor: monitor)
                .preferredColorScheme(model.appearance.colorScheme)
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                    monitor.stop()
                    model.shutdown()
                }
        }
        .defaultSize(width: 1360, height: 820)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About Torwächter") {
                    openWindow(id: "about")
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
        }

        Window("About Torwächter", id: "about") {
            AboutView()
                .preferredColorScheme(model.appearance.colorScheme)
        }
        .windowResizability(.contentSize)

        Window("Connection monitor", id: "monitor") {
            MonitoringView(monitor: monitor)
                .preferredColorScheme(model.appearance.colorScheme)
        }

        Window("Reports & Export", id: "reports") {
            Reports(model: model)
                .preferredColorScheme(model.appearance.colorScheme)
        }

        Window("Exchange", id: "detail") {
            Details(model: model)
                .frame(minWidth: 480, minHeight: 420)
                .preferredColorScheme(model.appearance.colorScheme)
        }

        MenuBarExtra("Torwächter", systemImage: model.running ? "record.circle.fill" : "shield") {
            Button("Show Workspace") {
                openWindow(id: "traffic")
                NSApp.activate(ignoringOtherApps: true)
            }
            if model.running {
                Button("Stop Recording") { model.stop() }
            } else {
                Button("Set Up New App…") {
                    openWindow(id: "traffic")
                    NSApp.activate(ignoringOtherApps: true)
                    model.requestClaudeWizard = true
                }
                if !model.savedProfiles.isEmpty {
                    Menu("Record Profile") {
                        ForEach(model.savedProfiles) { profile in
                            Button {
                                model.applyAppProfile(profile)
                                model.markProfileUsed(id: profile.id)
                                openWindow(id: "traffic")
                                NSApp.activate(ignoringOtherApps: true)
                                model.start()
                            } label: {
                                Label(profile.name, systemImage: profile.targetKind.systemImage)
                            }
                        }
                    }
                }
                Button("Record / Edit Profile…") {
                    openWindow(id: "traffic")
                    NSApp.activate(ignoringOtherApps: true)
                    model.requestRecordSetup = true
                }
            }
            Button("Connection Monitor…") {
                openWindow(id: "traffic")
                NSApp.activate(ignoringOtherApps: true)
                model.viewMode = .monitor
            }
            Divider()
            Menu("Appearance") {
                ForEach(AppearanceMode.allCases, id: \.self) { mode in
                    Button {
                        model.appearance = mode
                    } label: {
                        Label(mode.title + (model.appearance == mode ? " ✓" : ""), systemImage: mode.systemImage)
                    }
                }
            }
            Divider()
            Button("About Torwächter") {
                openWindow(id: "about")
                NSApp.activate(ignoringOtherApps: true)
            }
            Button("Quit") { model.shutdown(); NSApp.terminate(nil) }
        }
    }
}

struct Details: View {
    @ObservedObject var model: Recorder
    var body: some View {
        DetailInspector(model: model)
    }
}

// MARK: - Unified Single-Window Pro Workspace Dashboard

struct Dashboard: View {
    @ObservedObject var model: Recorder
    @ObservedObject var monitor: Monitor

    @Environment(\.openWindow) var openWindow
    @Environment(\.colorScheme) private var colorScheme
    @State private var setup = false
    @State private var showWizard = false
    @State private var profilePendingDeletion: AppProfile?
    @State private var sessionPendingDeletion: String?
    @State private var sessionPendingRename: String?
    @State private var renameDraft = ""
    @State private var copiedCommand = false
    @State private var copyCommandResetTask: Task<Void, Never>?

    private let iTermAvailable = ScopedLauncher.isITermInstalled()

    init(
        model: Recorder,
        monitor: Monitor = Monitor(),
        allowAutoWizard: Bool = false
    ) {
        self.model = model
        self.monitor = monitor
    }

    static func buildFilterSuggestions(for apps: [AppStat]) -> [String] {
        var suggestions: [String] = []
        for app in apps where !app.app.isEmpty && app.app != "Unattributed" {
            let escaped = app.app
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            suggestions.append(#"app == "\#(escaped)""#)
            if suggestions.count == 2 { break }
        }
        suggestions.append(contentsOf: [
            "response.status >= 400",
            "privacy.category == fingerprinting",
            "method == GET",
            "method == POST",
            "duration > 500ms",
            "coverage == tunnel",
            "text matches event"
        ])
        return suggestions
    }

    private var filterSuggestions: [String] {
        Self.buildFilterSuggestions(for: model.allApps)
    }

    private var totalFindingCount: Int {
        let fromRows = model.rows.reduce(0) { $0 + $1.findings.count }
        let fromHosts = model.effectiveStats.hosts.reduce(0) { $0 + $1.findings }
        return max(fromRows, fromHosts)
    }

    private var isConsoleActive: Bool {
        model.showTerminalDrawer || model.viewMode == .terminal
    }

    var body: some View {
        NavigationSplitView {
            sidebarView
                .navigationSplitViewColumnWidth(min: 232, ideal: 254, max: 280)
        } detail: {
            workspaceDetailArea
        }
        .toolbar {
            workspaceToolbar
        }
        .sheet(isPresented: $showWizard) {
            ClaudeCodeWizardSheet(
                model: model,
                isPresented: $showWizard,
                onOpenConnectionMonitor: { model.viewMode = .monitor },
                onRunInConsole: {
                    model.showTerminalDrawer = true
                    model.runInScopedTerminal()
                }
            )
        }
        .sheet(isPresented: $setup) {
            RecordSetupSheet(model: model, isPresented: $setup)
        }
        .alert(
            "Delete Session?",
            isPresented: Binding(
                get: { sessionPendingDeletion != nil },
                set: { if !$0 { sessionPendingDeletion = nil } }
            ),
            presenting: sessionPendingDeletion
        ) { sid in
            Button("Delete Session", role: .destructive) {
                sessionPendingDeletion = nil
                Task { await model.deleteSession(sid) }
            }
            Button("Cancel", role: .cancel) {
                sessionPendingDeletion = nil
            }
        } message: { sid in
            Text("Permanently delete session “\(model.displayName(forSession: sid))” and all of its recorded exchanges and payloads from the local encrypted database? This cannot be undone.")
        }
        .alert(
            "Delete Profile?",
            isPresented: Binding(
                get: { profilePendingDeletion != nil },
                set: { if !$0 { profilePendingDeletion = nil } }
            ),
            presenting: profilePendingDeletion
        ) { profile in
            Button("Delete Profile", role: .destructive) {
                profilePendingDeletion = nil
                model.deleteAppProfile(id: profile.id)
            }
            Button("Cancel", role: .cancel) {
                profilePendingDeletion = nil
            }
        } message: { profile in
            Text("Permanently remove saved profile “\(profile.name)”? Previously recorded sessions and exchanges will not be affected.")
        }
        .alert(
            "Rename Session",
            isPresented: Binding(
                get: { sessionPendingRename != nil },
                set: { if !$0 { sessionPendingRename = nil } }
            ),
            presenting: sessionPendingRename
        ) { sid in
            TextField("Session label (e.g. Baseline — Cold Start)", text: $renameDraft)
            Button("Save") {
                let draft = renameDraft
                sessionPendingRename = nil
                Task { await model.renameSession(sid, to: draft) }
            }
            if model.sessionLabel(for: sid) != nil {
                Button("Clear Label") {
                    sessionPendingRename = nil
                    Task { await model.renameSession(sid, to: "") }
                }
            }
            Button("Cancel", role: .cancel) {
                sessionPendingRename = nil
            }
        } message: { sid in
            Text("Set a friendly display name for session \(sid). Stored in your local encrypted database; the immutable session ID stays unchanged.")
        }
        .onAppear {
            if model.requestClaudeWizard {
                model.requestClaudeWizard = false
                showWizard = true
            }
            if model.requestRecordSetup {
                model.requestRecordSetup = false
                openRecordSetup()
            }
        }
        .onChange(of: model.requestClaudeWizard) { _, requested in
            if requested {
                model.requestClaudeWizard = false
                showWizard = true
            }
        }
        .onChange(of: model.requestRecordSetup) { _, requested in
            if requested {
                model.requestRecordSetup = false
                openRecordSetup()
            }
        }
        .onDisappear {
            copyCommandResetTask?.cancel()
        }
        .task {
            while !Task.isCancelled {
                await model.reload()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    // MARK: - Left Navigation Sidebar

    private var sidebarView: some View {
        List {
            Section {
                ForEach(ViewMode.sidebarDestinations) { destination in
                    workspaceDestinationRow(destination)
                }
            } header: {
                sidebarSectionHeader("Workspace")
            }

            Section {
                if model.savedProfiles.isEmpty {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("No saved app profiles yet")
                            .font(.caption)
                            .foregroundStyle(colorScheme == .dark ? Color.white.opacity(0.58) : Color.secondary)
                        Button {
                            showWizard = true
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "plus.circle")
                                    .font(.system(size: 11, weight: .semibold))
                                Text("Set Up App…")
                                    .font(.caption.weight(.semibold))
                            }
                            .foregroundStyle(Color.accentColor)
                        }
                        .buttonStyle(.plain)
                        .help("Open the guided setup wizard to configure any macOS app, CLI tool, or starter template")
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                } else {
                    ForEach(model.savedProfiles) { profile in
                        SidebarProfileRow(
                            profile: profile,
                            isActive: model.activeProfileID == profile.id,
                            isRunning: model.running,
                            onOpenSetup: {
                                openProfileEditor(profile)
                            },
                            onStartRecording: {
                                startRecording(profile: profile)
                            }
                        )
                        .contextMenu {
                            Button("Start Recording", systemImage: "play.fill") {
                                startRecording(profile: profile)
                            }
                            .disabled(model.running)

                            Button("Edit Profile…", systemImage: "pencil") {
                                openProfileEditor(profile)
                            }

                            Button("Duplicate Profile", systemImage: "doc.on.doc") {
                                model.duplicateAppProfile(id: profile.id)
                            }

                            Divider()

                            Button("Delete Profile…", systemImage: "trash", role: .destructive) {
                                profilePendingDeletion = profile
                            }
                        }
                    }
                }
            } header: {
                sidebarSectionHeader("Profiles")
            }

            Section {
                SidebarRowButton(
                    title: "All Apps",
                    systemImage: "square.grid.2x2",
                    selected: model.selectedApp == nil && model.viewMode.isTrafficDestination,
                    trailingText: model.effectiveStats.records > 0 ? ByteFormatter.format(model.effectiveStats.totalBytes) : nil,
                    findingCount: 0
                ) {
                    model.selectedApp = nil
                    if !model.viewMode.isTrafficDestination {
                        model.viewMode = .exchanges
                    }
                    Task { await model.reload(force: true) }
                }

                ForEach(model.allApps) { app in
                    SidebarRowButton(
                        title: app.app,
                        systemImage: appSystemImage(for: app.app),
                        selected: model.selectedApp == app.app,
                        trailingText: ByteFormatter.format(app.totalBytes),
                        findingCount: app.findings
                    ) {
                        model.selectedApp = (model.selectedApp == app.app) ? nil : app.app
                        if !model.viewMode.isTrafficDestination {
                            model.viewMode = .exchanges
                        }
                        Task { await model.reload(force: true) }
                    }
                }
            } header: {
                sidebarSectionHeader("Apps")
            }

            Section {
                SidebarRowButton(
                    title: "All recent traffic",
                    systemImage: "tray.full",
                    selected: model.session == nil && model.viewMode.isTrafficDestination,
                    trailingText: nil,
                    findingCount: 0
                ) {
                    model.session = nil
                    Task { await model.reload(force: true) }
                }

                ForEach(model.sessions, id: \.self) { s in
                    let isActive = model.isActiveRecordingSession(s)
                    let displayTitle = model.displayName(forSession: s)
                    let hasLabel = model.sessionLabel(for: s) != nil
                    SidebarRowButton(
                        title: displayTitle,
                        systemImage: isActive ? "record.circle" : "clock",
                        selected: model.session == s,
                        trailingText: isActive ? "Live" : nil,
                        findingCount: 0
                    ) {
                        model.session = (model.session == s) ? nil : s
                        Task { await model.reload(force: true) }
                    }
                    .help(hasLabel
                          ? "\(displayTitle) (\(s)) — Click to filter; right-click to rename or delete"
                          : (isActive
                             ? "Active recording session (\(s)) — right-click to rename; stop recording before deleting"
                             : "Click to filter by this session; right-click to rename or delete"))
                    .contextMenu {
                        Button("Rename Session…", systemImage: "pencil") {
                            renameDraft = model.sessionLabel(for: s) ?? ""
                            sessionPendingRename = s
                        }
                        if hasLabel {
                            Button("Clear Label", systemImage: "arrow.uturn.backward") {
                                Task { await model.renameSession(s, to: "") }
                            }
                        }
                        Divider()
                        Button("Delete Session…", systemImage: "trash", role: .destructive) {
                            sessionPendingDeletion = s
                        }
                        .disabled(isActive)
                        if isActive {
                            Text("Stop recording before deleting this session")
                        }
                    }
                }
            } header: {
                sidebarSectionHeader("Sessions")
            }

            Section {
                if model.saved.isEmpty {
                    Text("No saved filters")
                        .font(.caption)
                        .foregroundStyle(colorScheme == .dark ? Color.white.opacity(0.58) : Color.secondary)
                } else {
                    ForEach(model.saved, id: \.self) { query in
                        Button {
                            model.filter = query
                            if !model.viewMode.isTrafficDestination {
                                model.viewMode = .exchanges
                            }
                            Task { await model.reload(force: true) }
                        } label: {
                            Text(highlightedQuery(query, scheme: colorScheme))
                                .font(.system(.caption, design: .monospaced))
                                .lineLimit(2)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 2)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Apply filter " + query)
                        .help("Click to apply filter; right-click to remove")
                        .contextMenu {
                            Button("Remove Filter", role: .destructive) {
                                model.removeSavedFilter(query)
                            }
                        }
                    }
                }
            } header: {
                sidebarSectionHeader("Saved Filters")
            }
        }
        .listStyle(.sidebar)
        .scrollContentBackground(.hidden)
        .background(TorwaechterTheme.elevatedBackground(for: colorScheme))
        .safeAreaInset(edge: .top, spacing: 0) {
            VStack(spacing: 0) {
                TorwaechterSidebarHeader(running: model.running)
                Divider()
            }
            .background(TorwaechterTheme.elevatedBackground(for: colorScheme))
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Divider()
                wizardLaunchCard
                    .padding(.horizontal, 10)
                    .padding(.vertical, 10)
                Divider()
                Button {
                    openWindow(id: "about")
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "info.circle")
                            .font(.caption)
                        Text("Version \(AboutInfo.appVersion)")
                            .font(.caption)
                        Spacer()
                        Text("About")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("About Torwächter")
            }
            .background(TorwaechterTheme.elevatedBackground(for: colorScheme))
        }
    }

    private func sidebarSectionHeader(_ title: String) -> some View {
        Text(title.uppercased())
            .font(.system(size: 10, weight: .semibold))
            .tracking(0.6)
            .foregroundStyle(colorScheme == .dark ? Color.white.opacity(0.48) : Color.secondary)
    }

    @ViewBuilder
    private func workspaceDestinationRow(_ destination: ViewMode) -> some View {
        let isSelected = (model.viewMode == destination)
        let unselectedIcon = colorScheme == .dark ? Color.white.opacity(0.68) : Color.secondary
        let primaryText = colorScheme == .dark ? Color.white.opacity(isSelected ? 0.98 : 0.90) : Color.primary
        Button {
            model.viewMode = destination
        } label: {
            HStack(spacing: 7) {
                Image(systemName: destination.systemImage)
                    .font(.system(size: 12.5, weight: isSelected ? .semibold : .medium))
                    .foregroundStyle(isSelected ? Color.accentColor : unselectedIcon)
                    .frame(width: 18, alignment: .center)

                Text(destination.title)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                    .foregroundStyle(primaryText)
                    .lineLimit(1)

                Spacer(minLength: 4)

                switch destination {
                case .visualize:
                    if model.effectiveStats.records > 0 {
                        Text("\(model.effectiveStats.records)")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                    }
                case .exchanges:
                    if totalFindingCount > 0 {
                        let warn = TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                        HStack(spacing: 3) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 8.5))
                            Text("\(totalFindingCount)")
                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                .monospacedDigit()
                        }
                        .foregroundStyle(warn)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(TorwaechterTheme.badgeFill(warn, scheme: colorScheme), in: Capsule())
                        .overlay(
                            Capsule()
                                .strokeBorder(TorwaechterTheme.badgeStroke(warn, scheme: colorScheme), lineWidth: 0.75)
                        )
                        .help("\(totalFindingCount) privacy/telemetry findings detected")
                    } else if !model.visibleRows.isEmpty {
                        Text("\(model.visibleRows.count)")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                case .compare:
                    if model.sessions.count >= 2 {
                        Text("\(model.sessions.count)")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 5.5)
                            .padding(.vertical, 1.5)
                            .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                    }
                case .monitor:
                    if monitor.isActive {
                        let green = TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
                        HStack(spacing: 4) {
                            Circle()
                                .fill(green)
                                .frame(width: 6, height: 6)
                            Text("Active")
                                .font(.system(size: 9.5, weight: .semibold))
                        }
                        .foregroundStyle(green)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(TorwaechterTheme.badgeFill(green, scheme: colorScheme), in: Capsule())
                    }
                case .reports, .terminal:
                    EmptyView()
                }
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 4.5)
            .background(
                isSelected ? Color.accentColor.opacity(colorScheme == .dark ? 0.22 : 0.14) : Color.clear,
                in: RoundedRectangle(cornerRadius: 7, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(
                        isSelected ? Color.accentColor.opacity(colorScheme == .dark ? 0.35 : 0.22) : Color.clear,
                        lineWidth: 0.75
                    )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private var wizardLaunchCard: some View {
        Button {
            showWizard = true
        } label: {
            HStack(spacing: 7) {
                ZStack {
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme))
                        .frame(width: 26, height: 26)
                    Image(systemName: "wand.and.stars")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(Color.accentColor)
                }
                VStack(alignment: .leading, spacing: 1.5) {
                    Text("Set Up New App…")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text("Any macOS app, CLI, or template")
                        .font(.system(size: 9.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.88)
                }
                Spacer(minLength: 2)
                Image(systemName: "chevron.right")
                    .font(.system(size: 9.5, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 7)
            .padding(.vertical, 8)
            .background(
                TorwaechterTheme.cardBackground(for: colorScheme),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.accentColor.opacity(colorScheme == .dark ? 0.08 : 0.04))
                    .allowsHitTesting(false)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.accentColor.opacity(colorScheme == .dark ? 0.34 : 0.24), lineWidth: 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Open the guided setup wizard to configure any macOS app, CLI tool, or starter template")
    }

    // MARK: - Native Top Toolbar

    @ToolbarContentBuilder
    private var workspaceToolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            if model.running {
                LiveRecordingStatusPill(
                    port: model.port,
                    startedAt: model.recordingStartedAt
                )
                Button {
                    model.stop()
                } label: {
                    Label("Stop", systemImage: "stop.fill")
                }
                .tint(.red)
                .keyboardShortcut("r")
                .help("Stop the local recording proxy (⌘R)")
            } else {
                Button {
                    openRecordSetup()
                } label: {
                    Label("Record", systemImage: "record.circle")
                }
                .keyboardShortcut("r")
                .help("Configure and start a local recording session (⌘R)")
            }

            Button {
                showWizard = true
            } label: {
                Label("Setup Wizard", systemImage: "wand.and.stars")
            }
            .help("Set up a new app profile or starter template")
        }

        ToolbarItemGroup(placement: .automatic) {
            if model.running || !model.rows.isEmpty {
                Button(model.paused ? "Resume" : "Freeze", systemImage: model.paused ? "play.fill" : "pause") {
                    model.paused.toggle()
                    if !model.paused {
                        Task { await model.reload(force: true) }
                    }
                }
                .tint(model.paused ? .orange : nil)
                .help(model.paused
                      ? "Resume live updates in the traffic views"
                      : "Freeze the live display while recording continues in the background")
            }

            Button {
                if model.viewMode == .terminal {
                    model.viewMode = .exchanges
                    model.showTerminalDrawer = true
                } else {
                    model.showTerminalDrawer.toggle()
                }
            } label: {
                Label(
                    isConsoleActive ? "Hide Console" : "Console",
                    systemImage: "rectangle.bottomthird.inset.filled"
                )
                .foregroundStyle(isConsoleActive ? Color.accentColor : Color.primary)
            }
            .keyboardShortcut("j")
            .help("Toggle the dual-mode Console Drawer (Scoped Terminal + Live Traffic Log) (⌘J)")

            if model.viewMode.isTrafficDestination {
                Button {
                    model.showInspector.toggle()
                } label: {
                    Label(
                        model.showInspector ? "Hide Inspector" : "Show Inspector",
                        systemImage: "sidebar.trailing"
                    )
                    .foregroundStyle(model.showInspector ? Color.accentColor : Color.primary)
                }
                .help(model.showInspector ? "Hide the right exchange inspector pane" : "Show the right exchange inspector pane")

                Button {
                    openWindow(id: "detail")
                } label: {
                    Label("Pop Out Inspector", systemImage: "macwindow.on.rectangle")
                }
                .help("Open the selected exchange inspector in a separate window")
            }

            Button {
                model.toggleAppearance(current: colorScheme)
            } label: {
                Label(
                    colorScheme == .dark ? "Light Theme" : "Dark Theme",
                    systemImage: colorScheme == .dark ? "sun.max" : "moon"
                )
            }
            .help("Switch between light and dark theme")
            .accessibilityLabel("Toggle light and dark theme")
        }
    }

    // MARK: - Workspace Detail Area (Center + Toggleable Right Inspector)

    @ViewBuilder
    private var workspaceDetailArea: some View {
        if model.viewMode.isTrafficDestination && model.showInspector {
            HSplitView {
                centerWorkspacePane
                    .frame(minWidth: 560, idealWidth: 740, maxWidth: .infinity, maxHeight: .infinity)
                    .layoutPriority(1)
                DetailInspector(model: model)
                    .frame(minWidth: 320, idealWidth: 380, maxWidth: 420, maxHeight: .infinity)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            centerWorkspacePane
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: - Center Workspace Pane

    @ViewBuilder
    private var centerWorkspacePane: some View {
        switch model.viewMode {
        case .visualize, .exchanges, .compare:
            trafficWorkspacePane
        case .reports:
            nonTrafficWorkspacePane {
                Reports(model: model)
            }
        case .monitor:
            nonTrafficWorkspacePane {
                MonitoringView(monitor: monitor, onOpenTraffic: { model.viewMode = .exchanges })
            }
        case .terminal:
            ConsoleDrawerView(
                model: model,
                terminal: model.terminal,
                initialTab: .terminal,
                compact: false,
                onExpandToTab: nil,
                onClose: {
                    model.viewMode = .exchanges
                    model.showTerminalDrawer = false
                },
                onStartRecording: openRecordSetup
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    @ViewBuilder
    private func nonTrafficWorkspacePane<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        if model.showTerminalDrawer {
            VSplitView {
                content()
                    .frame(minHeight: 280, maxHeight: .infinity)
                ConsoleDrawerView(
                    model: model,
                    terminal: model.terminal,
                    initialTab: .terminal,
                    compact: true,
                    onExpandToTab: {
                        model.showTerminalDrawer = false
                        model.viewMode = .terminal
                    },
                    onClose: {
                        model.showTerminalDrawer = false
                    },
                    onStartRecording: openRecordSetup
                )
                .frame(minHeight: 170, idealHeight: 225, maxHeight: 400)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            content()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var trafficWorkspacePane: some View {
        VStack(alignment: .leading, spacing: 0) {
            trafficTopFilterBar
            Divider()

            if model.paused {
                frozenFeedBanner
            }

            Group {
                if model.showTerminalDrawer {
                    VSplitView {
                        activePrimaryCenterView
                            .frame(minHeight: 240, maxHeight: .infinity)
                        ConsoleDrawerView(
                            model: model,
                            terminal: model.terminal,
                            initialTab: .terminal,
                            compact: true,
                            onExpandToTab: {
                                model.showTerminalDrawer = false
                                model.viewMode = .terminal
                            },
                            onClose: {
                                model.showTerminalDrawer = false
                            },
                            onStartRecording: openRecordSetup
                        )
                        .frame(minHeight: 170, idealHeight: 225, maxHeight: 400)
                    }
                } else {
                    activePrimaryCenterView
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()
            compactBottomStatusBar
        }
        .background(TorwaechterTheme.canvasBackground(for: colorScheme))
    }

    // MARK: - Top Filter Bar (Traffic Views)

    private var trafficTopFilterBar: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: model.viewMode.systemImage)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(Color.accentColor)
                    Text(model.viewMode.title)
                        .font(.system(size: 13, weight: .semibold))
                }
                .fixedSize()

                if let app = model.selectedApp {
                    ActiveScopeChip(label: "App: \(app)") {
                        model.selectedApp = nil
                        Task { await model.reload(force: true) }
                    }
                }
                if let sid = model.session {
                    let isActive = model.isActiveRecordingSession(sid)
                    ActiveScopeChip(label: "Session: \(model.displayName(forSession: sid))") {
                        model.session = nil
                        Task { await model.reload(force: true) }
                    }
                    .contextMenu {
                        Button("Rename Session…", systemImage: "pencil") {
                            renameDraft = model.sessionLabel(for: sid) ?? ""
                            sessionPendingRename = sid
                        }
                        Button("Delete Session…", systemImage: "trash", role: .destructive) {
                            sessionPendingDeletion = sid
                        }
                        .disabled(isActive)
                    }
                }

                Spacer(minLength: 8)

                if model.running {
                    LiveRecordingStatusPill(
                        port: model.port,
                        startedAt: model.recordingStartedAt
                    )
                }

                Menu {
                    Button("Set Up New App…", systemImage: "wand.and.stars") {
                        showWizard = true
                    }
                    Button("Record / Edit Profile…", systemImage: "slider.horizontal.3") {
                        openRecordSetup()
                    }
                    Divider()
                    Button(isConsoleActive ? "Hide Console Drawer" : "Show Console Drawer", systemImage: "rectangle.bottomthird.inset.filled") {
                        model.showTerminalDrawer.toggle()
                    }
                    Button(model.showInspector ? "Hide Inspector" : "Show Inspector", systemImage: "sidebar.trailing") {
                        model.showInspector.toggle()
                    }
                    if let sid = model.session {
                        Divider()
                        Button("Rename Selected Session…", systemImage: "pencil") {
                            renameDraft = model.sessionLabel(for: sid) ?? ""
                            sessionPendingRename = sid
                        }
                        Button("Delete Selected Session…", systemImage: "trash", role: .destructive) {
                            sessionPendingDeletion = sid
                        }
                        .disabled(model.isActiveRecordingSession(sid))
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("Workspace actions & profile setup")
            }

            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField(
                        "Filter exchanges (e.g. host == example.com and response.status >= 400)",
                        text: $model.filter
                    )
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5, design: .monospaced))
                    .accessibilityHint("Enter a field, operator and value. Join conditions with and.")
                    .textInputSuggestions {
                        ForEach(filterSuggestions.filter { $0.hasPrefix(model.filter) }, id: \.self) { Text($0) }
                    }
                    .onSubmit {
                        model.error = ""
                        Task { await model.reload(force: true) }
                    }
                    if !model.filter.isEmpty {
                        Button {
                            model.filter = ""
                            Task { await model.reload(force: true) }
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help("Clear filter")
                    }
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
                .background(
                    TorwaechterTheme.cardBackground(for: colorScheme),
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                )

                if !model.filter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Button("Apply") {
                        model.error = ""
                        Task { await model.reload(force: true) }
                    }
                    .controlSize(.small)
                    .buttonStyle(.bordered)
                    .help("Apply the current filter query (or press Return)")

                    Button("Save") {
                        model.save()
                    }
                    .controlSize(.small)
                    .buttonStyle(.bordered)
                    .help("Save this filter query to the sidebar")
                }

                Menu {
                    ForEach(filterSuggestions, id: \.self) { q in
                        Button(q) {
                            model.filter = q
                            Task { await model.reload(force: true) }
                        }
                    }
                    Divider()
                    Button("Save filter") { model.save() }
                        .disabled(model.filter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                } label: {
                    Label("Presets", systemImage: "line.3.horizontal.decrease.circle")
                        .font(.caption.weight(.medium))
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
                .help("Filter suggestions and save current filter")
                .accessibilityLabel("Filter suggestions and saved filters")

                HelpPopoverButton(
                    title: "Filter Query Syntax",
                    message: "Filter exchanges with field, operator, and value clauses joined by `and`. Press Return or click Apply to run.",
                    tip: "Examples: host == example.com · response.status >= 400 · privacy.category == fingerprinting · duration > 500ms · method == POST"
                )
            }

            let trimmedFilter = model.filter.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedFilter.isEmpty {
                HStack(spacing: 6) {
                    Text("QUERY")
                        .font(.system(size: 9.5, weight: .bold))
                        .tracking(0.5)
                        .foregroundStyle(.secondary)
                    Text(highlightedQuery(trimmedFilter, scheme: colorScheme))
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 4)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 3.5)
                .background(
                    TorwaechterTheme.subtleTint(for: colorScheme),
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                )
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(.bar)
    }

    private var frozenFeedBanner: some View {
        HStack(spacing: 8) {
            Image(systemName: "pause.circle.fill")
                .foregroundStyle(.orange)
            Text("Live feed frozen — recording continues in background")
                .font(.caption.weight(.medium))
            Spacer()
            Button("Resume") {
                model.paused = false
                Task { await model.reload(force: true) }
            }
            .controlSize(.small)
            .buttonStyle(.bordered)
            .help("Resume live updates in the traffic views")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.35), lineWidth: 0.75)
        )
        .padding(.horizontal, 14)
        .padding(.top, 8)
    }

    // MARK: - Bottom Status & Quick-Launch Bar

    private var compactBottomStatusBar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                HStack(spacing: 5) {
                    Circle()
                        .fill(model.running ? Color.red : Color.secondary.opacity(0.55))
                        .frame(width: 6.5, height: 6.5)
                    Text(model.running ? "127.0.0.1:\(model.port)" : "Idle")
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .monospacedDigit()
                        .fixedSize()
                }
                .padding(.horizontal, 7)
                .padding(.vertical, 2.5)
                .background(
                    (model.running ? Color.red : Color.secondary).opacity(0.12),
                    in: Capsule()
                )
                .help(model.running
                      ? "Local loopback proxy listening on 127.0.0.1:\(model.port)"
                      : "Proxy is idle — press ⌘R or open Setup Wizard to start recording")

                if let expiry = model.expires {
                    TimelineView(.periodic(from: .now, by: 30)) { context in
                        let status = CertificateExpiryStatus.evaluate(expires: expiry, now: context.date)
                        let prefix = (status?.isExpired == true) ? "Cert expired " : "Cert expires "
                        let color: Color = switch status {
                        case .expired: .red
                        case .expiringSoon: .orange
                        default: .secondary
                        }
                        HStack(spacing: 4) {
                            Image(systemName: status?.isExpired == true ? "exclamationmark.shield.fill" : "lock.shield")
                                .font(.system(size: 10))
                            Text(prefix + expiry.formatted(date: .omitted, time: .shortened))
                                .font(.system(size: 10.5, weight: .medium))
                        }
                        .foregroundStyle(color)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                        .fixedSize()
                        .help("Ephemeral 24-hour inspection certificate expiry (stored in memory/Application Support only, never in Keychain)")
                    }
                }

                Text(model.message)
                    .font(.caption)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .textSelection(.enabled)
                    .foregroundStyle(.secondary)
                    .frame(minWidth: 40, alignment: .leading)

                Spacer(minLength: 8)

                Text("\(model.visibleRows.count) / \(max(model.effectiveStats.records, model.visibleRows.count))")
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                    .overlay(
                        Capsule()
                            .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 0.75)
                    )
                    .fixedSize()
                    .help("Shown exchanges matching current filters out of recorded exchanges")
            }

            if model.running || model.rootURL != nil {
                HStack(spacing: 6) {
                    if let url = model.rootURL {
                        Button("Show Certificate", systemImage: "doc.text") {
                            NSWorkspace.shared.activateFileViewerSelecting([url])
                        }
                        .controlSize(.small)
                        .fixedSize()
                        .help("Reveal temporary session certificate PEM in Finder (env vars only — never install in Keychain)")
                    }
                    if model.running {
                        Button(
                            copiedCommand ? "Copied Command" : "Copy Launch Command",
                            systemImage: copiedCommand ? "checkmark" : "doc.on.doc"
                        ) {
                            copyScopedLaunchCommand()
                        }
                        .controlSize(.small)
                        .fixedSize()
                        .help("Copy the scoped proxy environment variables and launch command")

                        Button("Run in Console", systemImage: "terminal") {
                            model.runInScopedTerminal()
                        }
                        .controlSize(.small)
                        .fixedSize()
                        .help("Launch the target inside Torwächter's built-in Console Drawer")

                        if iTermAvailable {
                            Button("iTerm2", systemImage: "arrow.up.forward.app") {
                                let command = model.scopedLaunchCommand
                                Task {
                                    if let err = await ScopedLauncher.openScopedITerm(command: command) {
                                        model.error = err
                                    }
                                }
                            }
                            .controlSize(.small)
                            .fixedSize()
                            .help("Open scoped command in a new iTerm2 window")
                        }

                        Button("Terminal.app", systemImage: "apple.terminal") {
                            let command = model.scopedLaunchCommand
                            Task {
                                if let err = await ScopedLauncher.openScopedTerminal(command: command) {
                                    model.error = err
                                }
                            }
                        }
                        .controlSize(.small)
                        .fixedSize()
                        .help("Open scoped command in macOS Terminal.app")
                    }
                    Spacer(minLength: 4)
                }
            }

            if let expiry = model.expires {
                TimelineView(.periodic(from: .now, by: 30)) { context in
                    if let status = CertificateExpiryStatus.evaluate(expires: expiry, now: context.date),
                       let warning = status.warningMessage {
                        Label(
                            warning,
                            systemImage: status.isExpired ? "exclamationmark.shield.fill" : "clock.badge.exclamationmark"
                        )
                        .font(.caption)
                        .foregroundStyle(status.isExpired ? .red : .orange)
                        .textSelection(.enabled)
                    }
                }
            }
            if model.lostRecords > 0 {
                Label(
                    "Recording incomplete: \(model.lostRecords) \(model.lostRecords == 1 ? "exchange" : "exchanges") could not be saved.",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .font(.caption)
                .monospacedDigit()
                .foregroundStyle(.red)
                .textSelection(.enabled)
            }
            if !model.error.isEmpty {
                Text(model.error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }
        }
        .font(.caption)
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .background(.bar)
    }

    @ViewBuilder
    private var activePrimaryCenterView: some View {
        switch model.viewMode {
        case .visualize:
            VisualizeView(
                model: model,
                onLaunchWizard: { showWizard = true },
                onStartRecording: openRecordSetup
            )
        case .exchanges:
            ExchangesTableView(
                model: model,
                onLaunchWizard: { showWizard = true },
                onStartRecording: openRecordSetup,
                onCopyCommand: copyScopedLaunchCommand
            )
        case .compare:
            CompareView(model: model, onStartRecording: openRecordSetup)
        case .reports:
            Reports(model: model)
        case .monitor:
            MonitoringView(monitor: monitor, onOpenTraffic: { model.viewMode = .exchanges })
        case .terminal:
            ConsoleDrawerView(
                model: model,
                terminal: model.terminal,
                initialTab: .terminal,
                compact: false,
                onExpandToTab: nil,
                onClose: {
                    model.viewMode = .exchanges
                    model.showTerminalDrawer = false
                },
                onStartRecording: openRecordSetup
            )
        }
    }

    private func copyScopedLaunchCommand() {
        ScopedLauncher.copyToPasteboard(model.scopedLaunchCommand)
        copiedCommand = true
        copyCommandResetTask?.cancel()
        copyCommandResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            copiedCommand = false
        }
    }

    private func openRecordSetup() {
        if let active = model.activeProfile {
            model.applyAppProfile(active)
        } else if !model.appLabel.isEmpty {
            model.loadProfile(for: model.appLabel)
        }
        copiedCommand = false
        copyCommandResetTask?.cancel()
        setup = true
    }

    private func openProfileEditor(_ profile: AppProfile) {
        model.applyAppProfile(profile)
        copiedCommand = false
        copyCommandResetTask?.cancel()
        setup = true
    }

    private func startRecording(profile: AppProfile) {
        guard !model.running else { return }
        model.applyAppProfile(profile)
        model.markProfileUsed(id: profile.id)
        model.start()
    }

    private func appSystemImage(for appName: String) -> String {
        if let matched = model.savedProfiles.first(where: {
            $0.name.caseInsensitiveCompare(appName) == .orderedSame
        }) {
            return matched.targetKind.systemImage
        }
        return "macwindow"
    }
}

// MARK: - Live Recording Status Pill (Toolbar & Header)

struct LiveRecordingStatusPill: View {
    @Environment(\.colorScheme) private var colorScheme
    let port: String
    let startedAt: Date?

    static func formattedElapsed(since start: Date?, now: Date) -> String {
        guard let start else { return "00:00" }
        let totalSeconds = max(0, Int(now.timeIntervalSince(start)))
        let hours = totalSeconds / 3600
        let minutes = (totalSeconds % 3600) / 60
        let seconds = totalSeconds % 60
        if hours > 0 {
            return String(format: "%d:%02d:%02d", hours, minutes, seconds)
        }
        return String(format: "%02d:%02d", minutes, seconds)
    }

    var body: some View {
        let crimson = Color(red: 0.90, green: 0.22, blue: 0.26)
        TimelineView(.periodic(from: .now, by: 1)) { context in
            HStack(spacing: 6) {
                Circle()
                    .fill(crimson)
                    .frame(width: 7, height: 7)
                Text("127.0.0.1:\(port)")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                Text("·")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(crimson.opacity(0.65))
                Text(Self.formattedElapsed(since: startedAt, now: context.date))
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
            }
            .foregroundStyle(crimson)
            .padding(.horizontal, 9)
            .padding(.vertical, 3.5)
            .background(TorwaechterTheme.badgeFill(crimson, scheme: colorScheme), in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(TorwaechterTheme.badgeStroke(crimson, scheme: colorScheme), lineWidth: 0.85)
            )
            .fixedSize()
        }
        .help("Live loopback recording active on 127.0.0.1:\(port)")
    }
}

// MARK: - Upgraded Colored Exchanges Table View

struct ExchangesTableView: View {
    @ObservedObject var model: Recorder
    var onLaunchWizard: () -> Void = {}
    var onStartRecording: () -> Void
    var onCopyCommand: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    private var hasActiveFilterOrScope: Bool {
        !model.filter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || model.selectedApp != nil
            || model.session != nil
    }

    var body: some View {
        if model.visibleRows.isEmpty {
            Group {
                if hasActiveFilterOrScope {
                    ContentUnavailableView {
                        Label("No matching exchanges", systemImage: "line.3.horizontal.decrease.circle")
                    } description: {
                        Text("No recorded exchanges match your active filter or sidebar scope.")
                    } actions: {
                        Button("Clear Filter & Scope") {
                            model.filter = ""
                            model.selectedApp = nil
                            model.session = nil
                            Task { await model.reload(force: true) }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else if model.running {
                    ContentUnavailableView {
                        Label("Listening on 127.0.0.1:\(model.port) — Waiting for traffic", systemImage: "antenna.radiowaves.left.and.right")
                    } description: {
                        Text("Launch your target process with Torwächter's scoped proxy settings to begin capturing exchanges.")
                    } actions: {
                        Button("Run in Console", systemImage: "terminal") {
                            model.runInScopedTerminal()
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Copy Launch Command", systemImage: "doc.on.doc") {
                            onCopyCommand()
                        }
                        Button("Setup Wizard…", systemImage: "wand.and.stars") {
                            onLaunchWizard()
                        }
                    }
                } else {
                    ContentUnavailableView {
                        Label("Idle · Nothing is being recorded yet", systemImage: "list.bullet.rectangle")
                    } description: {
                        Text("Choose a saved App Profile or set up any macOS app, CLI tool, or local proxy to start a consent-based session.")
                    } actions: {
                        Button("Set Up New App…", systemImage: "wand.and.stars") {
                            onLaunchWizard()
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Record / Edit Profile…", systemImage: "record.circle") {
                            onStartRecording()
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(TorwaechterTheme.canvasBackground(for: colorScheme))
        } else {
            Table(model.visibleRows, selection: $model.selected) {
                TableColumn("Method") { r in
                    ProMethodPill(method: r.method)
                }
                .width(min: 54, ideal: 60, max: 68)

                TableColumn("App") { r in
                    if let app = r.client?.app, !app.isEmpty {
                        HStack(spacing: 4) {
                            Image(systemName: appSystemImage(for: app))
                                .font(.system(size: 9))
                                .foregroundStyle(.secondary)
                            Text(app)
                                .font(.system(size: 10.5, weight: .medium))
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(
                            TorwaechterTheme.subtleTint(for: colorScheme),
                            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                        )
                    } else {
                        Text("—")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .width(min: 68, ideal: 82, max: 104)

                TableColumn("Destination") { r in
                    VStack(alignment: .leading, spacing: 2.5) {
                        HStack(spacing: 5) {
                            Text(r.host)
                                .font(.system(size: 12, weight: .semibold))
                                .lineLimit(1)
                            if !r.findings.isEmpty {
                                CategoryBadge(category: r.primaryCategory)
                                if r.findings.count > 1 {
                                    let accent = TorwaechterTheme.categoryColor(r.primaryCategory, scheme: colorScheme)
                                    Text("+\(r.findings.count - 1)")
                                        .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                                        .monospacedDigit()
                                        .foregroundStyle(accent)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
                                }
                            }
                        }
                        Text(r.path.isEmpty ? r.coverage : r.path)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                .width(min: 155, ideal: 192)

                TableColumn("↑ / ↓") { r in
                    HStack(spacing: 3) {
                        Text("↑\(ByteFormatter.format(r.requestBytes))")
                            .foregroundStyle(.secondary)
                        Text("↓\(ByteFormatter.format(r.responseBytes))")
                            .foregroundStyle(.primary.opacity(0.85))
                    }
                    .font(.system(size: 10, design: .monospaced))
                    .monospacedDigit()
                    .lineLimit(1)
                    .help("Outbound request bytes / Inbound response bytes")
                }
                .width(min: 92, ideal: 102, max: 124)

                TableColumn("Status") { r in
                    ProStatusBadge(status: r.status, tier: r.visibilityTier)
                        .help(r.status == 0 ? r.visibilityTier.explanation : "HTTP status \(r.status)")
                }
                .width(min: 44, ideal: 48, max: 58)

                TableColumn("Time") { r in
                    ProLatencyBadge(ms: r.duration)
                }
                .width(min: 52, ideal: 58, max: 66)
            }
            .contextMenu(forSelectionType: Row.ID.self) { ids in
                if let row = ids.first.flatMap({ id in model.visibleRows.first(where: { $0.id == id }) }) ?? model.current {
                    Button("Filter by \(row.host)", systemImage: "line.3.horizontal.decrease.circle") {
                        model.applyHostFilter(row.host)
                    }
                    if !model.savedProfiles.isEmpty {
                        Divider()
                        if let active = model.activeProfile {
                            Button("Inspect \(row.host) in “\(active.name)”", systemImage: "plus.circle") {
                                addHostToProfile(row.host, profile: active)
                            }
                            if model.savedProfiles.count > 1 {
                                Menu("Add Host to Profile", systemImage: "folder.badge.plus") {
                                    ForEach(model.savedProfiles) { profile in
                                        Button {
                                            addHostToProfile(row.host, profile: profile)
                                        } label: {
                                            Label(profile.name, systemImage: profile.targetKind.systemImage)
                                        }
                                    }
                                }
                            }
                        } else {
                            Menu("Add Host to Profile", systemImage: "folder.badge.plus") {
                                ForEach(model.savedProfiles) { profile in
                                    Button {
                                        addHostToProfile(row.host, profile: profile)
                                    } label: {
                                        Label(profile.name, systemImage: profile.targetKind.systemImage)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func addHostToProfile(_ host: String, profile: AppProfile) {
        guard let normalized = AppProfile.normalizeHost(host) else { return }
        _ = model.addHost(normalized, toProfileID: profile.id)
        if model.running {
            model.message = "Added \(normalized) to “\(profile.name)” — restart recording for TLS inspection to take effect"
        } else {
            model.message = "Added \(normalized) to “\(profile.name)” — takes effect on next recording"
        }
    }

    private func appSystemImage(for appName: String) -> String {
        if let matched = model.savedProfiles.first(where: {
            $0.name.caseInsensitiveCompare(appName) == .orderedSame
        }) {
            return matched.targetKind.systemImage
        }
        return "macwindow"
    }
}

// MARK: - Sidebar Helper Views

private struct SidebarProfileRow: View {
    @Environment(\.colorScheme) private var colorScheme
    let profile: AppProfile
    let isActive: Bool
    let isRunning: Bool
    let onOpenSetup: () -> Void
    let onStartRecording: () -> Void

    var body: some View {
        let primaryText = colorScheme == .dark ? Color.white.opacity(isActive ? 0.98 : 0.88) : Color.primary
        let leadingIcon = isActive
            ? Color.accentColor
            : (colorScheme == .dark ? Color.white.opacity(0.62) : Color.secondary)
        let playAccent = isRunning
            ? Color.secondary.opacity(0.45)
            : (colorScheme == .dark ? Color(red: 0.32, green: 0.84, blue: 0.54) : Color(red: 0.09, green: 0.55, blue: 0.30))

        HStack(spacing: 6) {
            Button(action: onOpenSetup) {
                HStack(spacing: 7) {
                    Image(systemName: profile.targetKind.systemImage)
                        .font(.system(size: 12, weight: isActive ? .semibold : .medium))
                        .foregroundStyle(leadingIcon)
                        .frame(width: 17, alignment: .center)

                    Text(profile.name)
                        .font(.system(size: 12.5, weight: isActive ? .semibold : .regular))
                        .foregroundStyle(primaryText)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    if isActive {
                        Circle()
                            .fill(Color.accentColor)
                            .frame(width: 5.5, height: 5.5)
                    }

                    Spacer(minLength: 2)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Click to review or edit “\(profile.name)”; click ▶ to start recording")

            Button(action: onStartRecording) {
                Image(systemName: "play.fill")
                    .font(.system(size: 9.5, weight: .bold))
                    .foregroundStyle(playAccent)
                    .frame(width: 22, height: 20)
                    .background(
                        isRunning
                            ? TorwaechterTheme.subtleTint(for: colorScheme)
                            : TorwaechterTheme.badgeFill(playAccent, scheme: colorScheme),
                        in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 5, style: .continuous)
                            .strokeBorder(
                                isRunning
                                    ? TorwaechterTheme.hairline(for: colorScheme)
                                    : TorwaechterTheme.badgeStroke(playAccent, scheme: colorScheme),
                                lineWidth: 0.75
                            )
                    )
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(isRunning)
            .accessibilityLabel("Start recording " + profile.name)
            .help(isRunning
                  ? "Stop the current recording before starting another profile"
                  : "Start recording with “\(profile.name)”")
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 3.5)
        .background(
            isActive ? Color.accentColor.opacity(colorScheme == .dark ? 0.22 : 0.14) : Color.clear,
            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(
                    isActive ? Color.accentColor.opacity(colorScheme == .dark ? 0.35 : 0.22) : Color.clear,
                    lineWidth: 0.75
                )
        )
    }
}

private struct SidebarRowButton: View {
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    let systemImage: String
    let selected: Bool
    let trailingText: String?
    let findingCount: Int
    let action: () -> Void

    var body: some View {
        let primaryText = colorScheme == .dark ? Color.white.opacity(selected ? 0.98 : 0.88) : Color.primary
        let secondaryIcon = selected
            ? Color.accentColor
            : (colorScheme == .dark ? Color.white.opacity(0.58) : Color.secondary)
        let trailingTone = colorScheme == .dark ? Color.white.opacity(0.56) : Color.secondary

        Button(action: action) {
            HStack(spacing: 7) {
                Image(systemName: systemImage)
                    .font(.system(size: 12, weight: selected ? .semibold : .medium))
                    .foregroundStyle(secondaryIcon)
                    .frame(width: 17, alignment: .center)
                Text(title)
                    .font(.system(size: 12.5, weight: selected ? .semibold : .regular))
                    .foregroundStyle(primaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                if findingCount > 0 {
                    let warn = TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                    Text("\(findingCount)")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .monospacedDigit()
                        .padding(.horizontal, 5.5)
                        .padding(.vertical, 1)
                        .background(TorwaechterTheme.badgeFill(warn, scheme: colorScheme), in: Capsule())
                        .foregroundStyle(warn)
                        .help("\(findingCount) privacy or telemetry \(findingCount == 1 ? "finding" : "findings") detected for this app")
                }
                if let trailingText {
                    Text(trailingText)
                        .font(.system(size: 10.5, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(trailingTone)
                }
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 3.5)
            .background(
                selected ? Color.accentColor.opacity(colorScheme == .dark ? 0.22 : 0.14) : Color.clear,
                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct ActiveScopeChip: View {
    @Environment(\.colorScheme) private var colorScheme
    let label: String
    let onClear: () -> Void

    var body: some View {
        HStack(spacing: 4) {
            Text(label)
                .font(.caption.bold())
            Button(action: onClear) {
                Image(systemName: "xmark.circle.fill")
                    .font(.caption2)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme), in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(TorwaechterTheme.badgeStroke(.accentColor, scheme: colorScheme), lineWidth: 0.75)
        )
        .foregroundStyle(Color.accentColor)
        .help("Active scope: \(label). Click × to clear.")
    }
}

func highlightedQuery(_ query: String) -> AttributedString {
    JSONSyntaxHighlighter.highlightFilterQuery(query, scheme: .dark)
}

func highlightedQuery(_ query: String, scheme: ColorScheme) -> AttributedString {
    JSONSyntaxHighlighter.highlightFilterQuery(query, scheme: scheme)
}
