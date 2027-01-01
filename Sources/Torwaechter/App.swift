import SwiftUI

@main struct TorwaechterApp: App {
    @StateObject private var monitor = Monitor()
    @StateObject private var model = Recorder()
    @Environment(\.openWindow) private var openWindow
    var body: some Scene {
        Window("Torwächter", id: "traffic") {
            Dashboard(model: model)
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
            MonitoringView(monitor: monitor).preferredColorScheme(model.appearance.colorScheme)
        }
        Window("Reports & Export", id: "reports") {
            Reports(model: model).preferredColorScheme(model.appearance.colorScheme)
        }
        Window("Exchange", id: "detail") {
            Details(model: model).frame(minWidth: 480, minHeight: 420).preferredColorScheme(model.appearance.colorScheme)
        }
        MenuBarExtra("Torwächter", systemImage: model.running ? "record.circle.fill" : "shield") {
            Button("Show Traffic") { openWindow(id: "traffic"); NSApp.activate(ignoringOtherApps: true) }
            if model.running {
                Button("Stop Recording") { model.stop() }
            } else {
                Button("Start Recording…") {
                    openWindow(id: "traffic")
                    NSApp.activate(ignoringOtherApps: true)
                    model.requestRecordSetup = true
                }
            }
            Button("Connection monitor…") {
                openWindow(id: "monitor")
                NSApp.activate(ignoringOtherApps: true)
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

struct Dashboard: View {
    @ObservedObject var model: Recorder
    @Environment(\.openWindow) var openWindow
    @Environment(\.colorScheme) private var colorScheme
    @State private var setup = false
    @State private var copiedCommand = false
    @State private var copyCommandResetTask: Task<Void, Never>?

    private let filterSuggestions = [
        "app == \"Claude Code\"",
        "process == claude",
        "privacy.category == fingerprinting",
        "response.status >= 400",
        "method == GET",
        "method == POST",
        "duration > 500ms",
        "coverage == tunnel",
        "text matches event"
    ]

    var body: some View {
        NavigationSplitView {
            List {
                Section("Apps") {
                    SidebarRowButton(
                        title: "All Apps",
                        systemImage: "square.grid.2x2",
                        selected: model.selectedApp == nil,
                        trailingText: model.effectiveStats.records > 0 ? ByteFormatter.format(model.effectiveStats.totalBytes) : nil,
                        findingCount: 0
                    ) {
                        model.selectedApp = nil
                        Task { await model.reload(force: true) }
                    }

                    ForEach(model.allApps) { app in
                        SidebarRowButton(
                            title: app.app,
                            systemImage: app.app == "Claude Code" ? "terminal" : "app.fill",
                            selected: model.selectedApp == app.app,
                            trailingText: ByteFormatter.format(app.totalBytes),
                            findingCount: app.findings
                        ) {
                            model.selectedApp = (model.selectedApp == app.app) ? nil : app.app
                            Task { await model.reload(force: true) }
                        }
                    }
                }

                Section("Sessions") {
                    SidebarRowButton(
                        title: "All recent traffic",
                        systemImage: "tray.full",
                        selected: model.session == nil,
                        trailingText: nil,
                        findingCount: 0
                    ) {
                        model.session = nil
                        Task { await model.reload(force: true) }
                    }

                    ForEach(model.sessions, id: \.self) { s in
                        SidebarRowButton(
                            title: s,
                            systemImage: "clock",
                            selected: model.session == s,
                            trailingText: nil,
                            findingCount: 0
                        ) {
                            model.session = (model.session == s) ? nil : s
                            Task { await model.reload(force: true) }
                        }
                    }
                }

                Section("Saved filters") {
                    if model.saved.isEmpty {
                        Text("No saved filters")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(model.saved, id: \.self) { query in
                            Button {
                                model.filter = query
                                Task { await model.reload(force: true) }
                            } label: {
                                Text(highlightedQuery(query)).font(.system(.caption, design: .monospaced))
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
                }
            }
            .safeAreaInset(edge: .top, spacing: 0) {
                VStack(spacing: 0) {
                    TorwaechterSidebarHeader(running: model.running)
                    Divider()
                }
                .background(.bar)
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(spacing: 0) {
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
                        }
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("About Torwächter")
                }
            }
            .navigationSplitViewColumnWidth(min: 210, ideal: 255)
        } content: {
            VStack(alignment: .leading, spacing: 0) {
                // Top Mode Switcher + Shared Filter Bar (.bar chrome header)
                VStack(spacing: 8) {
                    HStack(spacing: 10) {
                        Picker("View mode", selection: $model.viewMode) {
                            ForEach(ViewMode.allCases) { mode in
                                Label(mode.title, systemImage: mode.systemImage).tag(mode)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .frame(maxWidth: 360)

                        if let app = model.selectedApp {
                            ActiveScopeChip(label: "App: \(app)") {
                                model.selectedApp = nil
                                Task { await model.reload(force: true) }
                            }
                        }
                        if let sid = model.session {
                            ActiveScopeChip(label: "Session: \(sid)") {
                                model.session = nil
                                Task { await model.reload(force: true) }
                            }
                        }
                        Spacer()
                    }

                    HStack(spacing: 8) {
                        HStack(spacing: 6) {
                            Image(systemName: "magnifyingglass")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            TextField("Filter exchanges (e.g. app == \"Claude Code\" and privacy.category == fingerprinting)", text: $model.filter)
                                .textFieldStyle(.plain)
                                .font(.callout)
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
                            Color(nsColor: .controlBackgroundColor),
                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(Color.primary.opacity(0.12), lineWidth: 1)
                        )

                        if !model.filter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Button("Apply") {
                                model.error = ""
                                Task { await model.reload(force: true) }
                            }
                            .controlSize(.small)
                            .buttonStyle(.bordered)
                            .help("Apply the current filter query (or press Return)")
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
                            tip: "Examples: host == api.anthropic.com · response.status >= 400 · privacy.category == fingerprinting · duration > 500ms · app == \"Claude Code\" and method == POST"
                        )
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(.bar)

                Divider()

                if model.paused {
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

                // Active Center View Mode (with optional resizable bottom Scoped Terminal drawer)
                Group {
                    if model.viewMode == .terminal {
                        ScopedTerminalView(
                            model: model,
                            terminal: model.terminal,
                            onStartRecording: openRecordSetup
                        )
                    } else if model.showTerminalDrawer {
                        VSplitView {
                            activePrimaryCenterView
                                .frame(minHeight: 240, maxHeight: .infinity)
                            ScopedTerminalView(
                                model: model,
                                terminal: model.terminal,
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
                            .frame(minHeight: 150, idealHeight: 210, maxHeight: 380)
                        }
                    } else {
                        activePrimaryCenterView
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                Divider()

                // Bottom Status & Scoped Launch Bar (.bar chrome footer)
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(model.running ? Color.red : Color.secondary.opacity(0.6))
                                .frame(width: 7, height: 7)
                            Text(model.running ? "127.0.0.1:\(model.port)" : "Idle")
                                .font(.caption.weight(.medium))
                                .monospacedDigit()
                                .fixedSize()
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(
                            (model.running ? Color.red : Color.secondary).opacity(0.12),
                            in: Capsule()
                        )
                        .help(model.running
                              ? "Local loopback proxy listening on 127.0.0.1:\(model.port)"
                              : "Proxy is idle — press ⌘R to start recording")

                        if let expiry = model.expires {
                            TimelineView(.periodic(from: .now, by: 30)) { context in
                                let status = CertificateExpiryStatus.evaluate(expires: expiry, now: context.date)
                                let prefix = (status?.isExpired == true) ? "Expired " : "Expires "
                                let color: Color = switch status {
                                case .expired: .red
                                case .expiringSoon: .orange
                                default: .secondary
                                }
                                Text(prefix + expiry.formatted(date: .abbreviated, time: .shortened))
                                    .foregroundStyle(color)
                                    .fixedSize()
                                    .help("Ephemeral 24-hour inspection certificate expiry (stored in memory/Application Support only, never in Keychain)")
                            }
                        }
                        Text(model.message)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                            .foregroundStyle(.secondary)
                        Spacer(minLength: 8)
                        Text("\(model.visibleRows.count) / \(max(model.effectiveStats.records, model.visibleRows.count))")
                            .font(.caption.weight(.medium).monospacedDigit())
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(.quaternary.opacity(0.55), in: Capsule())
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
                                .help("Reveal the temporary session certificate PEM in Finder (for env vars only — do not install in Keychain)")
                            }
                            if model.running {
                                if model.rootURL != nil {
                                    Divider()
                                        .frame(height: 14)
                                        .padding(.horizontal, 2)
                                }
                                Button(copiedCommand ? "Copied Command" : "Copy Launch Command", systemImage: copiedCommand ? "checkmark" : "doc.on.doc") {
                                    copyScopedLaunchCommand()
                                }
                                .controlSize(.small)
                                .fixedSize()
                                .help("Copy the scoped proxy environment variables and launch command to the clipboard")
                                Button("Run in Scoped Terminal", systemImage: "terminal") {
                                    model.runInScopedTerminal()
                                }
                                .controlSize(.small)
                                .fixedSize()
                                .help("Launch the target inside Torwächter's built-in console drawer")
                                Button("Terminal.app", systemImage: "arrow.up.forward.app") {
                                    let command = model.scopedLaunchCommand
                                    Task {
                                        if let err = await ScopedLauncher.openScopedTerminal(command: command) {
                                            model.error = err
                                        }
                                    }
                                }
                                .controlSize(.small)
                                .fixedSize()
                                .help("Open in external macOS Terminal.app")
                            }
                            Spacer()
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
                .padding(.vertical, 9)
                .background(.bar)
            }
            .navigationSplitViewColumnWidth(min: 520, ideal: 680)
        } detail: {
            DetailInspector(model: model)
                .navigationSplitViewColumnWidth(min: 320, ideal: 420)
        }
        .toolbar {
            Button {
                if model.running {
                    model.stop()
                } else {
                    openRecordSetup()
                }
            } label: {
                Label(model.running ? "Stop" : "Record", systemImage: model.running ? "stop.fill" : "record.circle")
                    .foregroundStyle(model.running ? Color.red : Color.primary)
            }
            .tint(model.running ? .red : nil)
            .keyboardShortcut("r")
            .help(model.running ? "Stop the local recording proxy (⌘R)" : "Configure and start a local recording session (⌘R)")

            Button(model.paused ? "Resume feed" : "Freeze feed", systemImage: model.paused ? "play.fill" : "pause") {
                model.paused.toggle()
                if !model.paused {
                    Task { await model.reload(force: true) }
                }
            }
            .disabled(!model.running && model.rows.isEmpty)
            .help(model.paused
                  ? "Resume live updates in the traffic views"
                  : "Freeze the display while recording continues in the background")

            Button("Reports & Export", systemImage: "chart.bar.doc.horizontal") { openWindow(id: "reports") }
                .help("Open session audit, diff comparison, and sanitized export tools")

            Button("Connection monitor", systemImage: "shield") { openWindow(id: "monitor") }
                .help("Open passive Network Extension connection monitor (metadata only, no payload capture)")

            Button(
                model.showTerminalDrawer ? "Hide Terminal Drawer" : "Terminal Drawer",
                systemImage: "rectangle.bottomthird.inset.filled"
            ) {
                if model.viewMode == .terminal {
                    model.viewMode = .visualize
                    model.showTerminalDrawer = true
                } else {
                    model.showTerminalDrawer.toggle()
                }
            }
            .keyboardShortcut("j")
            .help("Toggle the built-in Scoped Terminal drawer beneath the active view (⌘J)")

            Button("Pop Out Inspector", systemImage: "macwindow.on.rectangle") { openWindow(id: "detail") }
                .help("Open the selected exchange inspector in a separate window")

            Button(
                colorScheme == .dark ? "Light theme" : "Dark theme",
                systemImage: colorScheme == .dark ? "sun.max" : "moon"
            ) {
                model.toggleAppearance(current: colorScheme)
            }
            .help("Switch between light and dark theme")
            .accessibilityLabel("Toggle light and dark theme")
        }
        .sheet(isPresented: $setup) {
            RecordSetupSheet(model: model, isPresented: $setup)
        }
        .onAppear {
            if model.requestRecordSetup {
                model.requestRecordSetup = false
                openRecordSetup()
            }
        }
        .onChange(of: model.requestRecordSetup) { _, requested in
            if requested {
                model.requestRecordSetup = false
                openRecordSetup()
            }
        }
        .task {
            while !Task.isCancelled {
                await model.reload()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    @ViewBuilder
    private var activePrimaryCenterView: some View {
        switch model.viewMode {
        case .visualize:
            VisualizeView(model: model, onStartRecording: openRecordSetup)
        case .exchanges:
            ExchangesTableView(
                model: model,
                onStartRecording: openRecordSetup,
                onCopyCommand: copyScopedLaunchCommand
            )
        case .compare:
            CompareView(model: model, onStartRecording: openRecordSetup)
        case .terminal:
            ScopedTerminalView(
                model: model,
                terminal: model.terminal,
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
        if model.appLabel.isEmpty && model.hosts.isEmpty {
            model.applyPreset(.claudeDesktop)
        } else {
            model.loadProfile(for: model.appLabel)
        }
        copiedCommand = false
        copyCommandResetTask?.cancel()
        setup = true
    }
}

// MARK: - Exchanges Table View

private struct ExchangesTableView: View {
    @ObservedObject var model: Recorder
    var onStartRecording: () -> Void
    var onCopyCommand: () -> Void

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
                        Button("Run in Scoped Terminal", systemImage: "terminal") {
                            model.runInScopedTerminal()
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Copy Launch Command", systemImage: "doc.on.doc") {
                            onCopyCommand()
                        }
                    }
                } else {
                    ContentUnavailableView {
                        Label("No recorded exchanges yet", systemImage: "list.bullet.rectangle")
                    } description: {
                        Text("Start a local loopback recording session to inspect HTTP/HTTPS exchanges from apps you choose.")
                    } actions: {
                        Button("Record Local Session…", systemImage: "record.circle") {
                            onStartRecording()
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(nsColor: .windowBackgroundColor))
        } else {
            Table(model.visibleRows, selection: $model.selected) {
                TableColumn("Method") { r in
                    HTTPMethodBadge(method: r.method)
                }.width(min: 66, ideal: 78)
                TableColumn("App") { r in
                    Text(r.client?.app ?? "—")
                        .font(.caption)
                        .foregroundStyle(r.client == nil ? .secondary : .primary)
                        .lineLimit(1)
                }.width(min: 80, ideal: 105)
                TableColumn("Destination") { r in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Text(r.host).fontWeight(.medium).lineLimit(1)
                            if !r.findings.isEmpty {
                                CategoryBadge(category: r.primaryCategory)
                            }
                        }
                        Text(r.path.isEmpty ? r.coverage : r.path)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                TableColumn("↑ / ↓") { r in
                    Text("\(ByteFormatter.format(r.requestBytes)) / \(ByteFormatter.format(r.responseBytes))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .help("Outbound request bytes / Inbound response bytes")
                }.width(min: 100, ideal: 125)
                TableColumn("Status") { r in
                    Text(r.status == 0 ? "—" : String(r.status))
                        .foregroundStyle(r.status >= 400 || r.visibilityTier == .tlsFailed || r.visibilityTier == .tunnelError ? Color.red : Color.primary)
                        .monospacedDigit()
                        .help(r.status == 0 ? r.visibilityTier.explanation : "HTTP status \(r.status)")
                }.width(52)
                TableColumn("Time") { r in
                    Text("\(r.duration) ms").monospacedDigit()
                }.width(72)
            }
        }
    }
}

// MARK: - Sidebar Helper Views

private struct SidebarRowButton: View {
    let title: String
    let systemImage: String
    let selected: Bool
    let trailingText: String?
    let findingCount: Int
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Label(title, systemImage: systemImage)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                if findingCount > 0 {
                    Text("\(findingCount)")
                        .font(.caption2.bold().monospacedDigit())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.orange.opacity(0.2), in: Capsule())
                        .foregroundStyle(.orange)
                        .help("\(findingCount) privacy or telemetry \(findingCount == 1 ? "finding" : "findings") detected for this app")
                }
                if let trailingText {
                    Text(trailingText)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 3)
            .background(
                selected ? Color.accentColor.opacity(0.18) : Color.clear,
                in: RoundedRectangle(cornerRadius: 6)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

private struct ActiveScopeChip: View {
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
        .background(Color.accentColor.opacity(0.15), in: Capsule())
        .foregroundStyle(Color.accentColor)
        .help("Active scope: \(label). Click × to clear.")
    }
}

func highlightedQuery(_ query: String) -> AttributedString {
    var output = AttributedString()
    var slot = 0
    for (index, token) in query.split(separator: " ", omittingEmptySubsequences: false).enumerated() {
        if index > 0 { output += AttributedString(" ") }
        var fragment = AttributedString(String(token))
        if token == "and" {
            fragment.foregroundColor = Color.secondary
            slot = 0
        } else if !token.isEmpty {
            fragment.foregroundColor = slot == 0 ? Color.accentColor : slot == 1 ? Color.purple : Color.primary
            slot += 1
        }
        output += fragment
    }
    return output
}
