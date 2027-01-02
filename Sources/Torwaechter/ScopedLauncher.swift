import AppKit
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Scoped Launch Presets

struct LaunchPresetDefaults: Sendable, Equatable {
    let appLabel: String
    let profile: String
    let hosts: String
    let certMode: CertMode
    let tunnelWithoutUA: String
    let defaultCommand: String
}

enum LaunchPresetKind: String, CaseIterable, Sendable, Identifiable {
    case claudeDesktop
    case claudeCode
    case custom

    var id: String { rawValue }

    var title: String {
        switch self {
        case .claudeDesktop: "Claude for Mac"
        case .claudeCode: "Claude Code (CLI)"
        case .custom: "Custom / Pick App…"
        }
    }

    var systemImage: String {
        switch self {
        case .claudeCode: "terminal"
        case .claudeDesktop: "desktopcomputer"
        case .custom: "app.badge"
        }
    }

    var defaults: LaunchPresetDefaults {
        switch self {
        case .claudeCode:
            LaunchPresetDefaults(
                appLabel: "Claude Code",
                profile: "audit",
                hosts: "api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com,statsig.anthropic.com,o1158394.ingest.sentry.io",
                certMode: .ca,
                tunnelWithoutUA: "",
                defaultCommand: "claude"
            )
        case .claudeDesktop:
            LaunchPresetDefaults(
                appLabel: "Claude",
                profile: "audit",
                hosts: "api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com",
                certMode: .leaf,
                tunnelWithoutUA: "api.anthropic.com",
                defaultCommand: "/Applications/Claude.app/Contents/MacOS/Claude"
            )
        case .custom:
            LaunchPresetDefaults(
                appLabel: "",
                profile: "audit",
                hosts: "",
                certMode: .ca,
                tunnelWithoutUA: "",
                defaultCommand: ""
            )
        }
    }
}

// MARK: - Scoped Command Builder & Explicit Terminal Launcher

enum ScopedLauncher {
    static func shellQuote(_ value: String) -> String {
        if value.isEmpty { return "''" }
        let safe = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "/._-:=+@"))
        if value.unicodeScalars.allSatisfy({ safe.contains($0) }) {
            return value
        }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Resolves a `.app` bundle path to its inner executable path if needed.
    static func resolvedExecutablePath(for selectedPath: String) -> String {
        let trimmed = selectedPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        if trimmed.hasSuffix(".app") {
            let url = URL(fileURLWithPath: trimmed)
            if let bundleExec = Bundle(url: url)?.executableURL?.path {
                return bundleExec
            }
            let appName = url.deletingPathExtension().lastPathComponent
            return url.appending(path: "Contents/MacOS/\(appName)").path
        }
        return trimmed
    }

    /// Generates the exact per-process scoped launch command without touching system proxy or Keychain trust.
    static func launchCommand(
        port: String,
        certPath: String?,
        certMode: CertMode,
        preset: LaunchPresetKind,
        customTarget: String = "",
        proxyMode: ProxyMode = .forward
    ) -> String {
        let cleanPort = port.trimmingCharacters(in: .whitespacesAndNewlines)
        // The port is interpolated unquoted into a shell command; accept only a valid TCP port
        // and canonicalize with String(portNum) so leading zeros are normalized.
        let validPort: String = {
            guard !cleanPort.isEmpty,
                  cleanPort.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let portNum = UInt16(cleanPort),
                  portNum > 0 else {
                return "8877"
            }
            return String(portNum)
        }()
        let proxyURL = "http://127.0.0.1:\(validPort)"

        if proxyMode == .reverse {
            let target: String
            switch preset {
            case .claudeCode:
                target = "claude"
            case .claudeDesktop:
                target = shellQuote(LaunchPresetKind.claudeDesktop.defaults.defaultCommand)
            case .custom:
                let resolved = resolvedExecutablePath(for: customTarget)
                target = resolved.isEmpty ? "<your-cli-or-app-binary>" : shellQuote(resolved)
            }
            return "ANTHROPIC_BASE_URL=\(proxyURL) \(target)"
        }

        var parts = [
            "HTTP_PROXY=\(proxyURL)",
            "HTTPS_PROXY=\(proxyURL)"
        ]

        if let certPath, !certPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let quotedCert = shellQuote(certPath)
            parts.append("NODE_EXTRA_CA_CERTS=\(quotedCert)")
            parts.append("SSL_CERT_FILE=\(quotedCert)")
        }

        let target: String
        switch preset {
        case .claudeCode:
            target = "claude"
        case .claudeDesktop:
            target = "\(shellQuote(LaunchPresetKind.claudeDesktop.defaults.defaultCommand)) --proxy-server=\(proxyURL)"
        case .custom:
            let resolved = resolvedExecutablePath(for: customTarget)
            target = resolved.isEmpty ? "<your-cli-or-app-binary>" : shellQuote(resolved)
        }
        parts.append(target)
        return parts.joined(separator: " ")
    }

    @MainActor static func copyToPasteboard(_ command: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(command, forType: .string)
    }

    /// Checks whether iTerm2 is installed in standard Applications directories or registered with LaunchServices.
    static func isITermInstalled() -> Bool {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let paths = [
            "/Applications/iTerm.app",
            "\(home)/Applications/iTerm.app"
        ]
        for path in paths {
            var isDirectory: ObjCBool = false
            if fm.fileExists(atPath: path, isDirectory: &isDirectory), isDirectory.boolValue {
                return true
            }
        }
        return NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.googlecode.iterm2") != nil
    }

    /// Explicitly opens a new iTerm2 window with the scoped command ONLY when invoked by the user clicking the button.
    static func openScopedITerm(command: String) async -> String? {
        await Task.detached(priority: .userInitiated) {
            let script = """
            on run argv
                tell application "iTerm"
                    activate
                    create window with default profile
                    tell current session of current window
                        write text (item 1 of argv)
                    end tell
                end tell
            end run
            """
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", script, "--", command]
            let pipe = Pipe()
            process.standardError = pipe
            do {
                try process.run()
                let errData = pipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                if process.terminationStatus != 0 {
                    let err = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                    return err.isEmpty ? "Could not open iTerm2." : err
                }
                return nil
            } catch {
                return error.localizedDescription
            }
        }.value
    }

    /// Explicitly opens macOS Terminal.app with the scoped command ONLY when invoked by the user clicking the button.
    static func openScopedTerminal(command: String) async -> String? {
        await Task.detached(priority: .userInitiated) {
            let script = """
            on run argv
                tell application "Terminal"
                    activate
                    do script (item 1 of argv)
                end tell
            end run
            """
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", script, "--", command]
            let pipe = Pipe()
            process.standardError = pipe
            do {
                try process.run()
                let errData = pipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                if process.terminationStatus != 0 {
                    let err = String(decoding: errData, as: UTF8.self)
                    return err.isEmpty ? "Could not open Terminal.app." : err
                }
                return nil
            } catch {
                return error.localizedDescription
            }
        }.value
    }
}

// MARK: - Unified Record / Edit App Profile Sheet

struct RecordSetupSheet: View {
    @ObservedObject var model: Recorder
    @Binding var isPresented: Bool
    @State private var copied = false
    @State private var savedFeedback = false
    @State private var savedFeedbackLabel = "Saved"
    @State private var showAdvanced: Bool
    @State private var copyResetTask: Task<Void, Never>?
    @State private var saveResetTask: Task<Void, Never>?

    init(model: Recorder, isPresented: Binding<Bool>) {
        self.model = model
        self._isPresented = isPresented
        self._showAdvanced = State(initialValue: false)
    }

    private var trimmedHosts: String {
        model.hosts.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var inspectionHostCount: Int {
        trimmedHosts
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .count
    }

    private var isSafeDiscoveryMode: Bool {
        model.proxyMode == .forward && inspectionHostCount == 0
    }

    private var previewCertPath: String? {
        guard model.proxyMode == .forward, !trimmedHosts.isEmpty else { return nil }
        return model.rootURL?.path ?? Engine.directory.appending(path: "<session-cert>.pem").path
    }

    private var canCopyLaunchCommand: Bool {
        model.proxyMode == .reverse || previewCertPath == nil || model.rootURL != nil
    }

    private var advancedSummaryCaption: String {
        let displayPort = AppProfile.canonicalPort(model.port)
        if model.proxyMode == .reverse {
            let upstream = model.reverseUpstream.trimmingCharacters(in: .whitespacesAndNewlines)
            return "Port \(displayPort) · Reverse → \(upstream.isEmpty ? "https://api.anthropic.com" : upstream)"
        }
        if inspectionHostCount == 0 {
            return "Port \(displayPort) · Safe Discovery (no cert)"
        }
        let hostUnit = inspectionHostCount == 1 ? "host" : "hosts"
        return "Port \(displayPort) · \(inspectionHostCount) \(hostUnit) (\(model.certMode.title))"
    }

    private var previewCommand: String {
        AppProfile.buildScopedLaunchCommand(
            port: model.port,
            certPath: previewCertPath,
            targetKind: model.targetKind,
            targetPath: model.customTargetPath,
            appendElectronProxyFlag: model.appendElectronProxyFlag,
            proxyMode: model.proxyMode
        )
    }

    private var selectedProfileBinding: Binding<UUID?> {
        Binding(
            get: { model.activeProfileID },
            set: { newID in
                if let newID, let chosen = model.savedProfiles.first(where: { $0.id == newID }) {
                    model.applyAppProfile(chosen)
                } else {
                    model.activeProfileID = nil
                }
            }
        )
    }

    var body: some View {
        VStack(spacing: 0) {
            sheetHeader
            Divider()

            Form {
                if !model.savedProfiles.isEmpty {
                    Section {
                        Picker("Saved profile", selection: selectedProfileBinding) {
                            Text("Unsaved / One-Off Session")
                                .tag(UUID?.none)
                            Divider()
                            ForEach(model.savedProfiles) { saved in
                                Label(saved.name, systemImage: saved.targetKind.systemImage)
                                    .tag(Optional(saved.id))
                            }
                        }
                    }
                }

                Section("Target") {
                    Picker("Target type", selection: $model.targetKind) {
                        ForEach(AppTargetKind.allCases) { kind in
                            Text(kind.shortTitle).tag(kind)
                        }
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: model.targetKind) { _, newKind in
                        model.selectedPreset = .custom
                        if newKind != .macOSApp {
                            model.appendElectronProxyFlag = false
                        }
                    }

                    switch model.targetKind {
                    case .macOSApp:
                        HStack(spacing: 8) {
                            TextField(
                                "App bundle path",
                                text: $model.customTargetPath,
                                prompt: Text("/Applications/Cursor.app or /Applications/Slack.app")
                            )
                            Button("Pick App…") { pickTargetApplication() }
                                .help("Choose a macOS .app bundle to launch with scoped proxy settings")
                        }

                        Toggle("Append --proxy-server flag (Electron / Chromium)", isOn: $model.appendElectronProxyFlag)
                            .help("Passes --proxy-server=http://127.0.0.1:<port> when launching Electron or Chromium apps")

                    case .cliCommand:
                        HStack(spacing: 8) {
                            TextField(
                                "CLI command",
                                text: $model.customTargetPath,
                                prompt: Text(verbatim: "curl https://example.com, node app.js, python3 script.py")
                            )
                            Button("Pick App…") { pickCLIExecutable() }
                                .help("Choose a CLI binary or script executable")
                        }

                    case .genericProxy:
                        Text("Starts 127.0.0.1:\(AppProfile.canonicalPort(model.port)) with no fixed target command. Point any HTTP/HTTPS client at it using HTTP_PROXY / HTTPS_PROXY.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Picker("Proxy mode", selection: $model.proxyMode) {
                        ForEach(ProxyMode.allCases) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)

                    Text(
                        model.proxyMode == .forward
                            ? "Routes per-process HTTP/HTTPS via HTTP_PROXY / HTTPS_PROXY (Safe Discovery tunnels by default, or ephemeral 24h cert for listed hosts)."
                            : "Forwards loopback HTTP requests to a verified HTTPS upstream origin with zero local TLS certificates."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)

                    if model.proxyMode == .reverse {
                        TextField("Reverse upstream origin", text: $model.reverseUpstream, prompt: Text(verbatim: "https://api.example.com"))
                            .help("Verified HTTPS upstream origin for reverse-proxy mode")
                    }

                    TextField("Profile name", text: $model.appLabel, prompt: Text("e.g. Cursor, Slack, curl API check"))
                        .help("Name stored in profiles.json and used for the direct-socket bypass watcher")
                }

                Section {
                    Toggle("Redact sensitive data", isOn: $model.redactionEnabled)
                        .help("Off by default: store full headers, query values, and bodies in the local encrypted database. Turn on to redact credentials, auth headers, tokens, and Audit body values.")
                    Text(model.redactionEnabled
                         ? "On: sensitive headers, tokens, credentials, and URLs are redacted before local storage (Audit profile also withholds JSON leaf values)."
                         : "Off: full headers, query values, and JSON/form bodies are stored in your local encrypted SQLCipher database. Public exports remain sanitized by default.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    if model.redactionEnabled {
                        TextField("Extra redacted fields", text: $model.redactions, prompt: Text("Optional, comma-separated"))
                            .help("Comma-separated header, query, or JSON field names to redact in addition to the built-in sensitive rules")
                    }

                    Picker("Capture profile", selection: $model.profile) {
                        ForEach(["metadata", "audit", "developer", "custom"], id: \.self) {
                            Text($0.capitalized).tag($0)
                        }
                    }
                    Text(CaptureProfileHelp.summary(for: model.profile, redactionEnabled: model.redactionEnabled))
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    if model.profile == "custom" {
                        TextField("Allowed fields", text: $model.include, prompt: Text("Comma-separated field names"))
                    }

                    if model.proxyMode == .forward {
                        VStack(alignment: .leading, spacing: 4) {
                            TextField(
                                "Inspected HTTPS hosts",
                                text: $model.hosts,
                                prompt: Text("Optional, comma-separated hostnames")
                            )
                            .help("Comma-separated hostnames to decrypt with the ephemeral session cert; leave blank for Safe Discovery Mode")

                            Text("Leave blank for Safe Discovery Mode (tunnels + plain HTTP, no cert needed).")
                                .font(.caption)
                                .foregroundStyle(isSafeDiscoveryMode ? .teal : .secondary)
                        }
                    }
                } header: {
                    HStack(spacing: 5) {
                        Text("Capture & Hosts")
                        HelpPopoverButton(
                            title: "Safe Discovery & Capture Policy",
                            message: "Leaving Inspected HTTPS hosts blank starts Safe Discovery Mode (plain HTTP + encrypted CONNECT tunnels with zero TLS certificates). Adding specific hostnames opts only those hosts into 24-hour ephemeral certificate inspection.",
                            tip: "Public file exports remain sanitized by default unless you explicitly opt in to an unredacted export."
                        )
                    }
                }

                Section {
                    DisclosureGroup(isExpanded: $showAdvanced) {
                        TextField("Loopback port", text: $model.port)
                            .help("Local TCP port on 127.0.0.1 for the recording proxy (default 8877)")

                        Picker("Certificate mode", selection: $model.certMode) {
                            ForEach(CertMode.allCases) { mode in
                                Text(mode.title).tag(mode)
                            }
                        }
                        .pickerStyle(.segmented)
                        .disabled(isSafeDiscoveryMode || model.proxyMode == .reverse)

                        Text(
                            model.proxyMode == .reverse
                                ? "Reverse proxy mode uses no local TLS certificates."
                                : (isSafeDiscoveryMode
                                   ? "Safe Discovery Mode active — HTTPS remains encrypted as opaque CONNECT tunnels."
                                   : model.certMode.subtitle)
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)

                        HStack(spacing: 6) {
                            TextField("Bypass inspection without User-Agent", text: $model.tunnelWithoutUA, prompt: Text("Optional hostnames"))
                                .disabled(isSafeDiscoveryMode || model.proxyMode == .reverse)
                                .help("Hostnames to relay as encrypted tunnels when a request arrives without a User-Agent header")
                            HelpPopoverButton(
                                title: "Bypass Inspection Without User-Agent",
                                message: "Some desktop apps send pinned background or updater connections without an HTTP User-Agent header. Listing a host here tells Torwächter to relay those connections as encrypted tunnels (--tunnel-without-user-agent).",
                                tip: "Useful for Electron apps that mix normal beacons with pinned background sockets."
                            )
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Text("Advanced")
                                .font(.subheadline.weight(.medium))
                            Spacer()
                            if !showAdvanced {
                                Text(advancedSummaryCaption)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                }

                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(previewCommand)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))

                        if !canCopyLaunchCommand {
                            Label("A fresh 24-hour session certificate path is generated when recording starts — copy or launch from the workspace bar once active.", systemImage: "info.circle")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        HStack(spacing: 8) {
                            Button(copied ? "Copied!" : "Copy Launch Command", systemImage: copied ? "checkmark" : "doc.on.doc") {
                                ScopedLauncher.copyToPasteboard(previewCommand)
                                copied = true
                                copyResetTask?.cancel()
                                copyResetTask = Task { @MainActor in
                                    try? await Task.sleep(for: .seconds(2))
                                    guard !Task.isCancelled else { return }
                                    copied = false
                                }
                            }
                            .disabled(!canCopyLaunchCommand)

                            if model.targetKind == .macOSApp && model.appendElectronProxyFlag && model.proxyMode == .forward {
                                Text("Includes --proxy-server for Chromium")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                } header: {
                    HStack(spacing: 5) {
                        Text("Scoped launch command")
                        HelpPopoverButton(
                            title: "Explicit Per-Process Routing",
                            message: "Torwächter routes only the single process you launch using environment variables (HTTP_PROXY, HTTPS_PROXY, and optional temporary cert path) or --proxy-server. Other apps on your Mac are completely untouched.",
                            tip: "No system proxy settings or macOS Keychain root certificates are ever modified."
                        )
                    }
                }
            }
            .formStyle(.grouped)

            Divider()
            sheetFooter
        }
        .frame(minWidth: 620, idealWidth: 680, minHeight: 540, idealHeight: 620)
        .preferredColorScheme(model.appearance.colorScheme)
        .onDisappear {
            copyResetTask?.cancel()
            saveResetTask?.cancel()
        }
    }

    // MARK: - Pinned Header & Footer

    private var sheetHeader: some View {
        HStack(alignment: .center, spacing: 12) {
            TorwaechterLogoMark(size: 34)
            VStack(alignment: .leading, spacing: 2) {
                Text("Record or Edit App Profile")
                    .font(.title3.weight(.semibold))
                Text("Route only clients you control via 127.0.0.1 loopback. Zero system proxy or Keychain changes.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("New via Guided Setup…", systemImage: "wand.and.stars") {
                isPresented = false
                model.requestClaudeWizard = true
            }
            .controlSize(.small)
            .help("Open the 5-step guided setup wizard for any macOS app, CLI tool, or starter template")
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(.bar)
    }

    private var sheetFooter: some View {
        HStack(spacing: 10) {
            if let active = model.activeProfile {
                Button {
                    saveCurrentProfile(updatingID: active.id, label: "Saved")
                } label: {
                    Label(savedFeedback ? "\(savedFeedbackLabel) ✓" : "Save Profile", systemImage: savedFeedback ? "checkmark" : "square.and.arrow.down")
                }
                .help("Update “\(active.name)” in profiles.json")

                Button("Save as New…") {
                    saveCurrentProfile(updatingID: nil, label: "Saved Copy")
                }
                .help("Create a new reusable App Profile from these settings")
            } else {
                Button {
                    saveCurrentProfile(updatingID: nil, label: "Saved")
                } label: {
                    Label(savedFeedback ? "\(savedFeedbackLabel) ✓" : "Save Profile", systemImage: savedFeedback ? "checkmark" : "square.and.arrow.down")
                }
                .help("Save these settings as a reusable App Profile in profiles.json")
            }

            Spacer()

            Button("Cancel") {
                isPresented = false
            }
            .keyboardShortcut(.cancelAction)

            Button("Start Recording", systemImage: "record.circle") {
                startRecordingFromSheet()
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .help("Start the local loopback proxy with the current profile settings")
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(.bar)
    }

    // MARK: - Actions

    private func suggestedNameForSave() -> String {
        let trimmed = model.appLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return trimmed
        }
        return WizardConfiguration.suggestedProfileName(
            for: .general(model.targetKind),
            targetPath: model.customTargetPath
        )
    }

    private func saveCurrentProfile(updatingID: UUID?, label: String) {
        let name = suggestedNameForSave()
        if model.appLabel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            model.appLabel = name
        }
        let profile = model.currentSettingsAsProfile(id: updatingID, name: name)
        model.saveAppProfile(profile)
        model.rememberProfile()

        savedFeedbackLabel = label
        savedFeedback = true
        saveResetTask?.cancel()
        saveResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            savedFeedback = false
        }
    }

    private func startRecordingFromSheet() {
        if let active = model.activeProfile {
            let updated = model.currentSettingsAsProfile(id: active.id, name: suggestedNameForSave())
            model.saveAppProfile(updated)
            model.markProfileUsed(id: active.id)
        }
        isPresented = false
        model.start()
    }

    private func pickTargetApplication() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        model.customTargetPath = url.path
        let inspection = WizardPreflightChecker.inspectTarget(kind: .macOSApp, pathOrCommand: url.path)
        if inspection.runtimeKind == .electron {
            model.appendElectronProxyFlag = true
            model.certMode = .leaf
        }
        if model.appLabel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            model.appLabel = inspection.displayName
        }
    }

    private func pickCLIExecutable() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.unixExecutable, .item]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        model.customTargetPath = url.path
        if model.appLabel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            model.appLabel = url.lastPathComponent
        }
    }
}
