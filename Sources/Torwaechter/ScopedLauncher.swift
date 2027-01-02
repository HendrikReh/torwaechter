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

// MARK: - Enhanced Record Setup Sheet

struct RecordSetupSheet: View {
    @ObservedObject var model: Recorder
    @Binding var isPresented: Bool
    @State private var copied = false
    @State private var savedFeedback = false
    @State private var showAdvanced: Bool
    @State private var copyResetTask: Task<Void, Never>?
    @State private var saveResetTask: Task<Void, Never>?

    init(model: Recorder, isPresented: Binding<Bool>) {
        self.model = model
        self._isPresented = isPresented
        self._showAdvanced = State(initialValue: model.selectedPreset == .custom)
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

    private var previewCertPath: String? {
        guard model.proxyMode == .forward, !trimmedHosts.isEmpty else { return nil }
        return model.rootURL?.path ?? Engine.directory.appending(path: "<session-cert>.pem").path
    }

    private var canCopyLaunchCommand: Bool {
        model.proxyMode == .reverse || previewCertPath == nil || model.rootURL != nil
    }

    private var isCustomTargetMissing: Bool {
        model.selectedPreset == .custom
            && model.customTargetPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var advancedSummaryCaption: String {
        let trimmedPort = model.port.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayPort = trimmedPort.isEmpty ? "8877" : trimmedPort
        if model.proxyMode == .reverse {
            let upstream = model.reverseUpstream.trimmingCharacters(in: .whitespacesAndNewlines)
            return "Port \(displayPort) · Reverse → \(upstream.isEmpty ? "https://api.anthropic.com" : upstream)"
        }
        if inspectionHostCount == 0 {
            return "Port \(displayPort) · Encrypted tunnels only"
        }
        let hostUnit = inspectionHostCount == 1 ? "host" : "hosts"
        return "Port \(displayPort) · Inspecting \(inspectionHostCount) \(hostUnit) (\(model.certMode.title))"
    }

    private var previewCommand: String {
        ScopedLauncher.launchCommand(
            port: model.port,
            certPath: previewCertPath,
            certMode: model.certMode,
            preset: model.selectedPreset,
            customTarget: model.customTargetPath,
            proxyMode: model.proxyMode
        )
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    HStack(alignment: .center, spacing: 12) {
                        TorwaechterLogoMark(size: 38)
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Record a local session")
                                .font(.title2.bold())
                            Text("Only route clients you control. Torwächter binds to 127.0.0.1 and never modifies macOS system proxy settings or Keychain trust.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                }

                Section("Target preset") {
                    Picker("Client preset", selection: $model.selectedPreset) {
                        ForEach(LaunchPresetKind.allCases) { preset in
                            Label(preset.title, systemImage: preset.systemImage).tag(preset)
                        }
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: model.selectedPreset) { _, newPreset in
                        model.applyPreset(newPreset)
                        showAdvanced = (newPreset == .custom)
                    }

                    if model.selectedPreset == .custom {
                        HStack {
                            TextField("App bundle or CLI binary", text: $model.customTargetPath, prompt: Text("/Applications/Example.app or curl"))
                            Button("Pick App…") { pickTargetApplication() }
                                .help("Choose a macOS .app bundle or CLI executable to launch with scoped proxy settings")
                        }
                    }

                    TextField("App label", text: $model.appLabel, prompt: Text("Optional app label for saved profile & bypass watcher"))
                        .help("Friendly name used to save capture defaults and detect unproxied connections from this app")
                        .onChange(of: model.appLabel) { _, value in
                            if model.selectedPreset == .custom {
                                model.loadProfile(for: value)
                            }
                        }

                    if model.selectedPreset == .claudeDesktop {
                        Label("Uses Direct Leaf certificate trust and bypasses inspection on api.anthropic.com requests without a User-Agent. Launch a separate test instance; never disturbs a running Claude for Mac.", systemImage: "info.circle")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Picker("Proxy mode", selection: $model.proxyMode) {
                            ForEach(ProxyMode.allCases) { mode in
                                Text(mode.title).tag(mode)
                            }
                        }
                        .pickerStyle(.segmented)

                        Text(model.proxyMode.subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if model.proxyMode == .reverse {
                            TextField("Reverse upstream origin", text: $model.reverseUpstream, prompt: Text("https://api.anthropic.com"))
                                .help("Verified HTTPS upstream origin for ANTHROPIC_BASE_URL reverse-proxy mode")
                        }
                    }
                }

                Section {
                    Toggle("Redact sensitive data", isOn: $model.redactionEnabled)
                        .help("Off by default: store full headers, query values, and bodies in the local encrypted database. Turn on to redact credentials, auth headers, tokens, and Audit body values.")
                    Text(model.redactionEnabled
                         ? "On: sensitive headers, tokens, credentials, and URLs are redacted before local storage (Audit profile also withholds JSON leaf values)."
                         : "Off (default): full headers, query values, and JSON/form bodies are stored unredacted in your local encrypted database. Public exports remain sanitized by default.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    if model.redactionEnabled {
                        TextField("Extra redacted fields", text: $model.redactions, prompt: Text("Optional, comma-separated"))
                            .help("Comma-separated header, query, or JSON field names to redact in addition to the built-in sensitive rules")
                    }

                    Picker("Profile", selection: $model.profile) {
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
                } header: {
                    HStack(spacing: 5) {
                        Text("Capture policy")
                        HelpPopoverButton(
                            title: "Redaction & Capture Profiles",
                            message: "Redaction is off by default so local SQLCipher recordings keep full headers, query values, and JSON/form bodies for inspection. Enable \"Redact sensitive data\" to mask credentials, auth headers, tokens, and (in Audit profile) JSON leaf values.",
                            tip: "Public file exports remain sanitized by default unless you explicitly opt in to an unredacted export."
                        )
                    }
                }

                Section {
                    DisclosureGroup(isExpanded: $showAdvanced) {
                        TextField("Loopback port", text: $model.port)
                            .help("Local TCP port on 127.0.0.1 for the recording proxy (default 8877)")

                        TextField("Inspect HTTPS hosts", text: $model.hosts, prompt: Text("Optional, comma-separated hostnames"))
                            .help("Comma-separated hostnames to decrypt with the session cert; leave blank for encrypted tunnels only")

                        Picker("Certificate mode", selection: $model.certMode) {
                            ForEach(CertMode.allCases) { mode in
                                Text(mode.title).tag(mode)
                            }
                        }
                        .pickerStyle(.segmented)
                        .disabled(trimmedHosts.isEmpty)

                        Text(trimmedHosts.isEmpty
                             ? "HTTPS will remain encrypted as opaque CONNECT tunnels."
                             : model.certMode.subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        HStack(spacing: 6) {
                            TextField("Bypass inspection without User-Agent", text: $model.tunnelWithoutUA, prompt: Text("Optional hostnames"))
                                .disabled(trimmedHosts.isEmpty)
                                .help("Hostnames to relay as encrypted tunnels when a request arrives without a User-Agent header")
                            HelpPopoverButton(
                                title: "Bypass Inspection Without User-Agent",
                                message: "Some apps send pinned background or updater connections without an HTTP User-Agent header. Listing a host here tells Torwächter to relay those connections as encrypted tunnels (--tunnel-without-user-agent) instead of inspecting them.",
                                tip: "The Claude for Mac preset enables this for api.anthropic.com so background requests do not fail TLS."
                            )
                        }
                    } label: {
                        HStack(spacing: 6) {
                            Text("Advanced proxy & HTTPS options")
                                .font(.subheadline.weight(.medium))
                            HelpPopoverButton(
                                title: "HTTPS Inspection & Ephemeral Certificates",
                                message: "Without inspection hosts, Torwächter relays HTTPS as encrypted CONNECT tunnels (hosts, timings, and byte counts only). Adding hosts opts them into explicit inspection using an ephemeral 24-hour certificate written only to Application Support — never macOS Keychain.",
                                tip: "Use Session CA (--ca-out) for Node, Python, and CLI tools like Claude Code. Use Direct Leaf (--leaf-out) for Electron/Chromium apps like Claude for Mac."
                            )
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
                            Label("A fresh 24-hour session certificate path is generated when recording starts — copy or launch from the bottom bar once active.", systemImage: "info.circle")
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
                            .help(canCopyLaunchCommand
                                  ? "Copy the scoped proxy environment variables and launch command to the clipboard"
                                  : "Start recording first so Torwächter can generate the ephemeral 24-hour session certificate path")

                            if model.selectedPreset == .claudeDesktop {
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
                            message: "Torwächter routes only the single process you launch using environment variables (HTTP_PROXY, HTTPS_PROXY, and the temporary cert path) or --proxy-server. Other apps on your Mac are completely untouched.",
                            tip: "No system proxy settings or macOS Keychain root certificates are ever modified."
                        )
                    }
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Button(savedFeedback ? "Saved ✓" : (model.appLabel.isEmpty ? "Save defaults" : "Save preset")) {
                    model.rememberProfile()
                    savedFeedback = true
                    saveResetTask?.cancel()
                    saveResetTask = Task { @MainActor in
                        try? await Task.sleep(for: .seconds(2))
                        guard !Task.isCancelled else { return }
                        savedFeedback = false
                    }
                }
                .help("Remember this capture policy and redaction list for future recordings")

                Spacer()

                Button("Cancel") { isPresented = false }
                    .keyboardShortcut(.cancelAction)

                Button("Start & Launch in Console", systemImage: "terminal") {
                    isPresented = false
                    model.start(openTerminalOnReady: true)
                }
                .disabled(isCustomTargetMissing)
                .help(isCustomTargetMissing
                      ? "Pick a macOS app or enter a CLI executable path above before launching in the console"
                      : "Start the proxy and immediately launch the target command in the in-app console")

                Button("Start Proxy") {
                    isPresented = false
                    model.start()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .help("Start the local proxy and launch your target manually using the bottom bar controls")
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
            .background(.bar)
        }
        .frame(minWidth: 580, idealWidth: 640, minHeight: 480, idealHeight: 600)
        .preferredColorScheme(model.appearance.colorScheme)
    }

    private func pickTargetApplication() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application, .unixExecutable]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        model.customTargetPath = url.path
        if model.appLabel.isEmpty {
            model.appLabel = url.deletingPathExtension().lastPathComponent
        }
    }
}
