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
                hosts: "api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com",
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
        customTarget: String = ""
    ) -> String {
        let cleanPort = port.trimmingCharacters(in: .whitespacesAndNewlines)
        // The port is interpolated unquoted into a shell command; accept only a valid TCP port.
        let validPort = !cleanPort.isEmpty && cleanPort.allSatisfy { $0.isASCII && $0.isNumber }
            && (UInt16(cleanPort) ?? 0) > 0
        let proxyURL = "http://127.0.0.1:\(validPort ? cleanPort : "8877")"

        var parts = [
            "HTTP_PROXY=\(proxyURL)",
            "HTTPS_PROXY=\(proxyURL)"
        ]

        if let certPath, !certPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let quotedCert = shellQuote(certPath)
            switch certMode {
            case .ca:
                parts.append("NODE_EXTRA_CA_CERTS=\(quotedCert)")
                parts.append("SSL_CERT_FILE=\(quotedCert)")
            case .leaf:
                parts.append("NODE_EXTRA_CA_CERTS=\(quotedCert)")
                parts.append("SSL_CERT_FILE=\(quotedCert)")
            }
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

    /// Explicitly opens macOS Terminal.app with the scoped command ONLY when invoked by the user clicking the button.
    @MainActor static func openScopedTerminal(command: String) -> String? {
        let escaped = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = """
        tell application "Terminal"
            activate
            do script "\(escaped)"
        end tell
        """
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]
        let pipe = Pipe()
        process.standardError = pipe
        do {
            try process.run()
            process.waitUntilExit()
            if process.terminationStatus != 0 {
                let err = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                return err.isEmpty ? "Could not open Terminal.app." : err
            }
            return nil
        } catch {
            return error.localizedDescription
        }
    }
}

// MARK: - Enhanced Record Setup Sheet

struct RecordSetupSheet: View {
    @ObservedObject var model: Recorder
    @Binding var isPresented: Bool
    @State private var copied = false
    @State private var terminalError: String?

    private var previewCertPath: String? {
        let trimmedHosts = model.hosts.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedHosts.isEmpty else { return nil }
        return model.rootURL?.path ?? Engine.directory.appending(path: "<session-cert>.pem").path
    }

    private var previewCommand: String {
        ScopedLauncher.launchCommand(
            port: model.port,
            certPath: previewCertPath,
            certMode: model.certMode,
            preset: model.selectedPreset,
            customTarget: model.customTargetPath
        )
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Record a local session")
                        .font(.title2.bold())
                    Text("Only route clients you control. Torwächter binds to 127.0.0.1 and never modifies macOS system proxy settings or Keychain trust.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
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
                }

                if model.selectedPreset == .custom {
                    HStack {
                        TextField("App bundle or CLI binary", text: $model.customTargetPath, prompt: Text("/Applications/Example.app or curl"))
                        Button("Pick App…") { pickTargetApplication() }
                    }
                }

                TextField("App label", text: $model.appLabel, prompt: Text("Optional app label for saved profile & bypass watcher"))
                    .onChange(of: model.appLabel) { _, value in
                        if model.selectedPreset == .custom {
                            model.loadProfile(for: value)
                        }
                    }

                if model.selectedPreset == .claudeDesktop {
                    Label("Uses --leaf-out and --tunnel-without-user-agent api.anthropic.com. Launch only a separate test instance; never disturbs a running Claude for Mac.", systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Section("Proxy & capture policy") {
                HStack {
                    TextField("Loopback port", text: $model.port)
                    Picker("Profile", selection: $model.profile) {
                        ForEach(["metadata", "audit", "developer", "custom"], id: \.self) {
                            Text($0.capitalized).tag($0)
                        }
                    }
                }
                if model.profile == "custom" {
                    TextField("Allowed fields", text: $model.include, prompt: Text("Comma-separated field names"))
                }
                TextField("Extra exclusions", text: $model.redactions, prompt: Text("Optional, comma-separated"))
            }

            Section("HTTPS inspection & certificate mode") {
                TextField("Inspect HTTPS hosts", text: $model.hosts, prompt: Text("Optional, comma-separated hostnames"))
                Picker("Certificate mode", selection: $model.certMode) {
                    ForEach(CertMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(model.hosts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Text(model.hosts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                     ? "HTTPS will remain encrypted as opaque CONNECT tunnels."
                     : model.certMode.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)

                TextField("Tunnel without User-Agent", text: $model.tunnelWithoutUA, prompt: Text("Optional hosts for --tunnel-without-user-agent"))
                    .disabled(model.hosts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            Section("Scoped launch command") {
                VStack(alignment: .leading, spacing: 8) {
                    Text(previewCommand)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))

                    HStack {
                        Button(copied ? "Copied!" : "Copy Launch Command", systemImage: copied ? "checkmark" : "doc.on.doc") {
                            ScopedLauncher.copyToPasteboard(previewCommand)
                            copied = true
                        }
                        if model.selectedPreset == .claudeDesktop {
                            Text("Includes --proxy-server for Chromium")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if let terminalError {
                        Text(terminalError).font(.caption).foregroundStyle(.red)
                    }
                }
            }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Button(model.appLabel.isEmpty ? "Save defaults" : "Save preset") {
                    model.rememberProfile()
                }
                Spacer()
                Button("Cancel") { isPresented = false }
                    .keyboardShortcut(.cancelAction)
                Button("Start & Run Terminal", systemImage: "terminal") {
                    isPresented = false
                    model.start(openTerminalOnReady: true)
                }
                Button("Start Recording") {
                    isPresented = false
                    model.start()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .frame(width: 620, height: 640)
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
