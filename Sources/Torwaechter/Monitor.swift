import AppKit
import FlowPolicy
import SwiftUI
import Security
@preconcurrency import NetworkExtension
@preconcurrency import SystemExtensions

enum ExtensionActionFeedback: Sendable, Equatable {
    case idle
    case working(String)
    case success(String)
    case warning(String)
    case failure(String)
}

enum InstalledExtensionState: Sendable, Equatable {
    case unknown
    case notInstalled
    case awaitingApproval(version: String)
    case active(version: String, upToDate: Bool?)

    var badgeText: String {
        switch self {
        case .unknown: "Status unknown"
        case .notInstalled: "Not installed"
        case .awaitingApproval(let version): "Awaiting approval (\(version))"
        case .active(let version, let upToDate):
            if upToDate == true {
                "Active · \(version) (Up to date)"
            } else if upToDate == false {
                "Active · \(version) (Update available)"
            } else {
                "Active · \(version)"
            }
        }
    }
}

private enum PendingExtensionRequest {
    case activate
    case deactivate
    case properties
}

@MainActor final class Monitor: NSObject, ObservableObject, @preconcurrency OSSystemExtensionRequestDelegate {
    static let identifier = "de.hendrikreh.torwaechter.flow"
    @Published var scopes:[Scope] = []
    @Published var info = "Select each signed app or helper explicitly."
    @Published var isActive = false
    @Published var installedExtension: InstalledExtensionState = .unknown
    @Published var extensionFeedback: ExtensionActionFeedback = .idle
    @Published var extensionRequestInFlight = false
    private var manager: NETransparentProxyManager?
    private var pendingRequest: PendingExtensionRequest?
    private var replacedVersionSummary: String?

    var bundledExtensionVersion: String? {
        let plistURL = Bundle.main.bundleURL
            .appending(path: "Contents/Library/SystemExtensions/\(Self.identifier).systemextension/Contents/Info.plist")
        guard let data = try? Data(contentsOf: plistURL),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return nil
        }
        let short = (dict["CFBundleShortVersionString"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let build = (dict["CFBundleVersion"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !short.isEmpty && !build.isEmpty { return "\(short) (\(build))" }
        if !build.isEmpty { return build }
        return short.isEmpty ? nil : short
    }

    var coverageSnapshot: FlowSnapshot {
        FlowSnapshot.parse(info)
    }
    /// Returns the selected URL plus any nested helper `.app` bundles inside a `.app` bundle
    /// (such as Electron/Chromium network helpers under `Contents/Frameworks` or `Contents/Helpers`).
    nonisolated static func bundleAndHelperURLs(for url: URL) -> [URL] {
        var targets = [url]
        guard url.pathExtension.lowercased() == "app" else { return targets }
        let fm = FileManager.default
        let searchRoots = [
            url.appending(path: "Contents/Frameworks"),
            url.appending(path: "Contents/Helpers"),
            url.appending(path: "Contents/Library/LoginItems")
        ]
        var seenPaths: Set<String> = [url.standardizedFileURL.path]

        func walk(_ directory: URL) {
            guard let items = try? fm.contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            ) else { return }
            for item in items.sorted(by: { $0.path < $1.path }) {
                let values = try? item.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
                if values?.isSymbolicLink == true { continue }
                guard values?.isDirectory == true else { continue }
                if item.pathExtension.lowercased() == "app" {
                    let canonical = item.standardizedFileURL.path
                    if seenPaths.insert(canonical).inserted {
                        targets.append(item)
                    }
                    continue
                }
                walk(item)
            }
        }

        for root in searchRoots where fm.fileExists(atPath: root.path) {
            walk(root)
        }
        return targets
    }

    private func verifiedScope(for url: URL) -> Scope? {
        var code: SecStaticCode?
        var details: CFDictionary?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details) == errSecSuccess,
              let dict = details as? [String: Any],
              let id = dict[kSecCodeInfoIdentifier as String] as? String,
              let hash = dict[kSecCodeInfoUnique as String] as? Data,
              !hash.isEmpty && !id.isEmpty else {
            return nil
        }
        return Scope(signingID: id, digest: hash, uid: getuid())
    }

    func select() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application, .executable]
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        var added = 0
        var unverified: [String] = []
        for selectedURL in panel.urls {
            let candidates = Self.bundleAndHelperURLs(for: selectedURL)
            var matchedPrimary = false
            for (index, candidate) in candidates.enumerated() {
                guard let scope = verifiedScope(for: candidate) else {
                    if index == 0 { unverified.append(candidate.lastPathComponent) }
                    continue
                }
                if index == 0 { matchedPrimary = true }
                let duplicate = scopes.contains {
                    $0.signingID == scope.signingID && $0.digest == scope.digest && $0.uid == scope.uid
                }
                if !duplicate {
                    scopes.append(scope)
                    added += 1
                }
            }
            if !matchedPrimary && !unverified.contains(selectedURL.lastPathComponent) {
                unverified.append(selectedURL.lastPathComponent)
            }
        }
        if !unverified.isEmpty {
            info = "Could not verify \(unverified.joined(separator: ", "))"
        } else if added > 0 {
            let ids = Array(Set(scopes.map(\.signingID))).sorted().joined(separator: ", ")
            info = "Selected \(scopes.count) signed binaries (\(ids)). Click Start to apply."
        }
    }
    func checkExtensionStatus() {
        pendingRequest = .properties
        extensionRequestInFlight = true
        let request = OSSystemExtensionRequest.propertiesRequest(
            forExtensionWithIdentifier: Self.identifier,
            queue: .main
        )
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func activate(removing: Bool = false) {
        replacedVersionSummary = nil
        pendingRequest = removing ? .deactivate : .activate
        extensionRequestInFlight = true
        extensionFeedback = .working(
            removing
                ? "Submitting deactivation request to macOS…"
                : "Submitting activation request to macOS…"
        )
        let request = removing
            ? OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: Self.identifier, queue: .main)
            : OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: Self.identifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        let ver = bundledExtensionVersion ?? "bundled"
        installedExtension = .awaitingApproval(version: ver)
        extensionFeedback = .warning("Approval required: open System Settings → General → Login Items & Extensions → Network Extensions and allow Torwächter.")
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) {
        let kind = pendingRequest
        pendingRequest = nil
        extensionRequestInFlight = false
        if kind == .properties {
            extensionFeedback = .warning("Could not query active extension status: \(error.localizedDescription)")
        } else {
            let action = kind == .deactivate ? "Deactivation" : "Activation"
            extensionFeedback = .failure("\(action) failed: \(error.localizedDescription)")
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        let kind = pendingRequest
        let replaced = replacedVersionSummary
        pendingRequest = nil
        replacedVersionSummary = nil
        extensionRequestInFlight = false

        if kind == .properties {
            return
        }
        if kind == .deactivate {
            installedExtension = .notInstalled
            extensionFeedback = result == .completed
                ? .success("Extension deactivated successfully.")
                : .warning("Deactivation accepted — a macOS restart is required to finish removal.")
            checkExtensionStatus()
            return
        }
        if result == .completed {
            if let replaced {
                extensionFeedback = .success("Extension updated and active: \(replaced).")
            } else if let ver = bundledExtensionVersion {
                extensionFeedback = .success("Extension activated and ready: \(ver).")
            } else {
                extensionFeedback = .success("Extension activated and ready.")
            }
        } else {
            extensionFeedback = .warning("Extension request accepted — a macOS restart is required before the new version becomes active.")
        }
        checkExtensionStatus()
    }

    func request(
        _ request: OSSystemExtensionRequest,
        foundProperties properties: [OSSystemExtensionProperties]
    ) {
        if pendingRequest == .properties {
            pendingRequest = nil
            extensionRequestInFlight = false
        }
        let bundled = bundledExtensionVersion
        if let enabled = properties.first(where: { $0.isEnabled && !$0.isUninstalling }) {
            let activeVer = "\(enabled.bundleShortVersion) (\(enabled.bundleVersion))"
            let upToDate = bundled.map { $0 == activeVer }
            installedExtension = .active(version: activeVer, upToDate: upToDate)
            if case .idle = extensionFeedback, upToDate == false, let bundled {
                extensionFeedback = .warning("Running \(activeVer); bundled version is \(bundled). Click Activate extension to update.")
            }
        } else if let pending = properties.first(where: { $0.isAwaitingUserApproval }) {
            let ver = "\(pending.bundleShortVersion) (\(pending.bundleVersion))"
            installedExtension = .awaitingApproval(version: ver)
        } else {
            installedExtension = .notInstalled
        }
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        let from = "\(existing.bundleShortVersion) (\(existing.bundleVersion))"
        let to = "\(ext.bundleShortVersion) (\(ext.bundleVersion))"
        replacedVersionSummary = "\(from) → \(to)"
        extensionFeedback = .working("Replacing extension \(from) → \(to)…")
        return .replace
    }
    func configure(remove:Bool) async {
        do {
            let existing = try await NETransparentProxyManager.loadAllFromPreferences().first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.identifier
            }
            if remove {
                existing?.connection.stopVPNTunnel()
                try await existing?.removeFromPreferences()
                manager=nil
                isActive=false
                info="Stopped and removed monitoring configuration."
                return
            }
            guard !scopes.isEmpty else { return }
            let m = existing ?? NETransparentProxyManager()
            if m.connection.status != .disconnected && m.connection.status != .invalid {
                m.connection.stopVPNTunnel()
                let deadline = Date().addingTimeInterval(3)
                while m.connection.status != .disconnected && Date() < deadline {
                    try? await Task.sleep(for: .milliseconds(50))
                }
            }
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier=Self.identifier
            proto.serverAddress="127.0.0.1"
            proto.providerConfiguration=["scope":try JSONEncoder().encode(scopes)]
            m.protocolConfiguration=proto
            m.localizedDescription="Torwächter flow metadata"
            m.isEnabled=true
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
            try m.connection.startVPNTunnel()
            manager=m
            isActive=true
            info="Starting. Refresh to see observed connections."
        } catch { info=error.localizedDescription }
    }
    func syncStatus() async {
        if let existing = try? await NETransparentProxyManager.loadAllFromPreferences().first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.identifier
        }) {
            manager = existing
            let status = existing.connection.status
            isActive = (status == .connected || status == .connecting || status == .reasserting)
        } else {
            isActive = false
        }
    }
    func refresh() {
        Task { [weak self] in
            guard let self else { return }
            if manager == nil {
                manager = try? await NETransparentProxyManager.loadAllFromPreferences().first {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.identifier
                }
            }
            guard let session = manager?.connection as? NETunnelProviderSession else {
                isActive = false
                info = "Not running. Select apps and click Start first."
                return
            }
            do {
                try session.sendProviderMessage(Data("read".utf8)) { [weak self] data in
                    Task { @MainActor in
                        self?.isActive = true
                        self?.info = data.map { String(decoding: $0, as: UTF8.self) } ?? "No response"
                    }
                }
            } catch { info = error.localizedDescription }
        }
    }
    func stop() {
        manager?.connection.stopVPNTunnel()
        isActive = false
    }
}

struct MonitoringView: View {
    @ObservedObject var monitor: Monitor
    var onOpenTraffic: (() -> Void)? = nil
    @Environment(\.openWindow) private var openWindow
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedCategory: FlowProtocolCategory? = nil
    @State private var showRawOutput = false
    @State private var showLimitations = false

    private var available: Bool {
        FileManager.default.fileExists(
            atPath: Bundle.main.bundleURL
                .appending(path: "Contents/Library/SystemExtensions/" + Monitor.identifier + ".systemextension")
                .path
        )
    }

    private var groupedSigningIDs: [(id: String, count: Int)] {
        var counts: [String: Int] = [:]
        for scope in monitor.scopes {
            counts[scope.signingID, default: 0] += 1
        }
        return counts.keys.sorted().map { ($0, counts[$0] ?? 1) }
    }

    var body: some View {
        ScrollView(.vertical) {
            VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text("Connection Monitor")
                        .font(.title2.bold())
                    let statusAccent: Color = monitor.isActive
                        ? TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
                        : (available ? .secondary : TorwaechterTheme.methodColor("GET", scheme: colorScheme))
                    HStack(spacing: 5) {
                        Circle()
                            .fill(statusAccent)
                            .frame(width: 6, height: 6)
                        Text(monitor.isActive ? "Active" : (available ? "Standby" : "Metadata Extension"))
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    }
                    .foregroundStyle(statusAccent)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(TorwaechterTheme.badgeFill(statusAccent, scheme: colorScheme), in: Capsule())
                    .overlay(
                        Capsule()
                            .strokeBorder(TorwaechterTheme.badgeStroke(statusAccent, scheme: colorScheme), lineWidth: 0.75)
                    )

                    HelpPopoverButton(
                        title: "Connection Monitor vs. Explicit Proxy",
                        message: "Connection Monitor uses an optional macOS Network Extension to passively observe new outbound connections in memory for signed apps you choose — without decrypting payloads. For full HTTP/HTTPS payload inspection, use Record in the Traffic workspace.",
                        tip: "Requires a developer-signed build with a provisioned System Extension. Reselect apps after updates because code signatures change."
                    )
                }
                Text("Records new connections in memory for selected builds and this user. No payload capture. Reselect after updates.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            if !available {
                let infoBlue = TorwaechterTheme.methodColor("GET", scheme: colorScheme)
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(infoBlue)
                        .font(.title3)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Network Extension not provisioned in this local build")
                            .font(.subheadline.weight(.semibold))
                        Text("Use Record in the Traffic workspace for explicit loopback proxy inspection.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(onOpenTraffic != nil ? "Switch to Traffic" : "Open Traffic Window") {
                        if let onOpenTraffic {
                            onOpenTraffic()
                        } else {
                            openWindow(id: "traffic")
                            NSApp.activate(ignoringOtherApps: true)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .help("Switch to Traffic to record with the explicit loopback proxy")
                }
                .torwaechterCard(tint: infoBlue, cornerRadius: 12, padding: 13)
            }

            VStack(alignment: .leading, spacing: 10) {
                // Step 1: Install Extension
                monitorStepCard(number: 1, title: "Install Extension", systemImage: "puzzlepiece.extension") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            Button("Activate extension") { monitor.activate() }
                                .disabled(monitor.extensionRequestInFlight)
                                .help("Install, enable, or replace Torwächter's Network Extension (may require approval in System Settings)")
                            Button("Deactivate") { monitor.activate(removing: true) }
                                .disabled(monitor.extensionRequestInFlight)
                                .help("Uninstall Torwächter's Network Extension from macOS")
                            Button("Check status") { monitor.checkExtensionStatus() }
                                .disabled(monitor.extensionRequestInFlight)
                                .help("Query macOS for the currently installed and active Network Extension version")

                            Spacer(minLength: 4)

                            extensionStatusPill(monitor.installedExtension)
                        }

                        if let bundled = monitor.bundledExtensionVersion {
                            Text("Bundled extension: \(bundled)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }

                        extensionFeedbackBanner(monitor.extensionFeedback)
                    }
                }

                // Step 2: Select Signed Apps
                monitorStepCard(
                    number: 2,
                    title: "Select Signed Apps",
                    systemImage: "checkmark.seal",
                    count: monitor.scopes.isEmpty ? nil : monitor.scopes.count
                ) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            Button("Select apps…") { monitor.select() }
                                .help("Choose signed apps or helper binaries to observe by code signature")
                            Button("Clear selection") { monitor.scopes = [] }
                                .disabled(monitor.scopes.isEmpty)
                                .help("Remove all selected apps from the monitoring scope")
                        }

                        if groupedSigningIDs.isEmpty {
                            Text("No apps selected yet")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            MonitorChipWrapLayout(spacing: 6) {
                                ForEach(groupedSigningIDs, id: \.id) { entry in
                                    HStack(spacing: 4) {
                                        Text(entry.count > 1 ? "\(entry.id) (\(entry.count))" : entry.id)
                                            .font(.caption.monospaced())
                                            .lineLimit(1)
                                        Button {
                                            monitor.scopes.removeAll { $0.signingID == entry.id }
                                        } label: {
                                            Image(systemName: "xmark.circle.fill")
                                                .font(.caption2)
                                        }
                                        .buttonStyle(.plain)
                                        .help("Remove \(entry.id) from monitoring scope")
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme), in: Capsule())
                                    .overlay(
                                        Capsule()
                                            .strokeBorder(TorwaechterTheme.badgeStroke(.accentColor, scheme: colorScheme), lineWidth: 0.75)
                                    )
                                    .foregroundStyle(Color.accentColor)
                                }
                            }
                        }
                    }
                }

                // Step 3: Monitor Connections
                monitorStepCard(number: 3, title: "Monitor Connections", systemImage: "shield.lefthalf.filled") {
                    HStack(spacing: 8) {
                        Button("Start") { Task { await monitor.configure(remove: false) } }
                            .buttonStyle(.borderedProminent)
                            .disabled(monitor.scopes.isEmpty)
                            .help("Start passive in-memory connection metadata monitoring for the selected apps")
                        Button("Refresh") { monitor.refresh() }
                            .disabled(!monitor.isActive)
                            .help("Fetch the latest observed connections from the running Network Extension")
                        Button("Stop and remove") { Task { await monitor.configure(remove: true) } }
                            .help("Stop monitoring and remove Torwächter's transparent proxy configuration from macOS")
                    }
                }
            }
            .disabled(!available)

            protocolCoverageCard(snapshot: monitor.coverageSnapshot)

            HStack {
                ProSectionHeader(
                    title: "Observed Connection Output",
                    systemImage: "waveform.path.ecg",
                    count: monitor.coverageSnapshot.isMetadataReport ? monitor.coverageSnapshot.entries.count : nil
                )
                Spacer()
                if monitor.coverageSnapshot.isMetadataReport && !monitor.coverageSnapshot.entries.isEmpty {
                    Picker("Output format", selection: $showRawOutput) {
                        Text("Structured").tag(false)
                        Text("Raw").tag(true)
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .controlSize(.small)
                    .frame(width: 150)
                }
            }

            observedOutputView(snapshot: monitor.coverageSnapshot)
            }
            .padding(18)
        }
        .frame(minWidth: 520, minHeight: 460)
        .background(TorwaechterTheme.canvasBackground(for: colorScheme))
        .task {
            if available {
                await monitor.syncStatus()
                monitor.checkExtensionStatus()
            }
        }
    }

    @ViewBuilder
    private func extensionStatusPill(_ state: InstalledExtensionState) -> some View {
        let tint: Color = switch state {
        case .active(_, true):
            TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
        case .active(_, false), .awaitingApproval:
            TorwaechterTheme.methodColor("PUT", scheme: colorScheme)
        case .active(_, nil):
            TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
        case .notInstalled, .unknown:
            .secondary
        }
        HStack(spacing: 5) {
            Circle()
                .fill(tint)
                .frame(width: 6, height: 6)
            Text(state.badgeText)
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(TorwaechterTheme.badgeFill(tint, scheme: colorScheme), in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(TorwaechterTheme.badgeStroke(tint, scheme: colorScheme), lineWidth: 0.75)
        )
    }

    @ViewBuilder
    private func extensionFeedbackBanner(_ feedback: ExtensionActionFeedback) -> some View {
        switch feedback {
        case .idle:
            EmptyView()
        case .working(let text):
            HStack(spacing: 7) {
                ProgressView().controlSize(.small)
                Text(text)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(TorwaechterTheme.subtleTint(for: colorScheme), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        case .success(let text):
            let tint = TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
            HStack(alignment: .top, spacing: 7) {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(tint)
                    .font(.caption)
                Text(text)
                    .font(.caption)
                    .textSelection(.enabled)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(TorwaechterTheme.badgeFill(tint, scheme: colorScheme), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(TorwaechterTheme.badgeStroke(tint, scheme: colorScheme), lineWidth: 0.75))
        case .warning(let text):
            let tint = TorwaechterTheme.methodColor("PUT", scheme: colorScheme)
            HStack(alignment: .top, spacing: 7) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(tint)
                    .font(.caption)
                Text(text)
                    .font(.caption)
                    .textSelection(.enabled)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(TorwaechterTheme.badgeFill(tint, scheme: colorScheme), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(TorwaechterTheme.badgeStroke(tint, scheme: colorScheme), lineWidth: 0.75))
        case .failure(let text):
            let tint = TorwaechterTheme.methodColor("DELETE", scheme: colorScheme)
            HStack(alignment: .top, spacing: 7) {
                Image(systemName: "xmark.octagon.fill")
                    .foregroundStyle(tint)
                    .font(.caption)
                Text(text)
                    .font(.caption)
                    .textSelection(.enabled)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(TorwaechterTheme.badgeFill(tint, scheme: colorScheme), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(TorwaechterTheme.badgeStroke(tint, scheme: colorScheme), lineWidth: 0.75))
        }
    }

    private func categoryTint(_ category: FlowProtocolCategory) -> Color {
        switch category {
        case .quic:
            return TorwaechterTheme.methodColor("PATCH", scheme: colorScheme)
        case .dns:
            return TorwaechterTheme.methodColor("PUT", scheme: colorScheme)
        case .tcp:
            return TorwaechterTheme.methodColor("GET", scheme: colorScheme)
        case .udp:
            return TorwaechterTheme.methodColor("POST", scheme: colorScheme)
        case .uninspectable:
            return TorwaechterTheme.methodColor("DELETE", scheme: colorScheme)
        }
    }

    @ViewBuilder
    private func protocolCoverageCard(snapshot: FlowSnapshot) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                ProSectionHeader(
                    title: "Protocol Coverage & Observability Limits",
                    systemImage: "eye.trianglebadge.exclamationmark"
                )
                Spacer()
                Text("Direct-routed · Metadata only")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
            }

            MonitorChipWrapLayout(spacing: 6) {
                if selectedCategory != nil {
                    Button {
                        selectedCategory = nil
                    } label: {
                        Text("All (\(snapshot.counts.recordedTotal))")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3.5)
                            .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                            .overlay(Capsule().strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 0.75))
                    }
                    .buttonStyle(.plain)
                }

                ForEach(FlowProtocolCategory.allCases, id: \.self) { category in
                    let count = snapshot.counts.count(for: category)
                    let tint = categoryTint(category)
                    let isSelected = selectedCategory == category
                    Button {
                        selectedCategory = isSelected ? nil : category
                    } label: {
                        HStack(spacing: 5) {
                            Circle()
                                .fill(tint)
                                .frame(width: 6, height: 6)
                            Text(category.badgeLabel)
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            if snapshot.isMetadataReport {
                                Text("\(count)")
                                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                                    .monospacedDigit()
                            }
                        }
                        .foregroundStyle(isSelected ? Color.white : tint)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3.5)
                        .background(
                            isSelected ? tint : TorwaechterTheme.badgeFill(tint, scheme: colorScheme),
                            in: Capsule()
                        )
                        .overlay(
                            Capsule()
                                .strokeBorder(TorwaechterTheme.badgeStroke(tint, scheme: colorScheme), lineWidth: 0.75)
                        )
                    }
                    .buttonStyle(.plain)
                    .help(category.shortDescription)
                }

                if snapshot.counts.overflow > 0 {
                    let warnTint = TorwaechterTheme.methodColor("DELETE", scheme: colorScheme)
                    HStack(spacing: 4) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                        Text("\(snapshot.counts.overflow) omitted (\(FlowFormat.maxEntries)-entry cap)")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    }
                    .foregroundStyle(warnTint)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3.5)
                    .background(TorwaechterTheme.badgeFill(warnTint, scheme: colorScheme), in: Capsule())
                    .overlay(
                        Capsule()
                            .strokeBorder(TorwaechterTheme.badgeStroke(warnTint, scheme: colorScheme), lineWidth: 0.75)
                    )
                    .help("In-memory buffer reached \(FlowFormat.maxEntries) entries; additional matching flows were counted without silent loss.")
                }
            }

            Text("Surfaces QUIC (UDP/443), direct DNS sockets (UDP/TCP 53, DoT/DoQ 853), TCP/UDP starts, and uninspectable flows. No payloads decrypted; system mDNSResponder lookups run outside app scope.")
                .font(.caption)
                .foregroundStyle(.secondary)

            DisclosureGroup(isExpanded: $showLimitations) {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(FlowSnapshot.observabilityLimitations) { item in
                        VStack(alignment: .leading, spacing: 1.5) {
                            Text(item.title)
                                .font(.caption.weight(.semibold))
                            Text(item.detail)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.top, 6)
            } label: {
                Text("Explicit observability limitations")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(cornerRadius: 12, padding: 12)
    }

    @ViewBuilder
    private func observedOutputView(snapshot: FlowSnapshot) -> some View {
        let filteredEntries: [FlowEntry] = {
            guard let selectedCategory else { return snapshot.entries }
            return snapshot.entries.filter { $0.category == selectedCategory }
        }()

        ScrollView([.vertical, .horizontal]) {
            if snapshot.isMetadataReport && !snapshot.entries.isEmpty && !showRawOutput {
                VStack(alignment: .leading, spacing: 6) {
                    Text(snapshot.header)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(SyntaxPalette.forScheme(colorScheme).consoleDimFg)
                        .textSelection(.enabled)

                    if filteredEntries.isEmpty, let selectedCategory {
                        Text("No \(selectedCategory.badgeLabel) flows observed in this snapshot.")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .padding(.top, 4)
                    } else {
                        ForEach(filteredEntries) { entry in
                            let tint = categoryTint(entry.category)
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(entry.timestamp)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(SyntaxPalette.forScheme(colorScheme).logTimestamp)
                                Text(entry.wireKind)
                                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(tint)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1.5)
                                    .background(TorwaechterTheme.badgeFill(tint, scheme: colorScheme), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                                Text(entry.signingID)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .foregroundStyle(SyntaxPalette.forScheme(colorScheme).consoleDimFg)
                                Text(entry.destination)
                                    .font(.system(size: 12, weight: .medium, design: .monospaced))
                                    .foregroundStyle(SyntaxPalette.forScheme(colorScheme).consoleDefaultFg)
                            }
                            .textSelection(.enabled)
                            .help(entry.category.shortDescription)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
            } else {
                Text(monitor.info)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(SyntaxPalette.forScheme(colorScheme).consoleDefaultFg)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
            }
        }
        .frame(maxWidth: .infinity, minHeight: 180, idealHeight: 240)
        .background(
            TorwaechterTheme.consoleBackground(for: colorScheme),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func monitorStepCard<Content: View>(
        number: Int,
        title: String,
        systemImage: String,
        count: Int? = nil,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                TorwaechterStepBadge(number: number)
                ProSectionHeader(title: title, systemImage: systemImage, count: count, tint: .accentColor)
            }
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(cornerRadius: 12, padding: 13)
    }
}

private struct MonitorChipWrapLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? 600
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(ProposedViewSize(width: maxWidth, height: nil))
            if x > 0 && x + size.width > maxWidth {
                x = 0
                y += rowHeight + spacing
                rowHeight = 0
            }
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
        return CGSize(width: maxWidth, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0
        for subview in subviews {
            let size = subview.sizeThatFits(ProposedViewSize(width: bounds.width, height: nil))
            if x > bounds.minX && x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + spacing
                rowHeight = 0
            }
            subview.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(width: min(size.width, bounds.width), height: size.height))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
    }
}
