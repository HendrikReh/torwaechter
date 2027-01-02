import AppKit
import FlowPolicy
import SwiftUI
import Security
@preconcurrency import NetworkExtension
@preconcurrency import SystemExtensions

@MainActor final class Monitor: NSObject, ObservableObject, @preconcurrency OSSystemExtensionRequestDelegate {
    static let identifier = "de.hendrikreh.torwaechter.flow"
    @Published var scopes:[Scope] = []
    @Published var info = "Select each signed app or helper explicitly."
    @Published var isActive = false
    private var manager: NETransparentProxyManager?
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
    func activate(removing: Bool = false) {
        let request = removing ? OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier:Self.identifier,queue:.main) :
            OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier:Self.identifier,queue:.main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) { info = "Approve in System Settings." }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: any Error) { info=error.localizedDescription }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        info = result == .completed ? "Extension request completed." : "A restart is required."
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .replace }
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
                    HStack(spacing: 8) {
                        Button("Activate extension") { monitor.activate() }
                            .help("Install or enable Torwächter's Network Extension (may require approval in System Settings)")
                        Button("Deactivate") { monitor.activate(removing: true) }
                            .help("Uninstall Torwächter's Network Extension from macOS")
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

            ProSectionHeader(title: "Observed Connection Output", systemImage: "waveform.path.ecg")

            ScrollView([.vertical, .horizontal]) {
                Text(monitor.info)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(SyntaxPalette.forScheme(colorScheme).consoleDefaultFg)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(
                TorwaechterTheme.consoleBackground(for: colorScheme),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
            )
        }
        .padding(18)
        .frame(minWidth: 520, minHeight: 460)
        .background(TorwaechterTheme.canvasBackground(for: colorScheme))
        .task {
            if available {
                await monitor.syncStatus()
            }
        }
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
