import FlowPolicy
import SwiftUI
import Security
@preconcurrency import NetworkExtension
@preconcurrency import SystemExtensions

@MainActor final class Monitor: NSObject, ObservableObject, @preconcurrency OSSystemExtensionRequestDelegate {
    static let identifier = "de.hendrikreh.torwaechter.flow"
    @Published var scopes:[Scope] = []
    @Published var info = "Select each signed app or helper explicitly."
    private var manager: NETransparentProxyManager?
    func select() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application,.executable]
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        for url in panel.urls {
            var code: SecStaticCode?
            var details: CFDictionary?
            guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
                  SecStaticCodeCheckValidity(code, [], nil) == errSecSuccess,
                  SecCodeCopySigningInformation(code,SecCSFlags(rawValue:kSecCSSigningInformation),&details) == errSecSuccess,
                  let dict = details as? [String:Any],
                  let id = dict[kSecCodeInfoIdentifier as String] as? String,
                  let hash = dict[kSecCodeInfoUnique as String] as? Data,
                  !hash.isEmpty && !id.isEmpty else {
                info = "Could not verify \(url.lastPathComponent)"
                continue
            }
            scopes.append(Scope(signingID:id,digest:hash,uid:getuid()))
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
                info="Stopped and removed monitoring configuration."
                return
            }
            guard !scopes.isEmpty else { return }
            let m = existing ?? NETransparentProxyManager()
            m.connection.stopVPNTunnel()
            let proto=NETunnelProviderProtocol()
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
            info="Starting. Refresh to see observed connections."
        } catch { info=error.localizedDescription }
    }
    func refresh() {
        guard let session=manager?.connection as? NETunnelProviderSession else { return }
        do {
            try session.sendProviderMessage(Data("read".utf8)) { [weak self] data in
                Task { @MainActor in self?.info = data.map { String(decoding:$0,as:UTF8.self) } ?? "No response" }
            }
        } catch { info=error.localizedDescription }
    }
    func stop() { manager?.connection.stopVPNTunnel() }
}

struct MonitoringView: View {
    @ObservedObject var monitor: Monitor
    private var available: Bool { FileManager.default.fileExists(atPath:Bundle.main.bundleURL.appending(path:"Contents/Library/SystemExtensions/"+Monitor.identifier+".systemextension").path) }
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            Text("Connection monitor").font(.title2.bold())
            Text("Records new connections in memory for selected builds and this user. No payload capture. Reselect after updates.")
            if !available {
                Text("This local build does not include a provisioned Network Extension. Use Record in the traffic window for explicit proxy inspection.").foregroundStyle(.secondary)
            }
            HStack {
                Button("Activate extension") { monitor.activate() }
                Button("Deactivate") { monitor.activate(removing:true) }
                Button("Select apps…") { monitor.select() }
                Button("Clear selection") { monitor.scopes=[] }
            }
            Text(monitor.scopes.map(\.signingID).joined(separator:", ")).textSelection(.enabled)
            HStack {
                Button("Start") { Task { await monitor.configure(remove:false) } }.disabled(monitor.scopes.isEmpty)
                Button("Refresh") { monitor.refresh() }
                Button("Stop and remove") { Task { await monitor.configure(remove:true) } }
            }
            ScrollView { Text(monitor.info).font(.system(.caption,design:.monospaced)).textSelection(.enabled) }
        }.padding().frame(minWidth:640,minHeight:420).disabled(!available)
    }
}
