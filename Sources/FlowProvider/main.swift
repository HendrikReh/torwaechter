import Foundation
import FlowPolicy
import Network
import NetworkExtension

// The provider observes new connections only. Returning false lets macOS route them directly.
final class FlowProvider: NETransparentProxyProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var scopes: [Scope] = []
    private var entries: [String] = []
    private var overflow = 0

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping @Sendable (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let data = proto.providerConfiguration?["scope"] as? Data,
              let values = try? JSONDecoder().decode([Scope].self, from:data), !values.isEmpty else {
            completionHandler(CocoaError(.fileReadCorruptFile))
            return
        }
        lock.withLock { scopes = values; entries = []; overflow = 0 }
        let rules = NETransparentProxyNetworkSettings(tunnelRemoteAddress:"127.0.0.1")
        rules.includedNetworkRules = [NENetworkRule(remoteNetworkEndpoint:nil,remotePrefix:0,
              localNetworkEndpoint:nil,localPrefix:0,protocol:.any,direction:.outbound)]
        setTunnelNetworkSettings(rules,completionHandler:completionHandler)
    }
    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let origin = flow.metaData
        guard let audit = origin.sourceAppAuditToken, audit.count == MemoryLayout<audit_token_t>.size else { return false }
        let uid = audit.withUnsafeBytes { $0.loadUnaligned(as:audit_token_t.self).val.1 }
        lock.withLock {
            guard scopes.contains(where: { $0.allows(origin.sourceAppSigningIdentifier,origin.sourceAppUniqueIdentifier,uid) }) else { return }
            if entries.count >= 200 { overflow += 1; return }
            let tcp = flow as? NEAppProxyTCPFlow
            let destination = flow.remoteHostname ?? tcp.map { String(describing:$0.remoteFlowEndpoint) } ?? "unavailable"
            let kind = tcp == nil ? "UDP" : "TCP"
            entries.append("\(Date().ISO8601Format())  \(origin.sourceAppSigningIdentifier)  \(kind)  \(destination)")
        }
        return false
    }
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard messageData == Data("read".utf8) else { completionHandler?(nil); return }
        let data = lock.withLock {
            Data((["Metadata only • \(overflow) omitted"]+entries).joined(separator:"\n").utf8)
        }
        completionHandler?(data)
    }
    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lock.withLock { scopes=[]; entries=[]; overflow=0 }
        completionHandler()
    }
}
NEProvider.startSystemExtensionMode()
dispatchMain()
