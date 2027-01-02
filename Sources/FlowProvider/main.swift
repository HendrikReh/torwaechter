import Foundation
import FlowPolicy
import Network
@preconcurrency import NetworkExtension

// The provider observes new connection starts only. Returning false lets macOS route them directly.
final class FlowProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling, @unchecked Sendable {
    private let lock = NSLock()
    private var scopes: [Scope] = []
    private var entries: [String] = []
    private var counts = FlowCoverageCounts()
    private var overflow = 0

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let data = proto.providerConfiguration?["scope"] as? Data,
              let values = try? JSONDecoder().decode([Scope].self, from: data), !values.isEmpty else {
            completionHandler(CocoaError(.fileReadCorruptFile))
            return
        }
        lock.withLock {
            scopes = values
            entries = []
            counts = FlowCoverageCounts()
            overflow = 0
        }
        let rules = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        rules.includedNetworkRules = [
            NENetworkRule(
                remoteNetworkEndpoint: nil,
                remotePrefix: 0,
                localNetworkEndpoint: nil,
                localPrefix: 0,
                protocol: .any,
                direction: .outbound
            )
        ]
        nonisolated(unsafe) let finish = completionHandler
        setTunnelNetworkSettings(rules) { finish($0) }
    }

    private func describeEndpoint(_ endpoint: NWEndpoint) -> (description: String, port: UInt16?) {
        switch endpoint {
        case let .hostPort(host, port):
            let hostString = "\(host)"
            let formattedHost = (hostString.contains(":") && !hostString.hasPrefix("["))
                ? "[\(hostString)]"
                : hostString
            return ("\(formattedHost):\(port.rawValue)", port.rawValue)
        case let .service(name, type, domain, _):
            return ("\(name).\(type).\(domain)", nil)
        case let .url(url):
            let port = url.port.flatMap { UInt16(exactly: $0) }
            return (url.absoluteString, port)
        case let .unix(path):
            return ("unix:\(path)", nil)
        case .opaque:
            return ("opaque", nil)
        @unknown default:
            return (String(describing: endpoint), nil)
        }
    }

    private func record(_ flow: NEAppProxyFlow, classification: FlowClassification) {
        let origin = flow.metaData
        guard let audit = origin.sourceAppAuditToken, audit.count == MemoryLayout<audit_token_t>.size else { return }
        let uid = audit.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self).val.1 }
        lock.withLock {
            guard scopes.contains(where: { $0.allows(origin.sourceAppSigningIdentifier, origin.sourceAppUniqueIdentifier, uid) }) else { return }
            if entries.count >= FlowFormat.maxEntries {
                overflow += 1
                return
            }
            counts.record(classification.category)
            entries.append(
                FlowFormat.entryLine(
                    timestamp: Date().ISO8601Format(),
                    signingID: origin.sourceAppSigningIdentifier,
                    classification: classification
                )
            )
        }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let tcp = flow as? NEAppProxyTCPFlow {
            let endpoint = describeEndpoint(tcp.remoteFlowEndpoint)
            let classification = FlowClassifier.classify(
                transport: .tcp,
                remoteHostname: flow.remoteHostname,
                endpointDescription: endpoint.description,
                port: endpoint.port
            )
            record(flow, classification: classification)
            return false
        }

        let transport: FlowTransport = (flow is NEAppProxyUDPFlow) ? .udp : .unknown
        let classification = FlowClassifier.classify(
            transport: transport,
            remoteHostname: flow.remoteHostname,
            endpointDescription: nil,
            port: nil
        )
        record(flow, classification: classification)
        return false
    }

    func handleNewUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteFlowEndpoint remoteEndpoint: NWEndpoint
    ) -> Bool {
        let endpoint = describeEndpoint(remoteEndpoint)
        let classification = FlowClassifier.classify(
            transport: .udp,
            remoteHostname: flow.remoteHostname,
            endpointDescription: endpoint.description,
            port: endpoint.port
        )
        record(flow, classification: classification)
        return false
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard messageData == Data("read".utf8) else { completionHandler?(nil); return }
        let data = lock.withLock {
            Data(FlowFormat.renderReport(entries: entries, overflow: overflow, counts: counts).utf8)
        }
        completionHandler?(data)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        lock.withLock {
            scopes = []
            entries = []
            counts = FlowCoverageCounts()
            overflow = 0
        }
        completionHandler()
    }
}

NEProvider.startSystemExtensionMode()
dispatchMain()
