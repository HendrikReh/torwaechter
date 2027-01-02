import AppKit
import FlowPolicy
import Foundation
import SwiftUI
import Testing
@testable import Torwaechter

@Test func classifiesQUICDNSAndTCPUDPFlowsPreservingHostAndPort() {
    // QUIC over UDP/443 with available hostname preserves both hostname and port
    let quicWithHost = FlowClassifier.classify(
        transport: .udp,
        remoteHostname: "claude.ai",
        endpointDescription: "160.79.104.10:443",
        port: 443
    )
    #expect(quicWithHost.category == .quic)
    #expect(quicWithHost.wireKind == "QUIC (UDP/443)")
    #expect(quicWithHost.destination == "claude.ai:443")
    #expect(quicWithHost.port == 443)
    #expect(quicWithHost.isMetadataOnly)

    // QUIC over UDP/443 with IPv6 endpoint only
    let quicIPv6 = FlowClassifier.classify(
        transport: .udp,
        remoteHostname: nil,
        endpointDescription: "[2606:4700:4700::1111]:443",
        port: 443
    )
    #expect(quicIPv6.category == .quic)
    #expect(quicIPv6.wireKind == "QUIC (UDP/443)")
    #expect(quicIPv6.destination == "[2606:4700:4700::1111]:443")

    // Available DNS metadata: UDP/53, TCP/53, DoT TCP/853, DoQ UDP/853
    let dnsUDP = FlowClassifier.classify(
        transport: .udp,
        remoteHostname: nil,
        endpointDescription: "1.1.1.1:53",
        port: 53
    )
    #expect(dnsUDP.category == .dns)
    #expect(dnsUDP.wireKind == "DNS (UDP/53)")
    #expect(dnsUDP.destination == "1.1.1.1:53")

    let dnsTCP = FlowClassifier.classify(
        transport: .tcp,
        remoteHostname: "dns.google",
        endpointDescription: "8.8.8.8:53",
        port: 53
    )
    #expect(dnsTCP.category == .dns)
    #expect(dnsTCP.wireKind == "DNS (TCP/53)")
    #expect(dnsTCP.destination == "dns.google:53")

    let dnsDoT = FlowClassifier.classify(
        transport: .tcp,
        remoteHostname: "one.one.one.one",
        endpointDescription: "1.1.1.1:853",
        port: 853
    )
    #expect(dnsDoT.category == .dns)
    #expect(dnsDoT.wireKind == "DNS/DoT (TCP/853)")
    #expect(dnsDoT.destination == "one.one.one.one:853")

    let dnsDoQ = FlowClassifier.classify(
        transport: .udp,
        remoteHostname: "dns.adguard-dns.com",
        endpointDescription: "94.140.14.14:853",
        port: 853
    )
    #expect(dnsDoQ.category == .dns)
    #expect(dnsDoQ.wireKind == "DNS/DoQ (UDP/853)")
    #expect(dnsDoQ.destination == "dns.adguard-dns.com:853")

    // Standard TCP/443 and non-QUIC UDP
    let tcp443 = FlowClassifier.classify(
        transport: .tcp,
        remoteHostname: "api.anthropic.com",
        endpointDescription: "160.79.104.10:443",
        port: 443
    )
    #expect(tcp443.category == .tcp)
    #expect(tcp443.wireKind == "TCP")
    #expect(tcp443.destination == "api.anthropic.com:443")

    let udpStun = FlowClassifier.classify(
        transport: .udp,
        remoteHostname: "stun.l.google.com",
        endpointDescription: "142.250.21.127:19302",
        port: 19302
    )
    #expect(udpStun.category == .udp)
    #expect(udpStun.wireKind == "UDP")
    #expect(udpStun.destination == "stun.l.google.com:19302")
}

@Test func classifiesUninspectableFlowsAndBareIPv6Safely() {
    let missingUDP = FlowClassifier.classify(
        transport: .udp,
        remoteHostname: nil,
        endpointDescription: nil,
        port: nil
    )
    #expect(missingUDP.category == .uninspectable)
    #expect(missingUDP.wireKind == "UNINSPECTABLE (UDP)")
    #expect(missingUDP.destination == "unavailable")

    let unknownFlow = FlowClassifier.classify(
        transport: .unknown,
        remoteHostname: "opaque.example",
        endpointDescription: nil,
        port: nil
    )
    #expect(unknownFlow.category == .uninspectable)
    #expect(unknownFlow.wireKind == "UNINSPECTABLE")

    // Bare IPv6 ending in :443 must not be mistaken for port 443 (QUIC)
    let bareIPv6 = FlowClassifier.classify(
        transport: .udp,
        remoteHostname: nil,
        endpointDescription: "2001:db8::443",
        port: nil
    )
    #expect(bareIPv6.port == nil)
    #expect(bareIPv6.category == .udp)
    #expect(bareIPv6.destination == "2001:db8::443")
}

@Test func parsesEnrichedAndLegacyFlowReportsWithOverflowAndCounts() {
    var counts = FlowCoverageCounts()
    let entries = [
        FlowClassifier.classify(transport: .udp, remoteHostname: "claude.ai", endpointDescription: "160.79.104.10:443", port: 443),
        FlowClassifier.classify(transport: .udp, remoteHostname: nil, endpointDescription: "1.1.1.1:53", port: 53),
        FlowClassifier.classify(transport: .tcp, remoteHostname: "api.anthropic.com", endpointDescription: "160.79.104.10:443", port: 443),
        FlowClassifier.classify(transport: .udp, remoteHostname: nil, endpointDescription: "198.51.100.5:3478", port: 3478),
        FlowClassifier.classify(transport: .udp, remoteHostname: nil, endpointDescription: nil, port: nil)
    ]
    let lines = entries.enumerated().map { idx, classification in
        counts.record(classification.category)
        return FlowFormat.entryLine(
            timestamp: "2027-01-02T18:00:0\(idx)Z",
            signingID: "com.google.Chrome.helper",
            classification: classification
        )
    }

    let report = FlowFormat.renderReport(entries: lines, overflow: 17, counts: counts)
    let parsed = FlowSnapshot.parse(report)

    #expect(parsed.isMetadataReport)
    #expect(parsed.counts.overflow == 17)
    #expect(parsed.counts.quic == 1)
    #expect(parsed.counts.dns == 1)
    #expect(parsed.counts.tcp == 1)
    #expect(parsed.counts.udp == 1)
    #expect(parsed.counts.uninspectable == 1)
    #expect(parsed.counts.recordedTotal == 5)
    #expect(parsed.entries.count == 5)

    // Backwards compatibility with legacy FlowProvider output lines
    let legacyReport = """
    Metadata only • 4 omitted
    2027-01-01T23:40:12Z  com.google.Chrome.helper  UDP  142.250.185.78:443
    2027-01-01T23:40:13Z  com.example.app  UDP  8.8.8.8:53
    2027-01-01T23:40:14Z  com.example.app  TCP  1.1.1.1:853
    2027-01-01T23:40:15Z  com.anthropic.claudefordesktop.helper  TCP  api.anthropic.com
    2027-01-01T23:40:16Z  com.example.app  UDP  unavailable
    """
    let legacyParsed = FlowSnapshot.parse(legacyReport)
    #expect(legacyParsed.isMetadataReport)
    #expect(legacyParsed.counts.overflow == 4)
    #expect(legacyParsed.counts.quic == 1)
    #expect(legacyParsed.counts.dns == 2)
    #expect(legacyParsed.counts.tcp == 1)
    #expect(legacyParsed.counts.uninspectable == 1)

    // Non-report status text does not masquerade as a flow report
    let status = FlowSnapshot.parse("Select each signed app or helper explicitly.")
    #expect(!status.isMetadataReport)
    #expect(status.entries.isEmpty)
    #expect(status.counts.recordedTotal == 0)
    #expect(FlowSnapshot.observabilityLimitations.count == 4)
}

@MainActor @Test func monitoringViewRendersProtocolCoverageAndLimitationsInLightAndDark() {
    _ = NSApplication.shared
    let monitor = Monitor()
    monitor.isActive = true
    monitor.info = """
    Metadata only • 3 omitted • Direct-routed (no payload capture) • QUIC 1 · DNS 1 · TCP 1 · UDP 1 · Uninspectable 1
    2027-01-02T18:00:00Z  com.google.Chrome.helper  QUIC (UDP/443)  claude.ai:443
    2027-01-02T18:00:01Z  com.example.app  DNS (UDP/53)  1.1.1.1:53
    2027-01-02T18:00:02Z  com.anthropic.claudefordesktop.helper  TCP  api.anthropic.com:443
    2027-01-02T18:00:03Z  com.example.app  UDP  198.51.100.5:3478
    2027-01-02T18:00:04Z  com.example.app  UNINSPECTABLE (UDP)  unavailable
    """

    #expect(monitor.coverageSnapshot.isMetadataReport)
    #expect(monitor.coverageSnapshot.counts.quic == 1)
    #expect(monitor.coverageSnapshot.counts.dns == 1)
    #expect(monitor.coverageSnapshot.counts.tcp == 1)

    monitor.installedExtension = .active(version: "0.4.1 (1.20270102.67556)", upToDate: true)
    monitor.extensionFeedback = .success("Extension updated and active: 0.1.0 (1.20270101.84973) → 0.4.1 (1.20270102.67556).")
    #expect(monitor.installedExtension.badgeText == "Active · 0.4.1 (1.20270102.67556) (Up to date)")
    #expect(InstalledExtensionState.active(version: "0.1.0 (1)", upToDate: false).badgeText.contains("Update available"))
    #expect(InstalledExtensionState.awaitingApproval(version: "0.4.1").badgeText.contains("Awaiting approval"))
    #expect(monitor.coverageSnapshot.counts.udp == 1)
    #expect(monitor.coverageSnapshot.counts.uninspectable == 1)
    #expect(monitor.coverageSnapshot.counts.overflow == 3)

    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let host = NSHostingView(
            rootView: MonitoringView(monitor: monitor)
                .preferredColorScheme(scheme)
                .frame(width: 760, height: 640)
        )
        host.frame = NSRect(x: 0, y: 0, width: 760, height: 640)
        host.layoutSubtreeIfNeeded()
        #expect(host.fittingSize.width > 0)
        #expect(host.fittingSize.height > 0)
    }
}
