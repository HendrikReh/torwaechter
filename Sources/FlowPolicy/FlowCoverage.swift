import Foundation

public enum FlowTransport: String, Codable, Sendable, Equatable, Hashable {
    case tcp = "TCP"
    case udp = "UDP"
    case unknown = "UNKNOWN"
}

public enum FlowProtocolCategory: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case quic = "QUIC"
    case dns = "DNS"
    case tcp = "TCP"
    case udp = "UDP"
    case uninspectable = "UNINSPECTABLE"

    public var badgeLabel: String {
        switch self {
        case .quic: "QUIC"
        case .dns: "DNS"
        case .tcp: "TCP"
        case .udp: "UDP"
        case .uninspectable: "Uninspectable"
        }
    }

    public var shortDescription: String {
        switch self {
        case .quic:
            "UDP/443 (heuristic QUIC/HTTP3); encrypted payloads uninspectable, direct-routed"
        case .dns:
            "Direct DNS socket metadata only (UDP/TCP 53, DoT/DoQ 853); no query names or system mDNSResponder attribution"
        case .tcp:
            "TCP connection-start metadata only, direct-routed; use explicit loopback proxy for HTTP/HTTPS payloads"
        case .udp:
            "UDP connection-start metadata only, direct-routed; payloads uninspectable"
        case .uninspectable:
            "Remote destination or transport unavailable to transparent proxy; direct-routed without payload capture"
        }
    }
}

public struct FlowObservabilityLimitation: Sendable, Equatable, Identifiable {
    public let id: String
    public let title: String
    public let detail: String

    public init(id: String, title: String, detail: String) {
        self.id = id
        self.title = title
        self.detail = detail
    }
}

public struct FlowClassification: Sendable, Equatable {
    public let category: FlowProtocolCategory
    public let wireKind: String
    public let destination: String
    public let port: UInt16?
    public let isMetadataOnly: Bool
    public let observabilityLimitation: String

    public init(
        category: FlowProtocolCategory,
        wireKind: String,
        destination: String,
        port: UInt16?,
        isMetadataOnly: Bool = true,
        observabilityLimitation: String
    ) {
        self.category = category
        self.wireKind = wireKind
        self.destination = destination
        self.port = port
        self.isMetadataOnly = isMetadataOnly
        self.observabilityLimitation = observabilityLimitation
    }
}

public enum FlowClassifier {
    public static let quicPort: UInt16 = 443
    public static let dnsPort: UInt16 = 53
    public static let dnsEncryptedPort: UInt16 = 853

    /// Extracts a trailing TCP/UDP port from `host:port`, `ipv4:port`, or `[ipv6]:port` without
    /// misinterpreting bare IPv6 addresses (e.g. `2001:db8::443`) as having a port.
    public static func extractPort(from value: String?) -> UInt16? {
        guard let raw = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              raw.lowercased() != "unavailable" else {
            return nil
        }

        if raw.hasPrefix("[") {
            guard let closing = raw.range(of: "]:") else { return nil }
            let portString = String(raw[closing.upperBound...])
            return parsePort(portString)
        }

        let colons = raw.indices.filter { raw[$0] == ":" }
        guard colons.count == 1, let colon = colons.first else {
            return nil
        }
        let portString = String(raw[raw.index(after: colon)...])
        return parsePort(portString)
    }

    private static func parsePort(_ string: String) -> UInt16? {
        guard !string.isEmpty, string.allSatisfy(\.isNumber),
              let value = UInt16(string), value > 0 else {
            return nil
        }
        return value
    }

    /// Formats the best available destination string, preserving an available hostname while
    /// keeping the observed remote port when known so protocol context is never lost.
    public static func formatDestination(
        remoteHostname: String?,
        endpointDescription: String?,
        port: UInt16?
    ) -> String {
        let host = normalizedNonEmpty(remoteHostname)
        let endpoint = normalizedNonEmpty(endpointDescription)
        let effectivePort = port ?? extractPort(from: endpoint) ?? extractPort(from: host)

        if let host {
            if extractPort(from: host) != nil {
                return host
            }
            if let effectivePort {
                if host.contains(":") && !host.hasPrefix("[") {
                    return "[\(host)]:\(effectivePort)"
                }
                return "\(host):\(effectivePort)"
            }
            return host
        }

        if let endpoint {
            if extractPort(from: endpoint) != nil {
                return endpoint
            }
            if let effectivePort {
                if endpoint.contains(":") && !endpoint.hasPrefix("[") {
                    return "[\(endpoint)]:\(effectivePort)"
                }
                return "\(endpoint):\(effectivePort)"
            }
            return endpoint
        }

        return "unavailable"
    }

    public static func classify(
        transport: FlowTransport,
        remoteHostname: String?,
        endpointDescription: String?,
        port: UInt16? = nil
    ) -> FlowClassification {
        let effectivePort = port
            ?? extractPort(from: endpointDescription)
            ?? extractPort(from: remoteHostname)
        let destination = formatDestination(
            remoteHostname: remoteHostname,
            endpointDescription: endpointDescription,
            port: effectivePort
        )

        if transport == .unknown || destination == "unavailable" {
            let wireKind = transport == .unknown
                ? "UNINSPECTABLE"
                : "UNINSPECTABLE (\(transport.rawValue))"
            return FlowClassification(
                category: .uninspectable,
                wireKind: wireKind,
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.uninspectable.shortDescription
            )
        }

        switch (transport, effectivePort) {
        case (.udp, quicPort):
            return FlowClassification(
                category: .quic,
                wireKind: "QUIC (UDP/443)",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.quic.shortDescription
            )
        case (.udp, dnsPort):
            return FlowClassification(
                category: .dns,
                wireKind: "DNS (UDP/53)",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.dns.shortDescription
            )
        case (.tcp, dnsPort):
            return FlowClassification(
                category: .dns,
                wireKind: "DNS (TCP/53)",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.dns.shortDescription
            )
        case (.tcp, dnsEncryptedPort):
            return FlowClassification(
                category: .dns,
                wireKind: "DNS/DoT (TCP/853)",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.dns.shortDescription
            )
        case (.udp, dnsEncryptedPort):
            return FlowClassification(
                category: .dns,
                wireKind: "DNS/DoQ (UDP/853)",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.dns.shortDescription
            )
        case (.tcp, _):
            return FlowClassification(
                category: .tcp,
                wireKind: "TCP",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.tcp.shortDescription
            )
        case (.udp, _):
            return FlowClassification(
                category: .udp,
                wireKind: "UDP",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.udp.shortDescription
            )
        case (.unknown, _):
            return FlowClassification(
                category: .uninspectable,
                wireKind: "UNINSPECTABLE",
                destination: destination,
                port: effectivePort,
                isMetadataOnly: true,
                observabilityLimitation: FlowProtocolCategory.uninspectable.shortDescription
            )
        }
    }

    private static func normalizedNonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed.lowercased() != "unavailable" else {
            return nil
        }
        return trimmed
    }
}

public struct FlowCoverageCounts: Sendable, Equatable {
    public var quic: Int
    public var dns: Int
    public var tcp: Int
    public var udp: Int
    public var uninspectable: Int
    public var overflow: Int

    public init(
        quic: Int = 0,
        dns: Int = 0,
        tcp: Int = 0,
        udp: Int = 0,
        uninspectable: Int = 0,
        overflow: Int = 0
    ) {
        self.quic = quic
        self.dns = dns
        self.tcp = tcp
        self.udp = udp
        self.uninspectable = uninspectable
        self.overflow = overflow
    }

    public var recordedTotal: Int {
        quic + dns + tcp + udp + uninspectable
    }

    public mutating func record(_ category: FlowProtocolCategory) {
        switch category {
        case .quic: quic += 1
        case .dns: dns += 1
        case .tcp: tcp += 1
        case .udp: udp += 1
        case .uninspectable: uninspectable += 1
        }
    }

    public func count(for category: FlowProtocolCategory) -> Int {
        switch category {
        case .quic: quic
        case .dns: dns
        case .tcp: tcp
        case .udp: udp
        case .uninspectable: uninspectable
        }
    }
}

public struct FlowEntry: Sendable, Equatable, Identifiable {
    public let id: String
    public let timestamp: String
    public let signingID: String
    public let wireKind: String
    public let category: FlowProtocolCategory
    public let destination: String
    public let port: UInt16?
    public let rawLine: String

    public init(
        id: String,
        timestamp: String,
        signingID: String,
        wireKind: String,
        category: FlowProtocolCategory,
        destination: String,
        port: UInt16?,
        rawLine: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.signingID = signingID
        self.wireKind = wireKind
        self.category = category
        self.destination = destination
        self.port = port
        self.rawLine = rawLine
    }
}

public enum FlowFormat {
    public static let maxEntries = 200

    public static func entryLine(
        timestamp: String,
        signingID: String,
        classification: FlowClassification
    ) -> String {
        "\(timestamp)  \(signingID)  \(classification.wireKind)  \(classification.destination)"
    }

    public static func headerLine(overflow: Int, counts: FlowCoverageCounts) -> String {
        let breakdown = [
            "QUIC \(counts.quic)",
            "DNS \(counts.dns)",
            "TCP \(counts.tcp)",
            "UDP \(counts.udp)",
            "Uninspectable \(counts.uninspectable)"
        ].joined(separator: " · ")
        return "Metadata only • \(overflow) omitted • Direct-routed (no payload capture) • \(breakdown)"
    }

    public static func renderReport(
        entries: [String],
        overflow: Int,
        counts: FlowCoverageCounts
    ) -> String {
        ([headerLine(overflow: overflow, counts: counts)] + entries).joined(separator: "\n")
    }
}

public struct FlowSnapshot: Sendable, Equatable {
    public static let observabilityLimitations: [FlowObservabilityLimitation] = [
        FlowObservabilityLimitation(
            id: "direct-routing",
            title: "Direct-routed metadata only",
            detail: "FlowProvider returns false on every new flow so macOS routes traffic directly. Zero payloads, headers, or TLS keys are captured, and certificate pinning is never bypassed."
        ),
        FlowObservabilityLimitation(
            id: "quic-udp",
            title: "QUIC (UDP/443) & UDP are payload-uninspectable",
            detail: "Outbound UDP flows to port 443 are heuristically labeled QUIC (UDP/443). Encrypted QUIC/HTTP3 and raw UDP payloads cannot be inspected by the extension or the explicit HTTP proxy."
        ),
        FlowObservabilityLimitation(
            id: "dns-boundary",
            title: "Available DNS metadata & mDNSResponder boundary",
            detail: "Direct app sockets to UDP/TCP 53 or DoT/DoQ 853 appear as destination metadata only (no query names or answers). Standard macOS lookups resolved via system mDNSResponder run outside the selected app's code-signing scope."
        ),
        FlowObservabilityLimitation(
            id: "uninspectable-overflow",
            title: "Uninspectable, pre-existing & omitted flows",
            detail: "Flows without an exposed remote hostname/endpoint are flagged Uninspectable. Connections opened before Start, unselected helpers/daemons, and events past the \(FlowFormat.maxEntries)-entry in-memory cap (reported as omitted) are not recorded."
        )
    ]

    public let header: String
    public let isMetadataReport: Bool
    public let entries: [FlowEntry]
    public let counts: FlowCoverageCounts

    public init(
        header: String,
        isMetadataReport: Bool,
        entries: [FlowEntry],
        counts: FlowCoverageCounts
    ) {
        self.header = header
        self.isMetadataReport = isMetadataReport
        self.entries = entries
        self.counts = counts
    }

    public static func parse(_ raw: String) -> FlowSnapshot {
        let lines = raw.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
        guard let firstLine = lines.first else {
            return FlowSnapshot(header: "", isMetadataReport: false, entries: [], counts: FlowCoverageCounts())
        }

        let isReport = firstLine.hasPrefix("Metadata only")
        guard isReport else {
            return FlowSnapshot(header: firstLine, isMetadataReport: false, entries: [], counts: FlowCoverageCounts())
        }

        var counts = FlowCoverageCounts(overflow: parseOverflow(from: firstLine))
        var parsedEntries: [FlowEntry] = []

        for (index, line) in lines.dropFirst().enumerated() {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            if let entry = parseEntryLine(trimmed, index: index) {
                counts.record(entry.category)
                parsedEntries.append(entry)
            }
        }

        return FlowSnapshot(
            header: firstLine,
            isMetadataReport: true,
            entries: parsedEntries,
            counts: counts
        )
    }

    private static func parseOverflow(from header: String) -> Int {
        let parts = header.components(separatedBy: "•")
        for part in parts {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            if trimmed.hasSuffix(" omitted") {
                let numberText = trimmed.dropLast(" omitted".count).trimmingCharacters(in: .whitespaces)
                if let value = Int(numberText), value >= 0 {
                    return value
                }
            }
        }
        return 0
    }

    private static func parseEntryLine(_ line: String, index: Int) -> FlowEntry? {
        let fields = line.components(separatedBy: "  ")
        guard fields.count >= 4 else { return nil }
        let timestamp = fields[0]
        let signingID = fields[1]
        let rawKind = fields[2]
        let destination = fields[3...].joined(separator: "  ")

        let category: FlowProtocolCategory
        let wireKind: String
        let port: UInt16?

        if rawKind.hasPrefix("UNINSPECTABLE") {
            category = .uninspectable
            wireKind = rawKind
            port = FlowClassifier.extractPort(from: destination)
        } else if rawKind.hasPrefix("QUIC") {
            category = .quic
            wireKind = rawKind
            port = FlowClassifier.extractPort(from: destination) ?? FlowClassifier.quicPort
        } else if rawKind.hasPrefix("DNS") {
            category = .dns
            wireKind = rawKind
            port = FlowClassifier.extractPort(from: destination)
        } else if rawKind == "TCP" || rawKind == "UDP" {
            let transport: FlowTransport = (rawKind == "TCP") ? .tcp : .udp
            let classified = FlowClassifier.classify(
                transport: transport,
                remoteHostname: nil,
                endpointDescription: destination,
                port: nil
            )
            category = classified.category
            wireKind = classified.wireKind
            port = classified.port
        } else {
            category = .uninspectable
            wireKind = rawKind
            port = FlowClassifier.extractPort(from: destination)
        }

        return FlowEntry(
            id: "\(index)-\(timestamp)-\(signingID)-\(destination)",
            timestamp: timestamp,
            signingID: signingID,
            wireKind: wireKind,
            category: category,
            destination: destination,
            port: port,
            rawLine: line
        )
    }
}
