import Foundation
import SwiftUI

// MARK: - Core Exchange & Telemetry Models

struct ClientInfo: Codable, Sendable, Equatable, Hashable {
    let app: String
    let process: String
    let pid: Int
}

struct KeyValuePair: Identifiable, Sendable, Equatable, Hashable {
    let id: String
    let key: String
    let value: String
}

enum JSONValue: Sendable, Equatable, Hashable, Codable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case array([JSONValue])
    case object([String: JSONValue])
    case null

    init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? container.decode(Double.self) {
            self = .number(n)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([JSONValue].self) {
            self = .array(arr)
        } else if let dict = try? container.decode([String: JSONValue].self) {
            self = .object(dict)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported JSON value")
        }
    }

    func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let s): try container.encode(s)
        case .number(let n): try container.encode(n)
        case .bool(let b): try container.encode(b)
        case .array(let a): try container.encode(a)
        case .object(let o): try container.encode(o)
        case .null: try container.encodeNil()
        }
    }

    static func from(any value: Any) -> JSONValue {
        if value is NSNull { return .null }
        if let num = value as? NSNumber {
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return .bool(num.boolValue)
            }
            return .number(num.doubleValue)
        }
        if let str = value as? String { return .string(str) }
        if let arr = value as? [Any] { return .array(arr.map(JSONValue.from(any:))) }
        if let dict = value as? [String: Any] {
            var mapped: [String: JSONValue] = [:]
            mapped.reserveCapacity(dict.count)
            for (k, v) in dict {
                mapped[k] = JSONValue.from(any: v)
            }
            return .object(mapped)
        }
        return .string(String(describing: value))
    }

    var scalarString: String {
        switch self {
        case .string(let s): return s
        case .number(let n):
            if n.rounded(.towardZero) == n && abs(n) < 1e15 {
                return String(Int64(n))
            }
            return String(n)
        case .bool(let b): return b ? "true" : "false"
        case .null: return "null"
        case .array(let a): return "[\(a.count) items]"
        case .object(let o): return "{\(o.count) keys}"
        }
    }

    func flattened(prefix: String = "") -> [(keyPath: String, value: String)] {
        switch self {
        case .object(let dict):
            if dict.isEmpty {
                return prefix.isEmpty ? [] : [(prefix, "{}")]
            }
            var out: [(String, String)] = []
            for key in dict.keys.sorted() {
                let next = prefix.isEmpty ? key : "\(prefix).\(key)"
                if let child = dict[key] {
                    out.append(contentsOf: child.flattened(prefix: next))
                }
            }
            return out
        case .array(let arr):
            if arr.isEmpty {
                return prefix.isEmpty ? [] : [(prefix, "[]")]
            }
            var out: [(String, String)] = []
            for (idx, item) in arr.enumerated() {
                let next = prefix.isEmpty ? "[\(idx)]" : "\(prefix)[\(idx)]"
                out.append(contentsOf: item.flattened(prefix: next))
            }
            return out
        case .string, .number, .bool, .null:
            return [(prefix.isEmpty ? "$" : prefix, scalarString)]
        }
    }
}

struct TunnelFailure: Codable, Sendable, Equatable, Hashable {
    let side: String
    let operation: String
    let kind: String
    let clientEof: Bool
    let originEof: Bool

    enum CodingKeys: String, CodingKey {
        case side, operation, kind
        case clientEof = "client_eof"
        case originEof = "origin_eof"
    }

    init(side: String, operation: String, kind: String, clientEof: Bool = false, originEof: Bool = false) {
        self.side = side
        self.operation = operation
        self.kind = kind
        self.clientEof = clientEof
        self.originEof = originEof
    }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        side = try c.decodeIfPresent(String.self, forKey: .side) ?? "unknown"
        operation = try c.decodeIfPresent(String.self, forKey: .operation) ?? "unknown"
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "other"
        clientEof = try c.decodeIfPresent(Bool.self, forKey: .clientEof) ?? false
        originEof = try c.decodeIfPresent(Bool.self, forKey: .originEof) ?? false
    }

    var summary: String {
        "\(side) \(operation): \(kind)"
    }
}

struct FindingEvidence: Codable, Sendable, Equatable, Hashable {
    let host: String?
    let method: String?
    let path: String?
    let fields: [String]?
    let status: Int?
    let coverage: String?
    let entropyBits: Double?
    let opaqueBlobBytes: Int?

    enum CodingKeys: String, CodingKey {
        case host, method, path, fields, status, coverage
        case entropyBits = "entropy_bits"
        case opaqueBlobBytes = "opaque_blob_bytes"
    }

    init(
        host: String? = nil,
        method: String? = nil,
        path: String? = nil,
        fields: [String]? = nil,
        status: Int? = nil,
        coverage: String? = nil,
        entropyBits: Double? = nil,
        opaqueBlobBytes: Int? = nil
    ) {
        self.host = host
        self.method = method
        self.path = path
        self.fields = fields
        self.status = status
        self.coverage = coverage
        self.entropyBits = entropyBits
        self.opaqueBlobBytes = opaqueBlobBytes
    }
}

struct Finding: Identifiable, Codable, Sendable, Equatable, Hashable {
    let inference: String
    let category: String
    let confidence: String
    let missingFields: [String]?
    let additionalFields: [String]?
    let sensitiveContextFields: [String]?
    let evidence: FindingEvidence?

    var id: String {
        "\(category)|\(inference)|\(evidence?.path ?? "")|\(confidence)"
    }

    enum CodingKeys: String, CodingKey {
        case inference, category, confidence, evidence
        case missingFields = "missing_fields"
        case additionalFields = "additional_fields"
        case sensitiveContextFields = "sensitive_context_fields"
    }

    init(
        inference: String,
        category: String,
        confidence: String,
        missingFields: [String]? = nil,
        additionalFields: [String]? = nil,
        sensitiveContextFields: [String]? = nil,
        evidence: FindingEvidence? = nil
    ) {
        self.inference = inference
        self.category = category
        self.confidence = confidence
        self.missingFields = missingFields
        self.additionalFields = additionalFields
        self.sensitiveContextFields = sensitiveContextFields
        self.evidence = evidence
    }
}

enum VisibilityTier: String, Sendable, CaseIterable {
    case inspected
    case opaqueTunnel
    case tlsFailed
    case tunnelError

    var title: String {
        switch self {
        case .inspected: "Inspected"
        case .opaqueTunnel: "Opaque Tunnel"
        case .tlsFailed: "TLS Failed"
        case .tunnelError: "Tunnel Error"
        }
    }

    var systemImage: String {
        switch self {
        case .inspected: "eye.fill"
        case .opaqueTunnel: "lock.fill"
        case .tlsFailed: "exclamationmark.shield.fill"
        case .tunnelError: "bolt.horizontal.circle.fill"
        }
    }

    var color: Color {
        switch self {
        case .inspected: .green
        case .opaqueTunnel: .blue
        case .tlsFailed: .red
        case .tunnelError: .orange
        }
    }

    var explanation: String {
        switch self {
        case .inspected:
            "Explicitly inspected with session client trust. Method, path, headers, query parameters, and policy-allowed payload fields were captured."
        case .opaqueTunnel:
            "Relayed as an encrypted CONNECT tunnel without payload inspection. Only host, timing, and directional byte counts were observed."
        case .tlsFailed:
            "TLS handshake failed before HTTP exchange completed. Primary TLS error evidence is preserved verbatim."
        case .tunnelError:
            "Tunnel relay terminated with a socket error or reset. Primary transport failure evidence is preserved verbatim."
        }
    }
}

enum TrafficCategory {
    static let priorityOrder = [
        "fingerprinting",
        "opaque-payload",
        "telemetry",
        "error-reporting",
        "sdk",
        "configuration",
        "api",
        "other"
    ]

    static func priority(of category: String) -> Int {
        priorityOrder.firstIndex(of: category) ?? priorityOrder.count
    }

    static func title(for category: String) -> String {
        switch category {
        case "fingerprinting": "Fingerprinting"
        case "opaque-payload": "Opaque Payload"
        case "telemetry": "Telemetry"
        case "error-reporting": "Error Reporting"
        case "sdk": "SDK"
        case "configuration": "Configuration"
        case "api": "API"
        default: "Other"
        }
    }

    static func color(for category: String) -> Color {
        switch category {
        case "fingerprinting": .orange
        case "opaque-payload": .pink
        case "telemetry": .purple
        case "error-reporting": .red
        case "sdk": .indigo
        case "configuration": .teal
        case "api": .blue
        default: .secondary
        }
    }

    static func icon(for category: String) -> String {
        switch category {
        case "fingerprinting": "hand.raised.fingers.spread"
        case "opaque-payload": "lock.doc.fill"
        case "telemetry": "chart.line.uptrend.xyaxis"
        case "error-reporting": "exclamationmark.triangle"
        case "sdk": "shippingbox"
        case "configuration": "slider.horizontal.3"
        case "api": "network"
        default: "globe"
        }
    }

    static func explanation(for category: String) -> String {
        switch category {
        case "fingerprinting":
            "Collects device, browser, or environment signals that can identify this Mac."
        case "opaque-payload":
            "High-entropy or opaque outbound payload — may contain application-layer encrypted telemetry that a TLS proxy cannot read."
        case "telemetry":
            "Usage analytics, metrics, or event tracking."
        case "error-reporting":
            "Crash logs or diagnostic exception reports."
        case "sdk":
            "Third-party SDK initialization or background sync."
        case "configuration":
            "Remote feature flags or app settings fetch."
        case "api":
            "Core application API traffic."
        default:
            "Uncategorized destination traffic."
        }
    }
}

struct Row: Identifiable, Sendable, Equatable {
    let id: String
    let session: String
    let time: Int
    let host: String
    let method: String
    let path: String
    let scheme: String
    let coverage: String
    let protocolName: String
    let details: String
    let status: Int
    let duration: Int
    let client: ClientInfo?
    let requestBytes: Int
    let responseBytes: Int
    let requestState: String
    let responseState: String
    let query: [KeyValuePair]
    let requestHeaders: [KeyValuePair]
    let responseHeaders: [KeyValuePair]
    let requestBody: JSONValue?
    let responseBody: JSONValue?
    let tlsFailure: String?
    let tlsProgress: String?
    let tunnelFailure: TunnelFailure?
    let findings: [Finding]

    init(
        id: String,
        session: String,
        time: Int = 0,
        host: String,
        method: String,
        path: String,
        scheme: String = "",
        coverage: String,
        protocolName: String = "",
        details: String,
        status: Int,
        duration: Int,
        client: ClientInfo? = nil,
        requestBytes: Int = 0,
        responseBytes: Int = 0,
        requestState: String = "",
        responseState: String = "",
        query: [KeyValuePair] = [],
        requestHeaders: [KeyValuePair] = [],
        responseHeaders: [KeyValuePair] = [],
        requestBody: JSONValue? = nil,
        responseBody: JSONValue? = nil,
        tlsFailure: String? = nil,
        tlsProgress: String? = nil,
        tunnelFailure: TunnelFailure? = nil,
        findings: [Finding] = []
    ) {
        self.id = id
        self.session = session
        self.time = time
        self.host = host
        self.method = method
        self.path = path
        self.scheme = scheme
        self.coverage = coverage
        self.protocolName = protocolName
        self.details = details
        self.status = status
        self.duration = duration
        self.client = client
        self.requestBytes = requestBytes
        self.responseBytes = responseBytes
        self.requestState = requestState
        self.responseState = responseState
        self.query = query
        self.requestHeaders = requestHeaders
        self.responseHeaders = responseHeaders
        self.requestBody = requestBody
        self.responseBody = responseBody
        self.tlsFailure = tlsFailure
        self.tlsProgress = tlsProgress
        self.tunnelFailure = tunnelFailure
        self.findings = findings
    }

    var totalBytes: Int { requestBytes + responseBytes }

    var timestampDate: Date {
        Date(timeIntervalSince1970: Double(time) / 1000.0)
    }

    var visibilityTier: VisibilityTier {
        if tlsFailure != nil || coverage.contains("tls") || coverage == "connect-closed-before-tls" {
            return .tlsFailed
        }
        if tunnelFailure != nil || coverage.contains("failed") || coverage.contains("error") {
            return .tunnelError
        }
        if coverage == "inspected" || coverage.hasPrefix("inspected") {
            return .inspected
        }
        return .opaqueTunnel
    }

    var primaryCategory: String {
        findings
            .map(\.category)
            .min(by: { TrafficCategory.priority(of: $0) < TrafficCategory.priority(of: $1) })
            ?? "other"
    }

    private static func parsePairs(_ raw: Any?, prefix: String) -> [KeyValuePair] {
        guard let list = raw as? [[Any]] else { return [] }
        return list.enumerated().compactMap { index, pair in
            guard pair.count >= 2,
                  let key = pair[0] as? String else { return nil }
            let val = pair[1] as? String ?? String(describing: pair[1])
            return KeyValuePair(id: "\(prefix)-\(index)-\(key)", key: key, value: val)
        }
    }

    static func decode(_ data: Data) throws -> [Row] {
        var seen = [String: Int]()
        let decoder = JSONDecoder()
        return try data.split(separator: 10).compactMap { slice -> Row? in
            let lineData = Data(slice)
            if lineData.allSatisfy({ $0 == 32 || $0 == 9 || $0 == 13 }) { return nil }
            guard let obj = try JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                  let session = obj["session"] as? String,
                  let host = obj["host"] as? String,
                  let time = obj["time"] as? Int,
                  let method = obj["method"] as? String else {
                throw CocoaError(.fileReadCorruptFile)
            }
            let key = "\(session)-\(time)-\(host)-\(method)"
            seen[key, default: 0] += 1
            let detail = try JSONSerialization.data(
                withJSONObject: obj,
                options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            )

            let client: ClientInfo? = {
                guard let cObj = obj["client"] as? [String: Any],
                      let cData = try? JSONSerialization.data(withJSONObject: cObj) else { return nil }
                return try? decoder.decode(ClientInfo.self, from: cData)
            }()

            let reqObj = obj["request"] as? [String: Any]
            let respObj = obj["response"] as? [String: Any]
            let requestBytes = (reqObj?["bytes"] as? NSNumber)?.intValue ?? 0
            let responseBytes = (respObj?["bytes"] as? NSNumber)?.intValue ?? 0
            let requestState = reqObj?["state"] as? String ?? ""
            let responseState = respObj?["state"] as? String ?? ""
            let requestHeaders = parsePairs(reqObj?["headers"], prefix: "reqh")
            let responseHeaders = parsePairs(respObj?["headers"], prefix: "resph")
            let requestBody: JSONValue? = reqObj?["body"].flatMap { value in
                value is NSNull ? nil : JSONValue.from(any: value)
            }
            let responseBody: JSONValue? = respObj?["body"].flatMap { value in
                value is NSNull ? nil : JSONValue.from(any: value)
            }
            let query = parsePairs(obj["query"], prefix: "q")

            let tunnelFailure: TunnelFailure? = {
                if let tfObj = obj["tunnel_failure"] as? [String: Any],
                   let tfData = try? JSONSerialization.data(withJSONObject: tfObj) {
                    return try? decoder.decode(TunnelFailure.self, from: tfData)
                }
                if let tfStr = obj["tunnel_failure"] as? String {
                    return TunnelFailure(side: "unknown", operation: "relay", kind: tfStr)
                }
                return nil
            }()

            let findings: [Finding] = {
                guard let arr = obj["findings"] as? [Any], !arr.isEmpty,
                      let fData = try? JSONSerialization.data(withJSONObject: arr) else { return [] }
                return (try? decoder.decode([Finding].self, from: fData)) ?? []
            }()

            return Row(
                id: "\(key)-\(seen[key]!)",
                session: session,
                time: time,
                host: host,
                method: method,
                path: obj["path"] as? String ?? "",
                scheme: obj["scheme"] as? String ?? "",
                coverage: obj["coverage"] as? String ?? "",
                protocolName: obj["protocol"] as? String ?? "",
                details: String(decoding: detail, as: UTF8.self),
                status: obj["status"] as? Int ?? 0,
                duration: obj["duration_ms"] as? Int ?? 0,
                client: client,
                requestBytes: requestBytes,
                responseBytes: responseBytes,
                requestState: requestState,
                responseState: responseState,
                query: query,
                requestHeaders: requestHeaders,
                responseHeaders: responseHeaders,
                requestBody: requestBody,
                responseBody: responseBody,
                tlsFailure: obj["tls_failure"] as? String,
                tlsProgress: obj["tls_progress"] as? String,
                tunnelFailure: tunnelFailure,
                findings: findings
            )
        }
    }
}
