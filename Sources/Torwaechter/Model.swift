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
}

struct Finding: Identifiable, Codable, Sendable, Equatable, Hashable {
    let inference: String
    let category: String
    let confidence: String
    let missingFields: [String]?
    let additionalFields: [String]?
    let evidence: FindingEvidence?

    var id: String {
        "\(category)|\(inference)|\(evidence?.path ?? "")|\(confidence)"
    }

    enum CodingKeys: String, CodingKey {
        case inference, category, confidence, evidence
        case missingFields = "missing_fields"
        case additionalFields = "additional_fields"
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
        case "telemetry": "chart.line.uptrend.xyaxis"
        case "error-reporting": "exclamationmark.triangle"
        case "sdk": "shippingbox"
        case "configuration": "slider.horizontal.3"
        case "api": "network"
        default: "globe"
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
                tlsFailure: obj["tls_failure"] as? String,
                tlsProgress: obj["tls_progress"] as? String,
                tunnelFailure: tunnelFailure,
                findings: findings
            )
        }
    }
}

// MARK: - Stats Report & Live In-Flight Models

struct AppStat: Codable, Sendable, Equatable, Identifiable {
    let app: String
    let requests: Int
    let outboundBytes: Int
    let inboundBytes: Int
    let findings: Int
    let processes: [String]

    var id: String { app }
    var totalBytes: Int { outboundBytes + inboundBytes }

    enum CodingKeys: String, CodingKey {
        case app, requests, findings, processes
        case outboundBytes = "outbound_bytes"
        case inboundBytes = "inbound_bytes"
    }
}

struct CategoryStat: Codable, Sendable, Equatable, Identifiable {
    let category: String
    let requests: Int
    let outboundBytes: Int
    let inboundBytes: Int

    var id: String { category }
    var totalBytes: Int { outboundBytes + inboundBytes }

    enum CodingKeys: String, CodingKey {
        case category, requests
        case outboundBytes = "outbound_bytes"
        case inboundBytes = "inbound_bytes"
    }
}

struct HostStat: Codable, Sendable, Equatable, Identifiable {
    let host: String
    let category: String
    let requests: Int
    let inspectedRequests: Int
    let tunnelRequests: Int
    let errorRequests: Int
    let outboundBytes: Int
    let inboundBytes: Int
    let inspectedOutboundBytes: Int
    let inspectedInboundBytes: Int
    let tunnelOutboundBytes: Int
    let tunnelInboundBytes: Int
    let findings: Int

    var id: String { host }
    var totalBytes: Int { outboundBytes + inboundBytes }

    enum CodingKeys: String, CodingKey {
        case host, category, requests, findings
        case inspectedRequests = "inspected_requests"
        case tunnelRequests = "tunnel_requests"
        case errorRequests = "error_requests"
        case outboundBytes = "outbound_bytes"
        case inboundBytes = "inbound_bytes"
        case inspectedOutboundBytes = "inspected_outbound_bytes"
        case inspectedInboundBytes = "inspected_inbound_bytes"
        case tunnelOutboundBytes = "tunnel_outbound_bytes"
        case tunnelInboundBytes = "tunnel_inbound_bytes"
    }
}

struct TimelineBucket: Codable, Sendable, Equatable, Identifiable {
    let bucketMs: Int
    let outboundBytes: Int
    let inboundBytes: Int
    let inspectedOutboundBytes: Int
    let inspectedInboundBytes: Int
    let tunnelOutboundBytes: Int
    let tunnelInboundBytes: Int
    let requests: Int
    let findings: Int
    let errors: Int

    var id: Int { bucketMs }
    var date: Date { Date(timeIntervalSince1970: Double(bucketMs) / 1000.0) }

    enum CodingKeys: String, CodingKey {
        case requests, findings, errors
        case bucketMs = "bucket_ms"
        case outboundBytes = "outbound_bytes"
        case inboundBytes = "inbound_bytes"
        case inspectedOutboundBytes = "inspected_outbound_bytes"
        case inspectedInboundBytes = "inspected_inbound_bytes"
        case tunnelOutboundBytes = "tunnel_outbound_bytes"
        case tunnelInboundBytes = "tunnel_inbound_bytes"
    }
}

struct StatsReport: Codable, Sendable, Equatable {
    let records: Int
    let outboundBytes: Int
    let inboundBytes: Int
    let inspectedOutboundBytes: Int
    let inspectedInboundBytes: Int
    let tunnelOutboundBytes: Int
    let tunnelInboundBytes: Int
    let coverage: [String: Int]
    let tlsFailures: [String: Int]
    let tunnelResets: [String: Int]
    let apps: [AppStat]
    let categories: [CategoryStat]
    let hosts: [HostStat]
    let timeline: [TimelineBucket]

    enum CodingKeys: String, CodingKey {
        case records, coverage, apps, categories, hosts, timeline
        case outboundBytes = "outbound_bytes"
        case inboundBytes = "inbound_bytes"
        case inspectedOutboundBytes = "inspected_outbound_bytes"
        case inspectedInboundBytes = "inspected_inbound_bytes"
        case tunnelOutboundBytes = "tunnel_outbound_bytes"
        case tunnelInboundBytes = "tunnel_inbound_bytes"
        case tlsFailures = "tls_failures"
        case tunnelResets = "tunnel_resets"
    }

    var totalBytes: Int { outboundBytes + inboundBytes }
    var inspectedTotalBytes: Int { inspectedOutboundBytes + inspectedInboundBytes }
    var tunnelTotalBytes: Int { tunnelOutboundBytes + tunnelInboundBytes }
    var totalFindings: Int { hosts.reduce(0) { $0 + $1.findings } }

    static let empty = StatsReport(
        records: 0,
        outboundBytes: 0,
        inboundBytes: 0,
        inspectedOutboundBytes: 0,
        inspectedInboundBytes: 0,
        tunnelOutboundBytes: 0,
        tunnelInboundBytes: 0,
        coverage: [:],
        tlsFailures: [:],
        tunnelResets: [:],
        apps: [],
        categories: [],
        hosts: [],
        timeline: []
    )

    static func decode(_ data: Data) throws -> StatsReport {
        try JSONDecoder().decode(StatsReport.self, from: data)
    }

    /// Fallback client-side aggregation when connected to an older CLI binary without `stats`.
    static func synthesized(from rows: [Row], bucketMs: Int = 5000) -> StatsReport {
        guard !rows.isEmpty else { return .empty }
        let step = max(1000, bucketMs)
        var outTotal = 0, inTotal = 0
        var inspOut = 0, inspIn = 0
        var tunOut = 0, tunIn = 0
        var coverageCounts: [String: Int] = [:]
        var tlsFailCounts: [String: Int] = [:]
        var tunnelResetCounts: [String: Int] = [:]

        struct AppAcc {
            var requests = 0
            var outB = 0
            var inB = 0
            var findings = 0
            var procs: Set<String> = []
        }
        struct CatAcc {
            var requests = 0
            var outB = 0
            var inB = 0
        }
        struct HostAcc {
            var category = "other"
            var requests = 0
            var inspReq = 0
            var tunReq = 0
            var errReq = 0
            var outB = 0
            var inB = 0
            var inspOut = 0
            var inspIn = 0
            var tunOut = 0
            var tunIn = 0
            var findings = 0
        }
        struct BucketAcc {
            var outB = 0
            var inB = 0
            var inspOut = 0
            var inspIn = 0
            var tunOut = 0
            var tunIn = 0
            var requests = 0
            var findings = 0
            var errors = 0
        }

        var appMap: [String: AppAcc] = [:]
        var catMap: [String: CatAcc] = [:]
        var hostMap: [String: HostAcc] = [:]
        var bucketMap: [Int: BucketAcc] = [:]

        for row in rows {
            outTotal += row.requestBytes
            inTotal += row.responseBytes
            coverageCounts[row.coverage, default: 0] += 1
            if let tls = row.tlsFailure {
                tlsFailCounts[tls, default: 0] += 1
            }
            if let tf = row.tunnelFailure, tf.kind == "reset" {
                tunnelResetCounts[tf.side, default: 0] += 1
            }
            let tier = row.visibilityTier
            let isInspected = tier == .inspected
            let isError = tier == .tlsFailed || tier == .tunnelError || row.status >= 400
            if isInspected {
                inspOut += row.requestBytes
                inspIn += row.responseBytes
            } else {
                tunOut += row.requestBytes
                tunIn += row.responseBytes
            }

            let appName = row.client?.app ?? "Unattributed"
            var appAcc = appMap[appName] ?? AppAcc()
            appAcc.requests += 1
            appAcc.outB += row.requestBytes
            appAcc.inB += row.responseBytes
            appAcc.findings += row.findings.count
            if let proc = row.client?.process, !proc.isEmpty {
                appAcc.procs.insert(proc)
            }
            appMap[appName] = appAcc

            let cat = row.primaryCategory
            var catAcc = catMap[cat] ?? CatAcc()
            catAcc.requests += 1
            catAcc.outB += row.requestBytes
            catAcc.inB += row.responseBytes
            catMap[cat] = catAcc

            var hostAcc = hostMap[row.host] ?? HostAcc()
            if TrafficCategory.priority(of: cat) < TrafficCategory.priority(of: hostAcc.category) {
                hostAcc.category = cat
            }
            hostAcc.requests += 1
            if isInspected { hostAcc.inspReq += 1; hostAcc.inspOut += row.requestBytes; hostAcc.inspIn += row.responseBytes }
            else if tier == .opaqueTunnel { hostAcc.tunReq += 1; hostAcc.tunOut += row.requestBytes; hostAcc.tunIn += row.responseBytes }
            else { hostAcc.errReq += 1; hostAcc.tunOut += row.requestBytes; hostAcc.tunIn += row.responseBytes }
            hostAcc.outB += row.requestBytes
            hostAcc.inB += row.responseBytes
            hostAcc.findings += row.findings.count
            hostMap[row.host] = hostAcc

            let bKey = (row.time / step) * step
            var bAcc = bucketMap[bKey] ?? BucketAcc()
            bAcc.outB += row.requestBytes
            bAcc.inB += row.responseBytes
            if isInspected {
                bAcc.inspOut += row.requestBytes
                bAcc.inspIn += row.responseBytes
            } else {
                bAcc.tunOut += row.requestBytes
                bAcc.tunIn += row.responseBytes
            }
            bAcc.requests += 1
            bAcc.findings += row.findings.count
            if isError { bAcc.errors += 1 }
            bucketMap[bKey] = bAcc
        }

        let apps = appMap.map { key, v in
            AppStat(app: key, requests: v.requests, outboundBytes: v.outB, inboundBytes: v.inB, findings: v.findings, processes: v.procs.sorted())
        }.sorted { $0.totalBytes > $1.totalBytes }

        let categories = catMap.map { key, v in
            CategoryStat(category: key, requests: v.requests, outboundBytes: v.outB, inboundBytes: v.inB)
        }.sorted { TrafficCategory.priority(of: $0.category) < TrafficCategory.priority(of: $1.category) }

        let hosts = hostMap.map { key, v in
            HostStat(
                host: key,
                category: v.category,
                requests: v.requests,
                inspectedRequests: v.inspReq,
                tunnelRequests: v.tunReq,
                errorRequests: v.errReq,
                outboundBytes: v.outB,
                inboundBytes: v.inB,
                inspectedOutboundBytes: v.inspOut,
                inspectedInboundBytes: v.inspIn,
                tunnelOutboundBytes: v.tunOut,
                tunnelInboundBytes: v.tunIn,
                findings: v.findings
            )
        }.sorted { $0.totalBytes > $1.totalBytes }

        let timeline = bucketMap.keys.sorted().map { key in
            let v = bucketMap[key]!
            return TimelineBucket(
                bucketMs: key,
                outboundBytes: v.outB,
                inboundBytes: v.inB,
                inspectedOutboundBytes: v.inspOut,
                inspectedInboundBytes: v.inspIn,
                tunnelOutboundBytes: v.tunOut,
                tunnelInboundBytes: v.tunIn,
                requests: v.requests,
                findings: v.findings,
                errors: v.errors
            )
        }

        return StatsReport(
            records: rows.count,
            outboundBytes: outTotal,
            inboundBytes: inTotal,
            inspectedOutboundBytes: inspOut,
            inspectedInboundBytes: inspIn,
            tunnelOutboundBytes: tunOut,
            tunnelInboundBytes: tunIn,
            coverage: coverageCounts,
            tlsFailures: tlsFailCounts,
            tunnelResets: tunnelResetCounts,
            apps: apps,
            categories: categories,
            hosts: hosts,
            timeline: timeline
        )
    }
}

struct InFlightHost: Codable, Sendable, Equatable, Identifiable {
    let host: String
    let active: Int
    let outboundBytes: Int
    let inboundBytes: Int
    let tunnel: Bool

    var id: String { "\(host)-\(tunnel)" }

    enum CodingKeys: String, CodingKey {
        case host, active, tunnel
        case outboundBytes = "outbound_bytes"
        case inboundBytes = "inbound_bytes"
    }
}

struct InFlightSnapshot: Codable, Sendable, Equatable {
    let active: Int
    let outboundBytes: Int
    let inboundBytes: Int
    let hosts: [InFlightHost]

    enum CodingKeys: String, CodingKey {
        case active, hosts
        case outboundBytes = "outbound_bytes"
        case inboundBytes = "inbound_bytes"
    }

    struct ProgressUpdate: Sendable, Equatable {
        let snapshot: InFlightSnapshot
        let lost: Int?
    }

    private struct Envelope: Codable {
        let inflight: InFlightSnapshot
        let lost: Int?
    }

    /// Decodes a live-progress JSON line once, returning both in-flight activity and any lost-record count.
    static func decodeProgress(_ data: Data) -> ProgressUpdate? {
        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: data) else {
            return nil
        }
        return ProgressUpdate(snapshot: envelope.inflight, lost: envelope.lost)
    }

    static func decodeLine(_ data: Data) -> InFlightSnapshot? {
        decodeProgress(data)?.snapshot
    }

    static func decodeLine(_ string: String) -> InFlightSnapshot? {
        decodeLine(Data(string.utf8))
    }
}

// MARK: - Compare Models

struct CompareRouteRow: Codable, Sendable, Equatable, Identifiable {
    let route: String
    let requests: [Int]
    let bytes: [Int]
    let added: [String]
    let removed: [String]
    let stable: [String]
    let changed: [String]
    let withheld: [String]

    var id: String { route }

    var requestsA: Int { requests.first ?? 0 }
    var requestsB: Int { requests.count > 1 ? requests[1] : 0 }
    var bytesA: Int { bytes.first ?? 0 }
    var bytesB: Int { bytes.count > 1 ? bytes[1] : 0 }

    var method: String {
        route.split(separator: " ", maxSplits: 1).first.map(String.init) ?? ""
    }

    var hostAndPath: String {
        let parts = route.split(separator: " ", maxSplits: 1)
        return parts.count > 1 ? String(parts[1]) : route
    }

    var host: String {
        let target = hostAndPath
        if let slash = target.firstIndex(of: "/") {
            return String(target[..<slash])
        }
        return target
    }

    var path: String {
        let target = hostAndPath
        if let slash = target.firstIndex(of: "/") {
            return String(target[slash...])
        }
        return ""
    }

    var totalFields: Int {
        added.count + removed.count + stable.count + changed.count + withheld.count
    }

    static func decode(_ data: Data) throws -> [CompareRouteRow] {
        try JSONDecoder().decode([CompareRouteRow].self, from: data)
    }
}

// MARK: - Navigation & Recording Modes

enum ViewMode: String, CaseIterable, Sendable, Identifiable {
    case visualize
    case exchanges
    case compare
    case terminal

    var id: String { rawValue }

    var title: String {
        switch self {
        case .visualize: "Visualize"
        case .exchanges: "Exchanges"
        case .compare: "Compare"
        case .terminal: "Terminal"
        }
    }

    var systemImage: String {
        switch self {
        case .visualize: "chart.bar.xaxis"
        case .exchanges: "list.bullet.rectangle"
        case .compare: "arrow.left.arrow.right"
        case .terminal: "terminal"
        }
    }
}

enum CertMode: String, CaseIterable, Sendable, Identifiable {
    case ca
    case leaf

    var id: String { rawValue }

    var title: String {
        switch self {
        case .ca: "Session CA (--ca-out)"
        case .leaf: "Direct Leaf (--leaf-out)"
        }
    }

    var flag: String {
        switch self {
        case .ca: "--ca-out"
        case .leaf: "--leaf-out"
        }
    }

    var subtitle: String {
        switch self {
        case .ca:
            "Exports an ephemeral session CA PEM for NODE_EXTRA_CA_CERTS / SSL_CERT_FILE (best for Node/CLI tools like Claude Code)."
        case .leaf:
            "Exports a self-signed non-CA leaf server cert for direct trust (best for Electron/Chromium apps like Claude for Mac)."
        }
    }
}

enum ByteFormatter {
    static func format(_ bytes: Int) -> String {
        let absVal = abs(bytes)
        let sign = bytes < 0 ? "-" : ""
        if absVal < 1024 {
            return "\(sign)\(absVal) B"
        } else if absVal < 1024 * 1024 {
            return String(format: "%@%.1f KB", sign, Double(absVal) / 1024.0)
        } else if absVal < 1024 * 1024 * 1024 {
            return String(format: "%@%.2f MB", sign, Double(absVal) / (1024.0 * 1024.0))
        } else {
            return String(format: "%@%.2f GB", sign, Double(absVal) / (1024.0 * 1024.0 * 1024.0))
        }
    }

    static func signedDelta(_ delta: Int) -> String {
        if delta == 0 { return "0 B" }
        return (delta > 0 ? "+" : "") + format(delta)
    }
}

// MARK: - CLI Engine

enum Engine {
    static var executable: URL {
        let directory = Bundle.main.executableURL?.deletingLastPathComponent()
        if let local = directory?.appendingPathComponent("torwaechter-cli"),
           FileManager.default.isExecutableFile(atPath: local.path) { return local }
        #if DEBUG
        // Development fallback (`swift run` / `swift test` build into `<repo>/.build/...`).
        // A packaged `.app` bundle never runs a CLI relative to the workspace or current directory.
        if Bundle.main.bundleURL.pathExtension != "app",
           let components = directory?.pathComponents,
           let buildIndex = components.lastIndex(of: ".build"),
           buildIndex > 0 {
            let repoRoot = URL(fileURLWithPath: NSString.path(withComponents: Array(components[..<buildIndex])))
            let devCLI = repoRoot.appending(path: "target/debug/torwaechter")
            if FileManager.default.isExecutableFile(atPath: devCLI.path) {
                return devCLI
            }
            return URL(filePath: FileManager.default.currentDirectoryPath).appending(path: "target/debug/torwaechter")
        }
        #endif
        return (directory ?? Bundle.main.bundleURL).appendingPathComponent("torwaechter-cli")
    }
    static var directory: URL {
        URL.applicationSupportDirectory.appending(path: "Torwaechter", directoryHint: .isDirectory)
    }
    static var db: URL { directory.appending(path: "sessions.db") }
    static func command(_ args: [String]) -> Process {
        let p = Process()
        p.executableURL = executable
        p.arguments = ["--db", db.path] + args
        return p
    }
    static func read(_ args: [String]) throws -> Data {
        let p = command(args)
        let cliPath = p.executableURL?.path ?? executable.path
        guard FileManager.default.isExecutableFile(atPath: cliPath) else {
            throw NSError(
                domain: "Torwaechter",
                code: 127,
                userInfo: [NSLocalizedDescriptionKey: "Recorder CLI not found at \(cliPath)"]
            )
        }
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        try p.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw NSError(
                domain: "Torwaechter",
                code: Int(p.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: String(decoding: data.prefix(500), as: UTF8.self)]
            )
        }
        return data
    }
}

// MARK: - Appearance Mode

enum AppearanceMode: String, CaseIterable, Sendable {
    case system, light, dark

    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    var title: String {
        switch self {
        case .system: "System"
        case .light: "Light"
        case .dark: "Dark"
        }
    }

    var systemImage: String {
        switch self {
        case .system: "circle.lefthalf.filled"
        case .light: "sun.max"
        case .dark: "moon"
        }
    }

    func toggled(from active: ColorScheme) -> AppearanceMode {
        switch self {
        case .light: .dark
        case .dark: .light
        case .system: active == .dark ? .light : .dark
        }
    }
}

// MARK: - Recorder State Model

@MainActor final class Recorder: ObservableObject {
    @Published var rows: [Row] = []
    @Published var stats: StatsReport?
    @Published var inflight: InFlightSnapshot?
    @Published var lostRecords = 0
    @Published var directSockets: DirectSocketSummary?
    @Published var viewMode: ViewMode = .visualize
    @Published var showTerminalDrawer: Bool = false
    @Published var selectedApp: String?
    @Published var running = false
    @Published var paused = false
    @Published var message = "Ready"
    @Published var filter = ""
    @Published var error = ""
    @Published var profile = UserDefaults.standard.string(forKey: "defaultProfile") ?? "audit"
    @Published var appLabel = ""
    @Published var rootURL: URL?
    @Published var expires: Date?
    @Published var activeSessionID: String?
    @Published var redactions = ""
    @Published var include = ""
    @Published var hosts = ""
    @Published var port = "8877"
    @Published var certMode: CertMode = .ca
    @Published var tunnelWithoutUA = ""
    @Published var selectedPreset: LaunchPresetKind = .claudeDesktop
    @Published var customTargetPath = ""
    @Published var selected: String?
    @Published var session: String?
    @Published var saved = UserDefaults.standard.stringArray(forKey: "filters") ?? []
    @Published var appearance = AppearanceMode(rawValue: UserDefaults.standard.string(forKey: "appearance") ?? "") ?? .system {
        didSet { UserDefaults.standard.set(appearance.rawValue, forKey: "appearance") }
    }

    let terminal = ScopedTerminalSession()
    private var child: Process?
    private var reading = false
    private var lastQueryKey: String?
    private var lastWrite: Date?
    private var stdoutBuffer = ""
    private var openTerminalOnStart = false
    private var statsAvailable = true
    private var socketWatchTask: Task<Void, Never>?

    func toggleAppearance(current: ColorScheme) {
        appearance = appearance.toggled(from: current)
    }

    func applyPreset(_ preset: LaunchPresetKind) {
        selectedPreset = preset
        let config = preset.defaults
        appLabel = config.appLabel
        profile = config.profile
        hosts = config.hosts
        certMode = config.certMode
        tunnelWithoutUA = config.tunnelWithoutUA
    }

    var current: Row? {
        rows.first { $0.id == selected }
    }

    var visibleRows: [Row] {
        rows.filter { row in
            if let session, row.session != session { return false }
            if let selectedApp {
                let rowApp = row.client?.app ?? "Unattributed"
                if rowApp.caseInsensitiveCompare(selectedApp) != .orderedSame { return false }
            }
            return true
        }
    }

    var effectiveStats: StatsReport {
        if let stats { return stats }
        return StatsReport.synthesized(from: visibleRows)
    }

    var allApps: [AppStat] {
        if let stats, !stats.apps.isEmpty {
            return stats.apps
        }
        return StatsReport.synthesized(from: rows).apps
    }

    var sessions: [String] {
        var set = Set(rows.map(\.session))
        if let activeSessionID, !activeSessionID.isEmpty {
            set.insert(activeSessionID)
        }
        return set.sorted()
    }

    var scopedLaunchCommand: String {
        ScopedLauncher.launchCommand(
            port: port,
            certPath: hosts.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : rootURL?.path,
            certMode: certMode,
            preset: selectedPreset,
            customTarget: customTargetPath
        )
    }

    func loadProfile(for label: String) {
        let defaults = UserDefaults.standard
        profile = defaults.string(forKey: "profile." + label) ?? defaults.string(forKey: "defaultProfile") ?? "audit"
        redactions = defaults.string(forKey: "redact." + label) ?? defaults.string(forKey: "defaultRedact") ?? ""
        include = defaults.string(forKey: "include." + label) ?? defaults.string(forKey: "defaultInclude") ?? ""
    }

    func rememberProfile() {
        let defaults = UserDefaults.standard
        defaults.set(profile, forKey: appLabel.isEmpty ? "defaultProfile" : "profile." + appLabel)
        defaults.set(redactions, forKey: appLabel.isEmpty ? "defaultRedact" : "redact." + appLabel)
        defaults.set(include, forKey: appLabel.isEmpty ? "defaultInclude" : "include." + appLabel)
    }

    func clearPublicRoot() {
        if let rootURL { try? FileManager.default.removeItem(at: rootURL) }
        rootURL = nil
        expires = nil
    }

    func buildRecordArguments(certURL: URL?) -> [String] {
        var args = ["record", "--port", port, "--profile", profile, "--live-progress"]
        if !redactions.isEmpty { args += ["--redact", redactions] }
        if profile == "custom" && !include.isEmpty { args += ["--include", include] }
        let trimmedHosts = hosts.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedHosts.isEmpty {
            args += ["--inspect", trimmedHosts]
            if let certURL {
                args += [certMode.flag, certURL.path]
            }
            let trimmedBypass = tunnelWithoutUA.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedBypass.isEmpty {
                args += ["--tunnel-without-user-agent", trimmedBypass]
            }
        }
        return args
    }

    func start(openTerminalOnReady: Bool = false) {
        guard child == nil else { return }
        openTerminalOnStart = openTerminalOnReady
        do {
            try FileManager.default.createDirectory(
                at: Engine.directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            clearPublicRoot()
            stdoutBuffer = ""
            inflight = nil
            lostRecords = 0
            directSockets = nil
            let trimmedHosts = hosts.trimmingCharacters(in: .whitespacesAndNewlines)
            let certURL: URL?
            if !trimmedHosts.isEmpty {
                let root = Engine.directory.appending(path: UUID().uuidString + ".pem")
                rootURL = root
                expires = Date().addingTimeInterval(86400)
                certURL = root
                message = "Client trust file  \(root.path)"
            } else {
                certURL = nil
                message = "HTTPS tunnels only"
            }

            let args = buildRecordArguments(certURL: certURL)
            let p = Engine.command(args)
            let cliPath = p.executableURL?.path ?? Engine.executable.path
            guard FileManager.default.isExecutableFile(atPath: cliPath) else {
                clearPublicRoot()
                self.error = "Recorder CLI not found at \(cliPath)"
                return
            }
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
                let data = handle.availableData
                if data.isEmpty {
                    handle.readabilityHandler = nil
                    return
                }
                Task { @MainActor in
                    self?.consumeProcessOutput(data)
                }
            }
            p.terminationHandler = { [weak self] process in
                Task { @MainActor in
                    self?.stopDirectSocketWatcher()
                    self?.clearPublicRoot()
                    self?.child = nil
                    self?.running = false
                    self?.openTerminalOnStart = false
                    self?.inflight = nil
                    self?.message = process.terminationStatus == 0 ? "Stopped" : "Recording failed"
                    await self?.reload(force: true)
                }
            }
            self.error = ""
            try p.run()
            child = p
            startDirectSocketWatcher()
        } catch {
            clearPublicRoot()
            self.error = error.localizedDescription
        }
    }

    func consumeProcessOutput(_ data: Data) {
        stdoutBuffer += String(decoding: data, as: UTF8.self)
        let lines = stdoutBuffer.split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count > 1 else {
            // Handle single complete JSON object without trailing newline
            if let trimmed = parseJSONLineIfComplete(stdoutBuffer) {
                handleProcessLine(trimmed)
                stdoutBuffer = ""
            }
            return
        }
        for line in lines.dropLast() {
            handleProcessLine(String(line))
        }
        stdoutBuffer = String(lines.last ?? "")
    }

    private func parseJSONLineIfComplete(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("{") && trimmed.hasSuffix("}"),
              (try? JSONSerialization.jsonObject(with: Data(trimmed.utf8))) != nil else {
            return nil
        }
        return trimmed
    }

    func handleProcessLine(_ rawLine: String) {
        let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else { return }
        let lineData = Data(line.utf8)
        if let update = InFlightSnapshot.decodeProgress(lineData) {
            inflight = update.snapshot.active > 0 ? update.snapshot : nil
            if let lost = update.lost { lostRecords = lost }
            return
        }
        if let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any] {
            if let sid = obj["session"] as? String {
                activeSessionID = sid
            }
            if let boundPort = obj["port"] as? Int {
                port = String(boundPort)
                running = true
                if openTerminalOnStart {
                    openTerminalOnStart = false
                    runInScopedTerminal()
                }
            }
            return
        }
        error = line
    }

    private func startDirectSocketWatcher() {
        stopDirectSocketWatcher()
        let watchTarget = targetAppForDirectWatcher
        guard !watchTarget.isEmpty else { return }
        let childPID = child?.processIdentifier ?? 0
        socketWatchTask = Task { [weak self] in
            while !Task.isCancelled {
                let target = await MainActor.run { self?.targetAppForDirectWatcher ?? "" }
                if target.isEmpty { break }
                let summary = await Task.detached {
                    DirectSocketWatcher.scan(appName: target, excludingPIDs: [getpid(), childPID])
                }.value
                await MainActor.run {
                    if self?.running == true || self?.child != nil {
                        self?.directSockets = summary
                    }
                }
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func stopDirectSocketWatcher() {
        socketWatchTask?.cancel()
        socketWatchTask = nil
    }

    var targetAppForDirectWatcher: String {
        if let selectedApp, !selectedApp.isEmpty, selectedApp != "Unattributed" {
            return selectedApp
        }
        if !appLabel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return appLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return ""
    }

    func stop() {
        stopDirectSocketWatcher()
        if child?.isRunning == true { child?.interrupt() }
    }

    func runInScopedTerminal() {
        if viewMode != .terminal {
            showTerminalDrawer = true
        }
        terminal.run(command: scopedLaunchCommand)
    }

    func shutdown() {
        terminal.stop()
        stop()
        child?.waitUntilExit()
        clearPublicRoot()
    }

    func combinedListFilter() -> String {
        let trimmed = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let selectedApp, !selectedApp.isEmpty, selectedApp != "Unattributed" else {
            return trimmed
        }
        let escaped = selectedApp
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let appClause = "app == \"\(escaped)\""
        if trimmed.isEmpty { return appClause }
        if trimmed.localizedCaseInsensitiveContains("app ==") { return trimmed }
        return "\(appClause) and \(trimmed)"
    }

    func applyHostFilter(_ host: String) {
        let clause = "host == \(host)"
        if filter.trimmingCharacters(in: .whitespacesAndNewlines) == clause {
            filter = ""
        } else {
            filter = clause
            if let match = visibleRows.first(where: { $0.host == host }) {
                selected = match.id
            }
        }
        Task { await reload(force: true) }
    }

    func selectExchange(in bucket: TimelineBucket, preferringFindings: Bool, preferringErrors: Bool) {
        let startMs = bucket.bucketMs
        let endMs = bucket.bucketMs + 5000
        let inBucket = visibleRows.filter { $0.time >= startMs && $0.time < endMs }
        if preferringFindings, let found = inBucket.first(where: { !$0.findings.isEmpty }) {
            selected = found.id
            return
        }
        if preferringErrors, let err = inBucket.first(where: {
            $0.visibilityTier == .tlsFailed || $0.visibilityTier == .tunnelError || $0.status >= 400
        }) {
            selected = err.id
            return
        }
        if let first = inBucket.first {
            selected = first.id
        }
    }

    func reload(force: Bool = false) async {
        guard !reading, !paused, FileManager.default.fileExists(atPath: Engine.db.path) else { return }
        let modified = try? Engine.db.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
        let listQuery = combinedListFilter()
        let queryKey = "\(session ?? "")|\(selectedApp ?? "")|\(listQuery)"
        if !force && lastQueryKey == queryKey && modified == lastWrite { return }
        reading = true
        defer { reading = false }

        let activeSession = session
        let activeApp = selectedApp
        let rawFilter = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        let shouldQueryStats = statsAvailable

        do {
            let (decodedRows, decodedStats, statsUnsupported) = try await Task.detached { () throws -> ([Row], StatsReport?, Bool) in
                var listArgs = ["list", "--limit", "250", "--filter", listQuery]
                if let activeSession, !activeSession.isEmpty {
                    listArgs += ["--session", activeSession]
                }
                let listData = try Engine.read(listArgs)
                let rows = try Row.decode(listData)

                if !shouldQueryStats {
                    return (rows, nil, true)
                }

                var statsArgs = ["stats", "--bucket-ms", "5000"]
                if let activeSession, !activeSession.isEmpty {
                    statsArgs += ["--session", activeSession]
                }
                if let activeApp, !activeApp.isEmpty, activeApp != "Unattributed" {
                    statsArgs += ["--app", activeApp]
                }
                if !rawFilter.isEmpty {
                    statsArgs += ["--filter", rawFilter]
                }
                do {
                    let statsData = try Engine.read(statsArgs)
                    let report = try StatsReport.decode(statsData)
                    return (rows, report, false)
                } catch {
                    let msg = error.localizedDescription.lowercased()
                    if msg.contains("unrecognized subcommand") || msg.contains("unknown subcommand") || msg.contains("invalid subcommand") {
                        return (rows, nil, true)
                    }
                    // Gracefully degrade to synthesized stats if stats command fails temporarily
                    return (rows, nil, false)
                }
            }.value

            if queryKey == "\(session ?? "")|\(selectedApp ?? "")|\(combinedListFilter())" {
                rows = decodedRows
                if statsUnsupported {
                    statsAvailable = false
                }
                stats = decodedStats ?? StatsReport.synthesized(from: decodedRows)
                lastQueryKey = queryKey
                lastWrite = modified
            }
        } catch {
            self.error = error.localizedDescription
        }
    }

    func save() {
        guard !filter.isEmpty, !saved.contains(filter) else { return }
        saved.append(filter)
        UserDefaults.standard.set(saved, forKey: "filters")
    }
}
