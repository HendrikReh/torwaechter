import Foundation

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
