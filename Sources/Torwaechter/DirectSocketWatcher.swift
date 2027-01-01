import Foundation

// MARK: - Privilege-Free Direct Socket Bypass Summary

struct DirectSocketSummary: Codable, Sendable, Equatable {
    static let pollingDisclaimer =
        "Polled every 2s via read-only libproc; short-lived sockets between polls can be missed."

    let appName: String
    let matchedPIDCount: Int
    let totalExternal: Int
    let port443Count: Int
    let port53Count: Int
    let otherPortCount: Int
    let sampledAt: Date

    enum CodingKeys: String, CodingKey {
        case appName = "app_name"
        case matchedPIDCount = "matched_pid_count"
        case totalExternal = "total_external"
        case port443Count = "port_443_count"
        case port53Count = "port_53_count"
        case otherPortCount = "other_port_count"
    }

    init(
        appName: String,
        matchedPIDCount: Int,
        totalExternal: Int,
        port443Count: Int,
        port53Count: Int,
        otherPortCount: Int,
        sampledAt: Date = Date()
    ) {
        self.appName = appName
        self.matchedPIDCount = matchedPIDCount
        self.totalExternal = totalExternal
        self.port443Count = port443Count
        self.port53Count = port53Count
        self.otherPortCount = otherPortCount
        self.sampledAt = sampledAt
    }

    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        appName = try c.decode(String.self, forKey: .appName)
        matchedPIDCount = try c.decode(Int.self, forKey: .matchedPIDCount)
        totalExternal = try c.decode(Int.self, forKey: .totalExternal)
        port443Count = try c.decode(Int.self, forKey: .port443Count)
        port53Count = try c.decode(Int.self, forKey: .port53Count)
        otherPortCount = try c.decode(Int.self, forKey: .otherPortCount)
        sampledAt = Date()
    }

    static func empty(appName: String) -> DirectSocketSummary {
        DirectSocketSummary(
            appName: appName,
            matchedPIDCount: 0,
            totalExternal: 0,
            port443Count: 0,
            port53Count: 0,
            otherPortCount: 0
        )
    }

    static func decode(_ data: Data) throws -> DirectSocketSummary {
        try JSONDecoder().decode(DirectSocketSummary.self, from: data)
    }

    var badgeText: String {
        if totalExternal == 0 {
            return "Direct (unproxied) sockets: 0"
        }
        var parts = ["443: \(port443Count)", "53: \(port53Count)"]
        if otherPortCount > 0 {
            parts.append("other: \(otherPortCount)")
        }
        return "Direct (unproxied) sockets: \(totalExternal) (\(parts.joined(separator: ", ")))"
    }
}

// MARK: - CLI-Backed Direct Socket Scanner

enum DirectSocketWatcher {
    /// Delegates read-only `libproc` inspection to the Rust CLI (`torwaechter sockets`) so
    /// process-tree grouping and socket classification share a single implementation.
    static func scan(appName: String, excludingPIDs: Set<pid_t> = [getpid()]) -> DirectSocketSummary {
        let trimmed = appName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .empty(appName: appName) }
        var args = ["sockets", "--app", trimmed]
        for pid in excludingPIDs.sorted() where pid > 0 {
            args += ["--exclude-pid", String(pid)]
        }
        guard let data = try? Engine.runCLI(args),
              let summary = try? DirectSocketSummary.decode(data) else {
            return .empty(appName: trimmed)
        }
        return summary
    }
}
