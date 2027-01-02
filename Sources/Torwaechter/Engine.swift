import Foundation
import SwiftUI

// MARK: - Navigation, Recording & Appearance Modes

enum ViewMode: String, CaseIterable, Sendable, Identifiable {
    case visualize
    case exchanges
    case compare
    case reports
    case monitor
    case terminal

    static var sidebarDestinations: [ViewMode] {
        [.visualize, .exchanges, .compare, .reports, .monitor]
    }

    var id: String { rawValue }

    var title: String {
        switch self {
        case .visualize: "Overview"
        case .exchanges: "Traffic"
        case .compare: "Compare"
        case .reports: "Audit & Export"
        case .monitor: "Connection Monitor"
        case .terminal: "Console"
        }
    }

    var systemImage: String {
        switch self {
        case .visualize: "chart.bar.xaxis"
        case .exchanges: "list.bullet.rectangle"
        case .compare: "arrow.left.arrow.right"
        case .reports: "doc.text.magnifyingglass"
        case .monitor: "shield.lefthalf.filled"
        case .terminal: "terminal"
        }
    }

    var isTrafficDestination: Bool {
        switch self {
        case .visualize, .exchanges, .compare: true
        case .reports, .monitor, .terminal: false
        }
    }
}

enum CertMode: String, CaseIterable, Sendable, Identifiable {
    case ca
    case leaf

    var id: String { rawValue }

    var title: String {
        switch self {
        case .ca: "Session CA"
        case .leaf: "Direct Leaf"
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
            "Exports an ephemeral session CA PEM (--ca-out) for NODE_EXTRA_CA_CERTS / SSL_CERT_FILE — best for CLI, Node, and Python tools like Claude Code."
        case .leaf:
            "Exports a self-signed non-CA leaf server cert (--leaf-out) for direct trust — best for Electron/Chromium apps like Claude for Mac."
        }
    }
}

enum ProxyMode: String, CaseIterable, Sendable, Identifiable {
    case forward
    case reverse

    var id: String { rawValue }

    var title: String {
        switch self {
        case .forward: "Forward Proxy (MITM)"
        case .reverse: "Reverse Proxy (No Cert)"
        }
    }

    var subtitle: String {
        switch self {
        case .forward:
            "Routes all HTTP/HTTPS traffic via HTTP_PROXY/HTTPS_PROXY with an ephemeral 24-hour session certificate (captures API calls plus telemetry, Statsig, and Sentry)."
        case .reverse:
            "Routes API calls via ANTHROPIC_BASE_URL directly to the upstream origin over verified TLS — zero certificates required, but only captures traffic sent to that upstream."
        }
    }
}

enum CaptureProfileHelp {
    static func summary(for profile: String, redactionEnabled: Bool = false) -> String {
        switch profile {
        case "metadata":
            return "Records hosts, timings, status codes, and byte totals only — no headers or payload bodies."
        case "audit":
            if redactionEnabled {
                return "Records request/response metadata and privacy findings while redacting secrets and withholding JSON leaf values."
            }
            return "Default: records full headers, query parameters, JSON/form bodies, and privacy findings in your local encrypted database (redaction off)."
        case "developer":
            if redactionEnabled {
                return "Retains broader headers and structured JSON/form bodies for debugging while redacting sensitive credentials."
            }
            return "Retains all headers, query parameters, and structured JSON/form bodies unredacted in your local encrypted database."
        case "custom":
            if redactionEnabled {
                return "Retains only the exact comma-separated field names you allowlist below (sensitive credentials still redacted)."
            }
            return "Retains only the exact comma-separated field names you allowlist below (no automatic credential redaction)."
        default:
            return "Controls how much request/response detail Torwächter keeps locally."
        }
    }
}

enum CertificateExpiryStatus: Sendable, Equatable {
    case valid
    case expiringSoon(remainingMinutes: Int)
    case expired

    /// Warning window before the 24-hour session inspection certificate expires (1 hour).
    static let warningThreshold: TimeInterval = 3600

    static func evaluate(expires: Date?, now: Date = Date()) -> CertificateExpiryStatus? {
        guard let expires else { return nil }
        let remaining = expires.timeIntervalSince(now)
        if remaining <= 0 {
            return .expired
        }
        if remaining <= warningThreshold {
            let minutes = max(1, Int(ceil(remaining / 60.0)))
            return .expiringSoon(remainingMinutes: minutes)
        }
        return .valid
    }

    var warningMessage: String? {
        switch self {
        case .valid:
            return nil
        case .expiringSoon(let minutes):
            let unit = minutes == 1 ? "minute" : "minutes"
            return "Session inspection certificate expires in \(minutes) \(unit). Stop and start a new recording to issue a fresh 24-hour certificate."
        case .expired:
            return "Session inspection certificate has expired. HTTPS inspection will fail until you stop and start a new recording."
        }
    }

    var isExpired: Bool {
        if case .expired = self { return true }
        return false
    }
}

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

    /// Runs the Rust CLI without passing `--db` (used for DB-free commands like `sockets`).
    static func runCLI(_ args: [String]) throws -> Data {
        let p = Process()
        p.executableURL = executable
        p.arguments = args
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

    static func read(_ args: [String]) throws -> Data {
        try runCLI(["--db", db.path] + args)
    }
}
