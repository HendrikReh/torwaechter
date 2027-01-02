import Foundation

// MARK: - Codable Conformances for Existing Engine Enums

extension ProxyMode: Codable {}
extension CertMode: Codable {}

// MARK: - App Target Kind

enum AppTargetKind: String, Codable, CaseIterable, Sendable, Identifiable {
    case macOSApp
    case cliCommand
    case genericProxy

    var id: String { rawValue }

    var title: String {
        switch self {
        case .macOSApp: "macOS Application (.app)"
        case .cliCommand: "CLI Tool or Command"
        case .genericProxy: "Generic Local Proxy"
        }
    }

    var shortTitle: String {
        switch self {
        case .macOSApp: "macOS App"
        case .cliCommand: "CLI Tool"
        case .genericProxy: "Local Proxy"
        }
    }

    var systemImage: String {
        switch self {
        case .macOSApp: "macwindow"
        case .cliCommand: "terminal"
        case .genericProxy: "network"
        }
    }
}

// MARK: - Persisted App Profile

struct AppProfile: Codable, Sendable, Equatable, Identifiable {
    var id: UUID
    var name: String
    var targetKind: AppTargetKind
    var targetPath: String
    var appendElectronProxyFlag: Bool
    var proxyMode: ProxyMode
    var reverseUpstream: String
    var hosts: String
    var certMode: CertMode
    var tunnelWithoutUA: String
    var captureProfile: String
    var redactionEnabled: Bool
    var extraRedactions: String
    var customInclude: String
    var port: String
    var createdAt: Date
    var lastUsedAt: Date?

    init(
        id: UUID = UUID(),
        name: String,
        targetKind: AppTargetKind = .genericProxy,
        targetPath: String = "",
        appendElectronProxyFlag: Bool = false,
        proxyMode: ProxyMode = .forward,
        reverseUpstream: String = "",
        hosts: String = "",
        certMode: CertMode = .ca,
        tunnelWithoutUA: String = "",
        captureProfile: String = "audit",
        redactionEnabled: Bool = false,
        extraRedactions: String = "",
        customInclude: String = "",
        port: String = "8877",
        createdAt: Date = Date(),
        lastUsedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.targetKind = targetKind
        self.targetPath = targetPath
        self.appendElectronProxyFlag = appendElectronProxyFlag
        self.proxyMode = proxyMode
        self.reverseUpstream = reverseUpstream
        self.hosts = hosts
        self.certMode = certMode
        self.tunnelWithoutUA = tunnelWithoutUA
        self.captureProfile = captureProfile
        self.redactionEnabled = redactionEnabled
        self.extraRedactions = extraRedactions
        self.customInclude = customInclude
        self.port = port
        self.createdAt = createdAt
        self.lastUsedAt = lastUsedAt
    }

    /// Trimmed, non-empty, case-insensitively deduplicated list of inspected hosts.
    var hostList: [String] {
        var result: [String] = []
        var seen: Set<String> = []
        for raw in hosts.split(separator: ",") {
            guard let normalized = Self.normalizeHost(String(raw)) else { continue }
            let key = normalized.lowercased()
            if seen.insert(key).inserted {
                result.append(normalized)
            }
        }
        return result
    }

    /// True when recording in forward proxy mode without MITM inspection hosts
    /// (HTTPS remains encrypted CONNECT tunnels; plain HTTP is observed).
    var isSafeDiscoveryMode: Bool {
        proxyMode == .forward && hostList.isEmpty
    }

    /// Builds a per-process scoped launch command without modifying system proxy or Keychain trust.
    func scopedLaunchCommand(certPath: String?) -> String {
        let effectiveCert = (proxyMode == .reverse || hostList.isEmpty) ? nil : certPath
        return Self.buildScopedLaunchCommand(
            port: port,
            certPath: effectiveCert,
            targetKind: targetKind,
            targetPath: targetPath,
            appendElectronProxyFlag: appendElectronProxyFlag,
            proxyMode: proxyMode
        )
    }

    /// Normalizes a hostname entry by trimming whitespace, stripping optional URL scheme/path
    /// and trailing `:port`, and returning `nil` if empty.
    static func normalizeHost(_ raw: String) -> String? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }

        let lowered = value.lowercased()
        if lowered.hasPrefix("https://") {
            value = String(value.dropFirst("https://".count))
        } else if lowered.hasPrefix("http://") {
            value = String(value.dropFirst("http://".count))
        }

        if let slashIndex = value.firstIndex(of: "/") {
            value = String(value[..<slashIndex])
        }

        if value.hasPrefix("[") {
            if let closeBracket = value.firstIndex(of: "]") {
                value = String(value[...closeBracket])
            }
        } else if let colonIndex = value.firstIndex(of: ":") {
            value = String(value[..<colonIndex])
        }

        value = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return value.isEmpty ? nil : value
    }

    /// Validates and canonicalizes a TCP port string for safe unquoted shell interpolation.
    static func canonicalPort(_ rawPort: String) -> String {
        let cleanPort = rawPort.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanPort.isEmpty,
              cleanPort.allSatisfy({ $0.isASCII && $0.isNumber }),
              let portNum = UInt16(cleanPort),
              portNum > 0 else {
            return "8877"
        }
        return String(portNum)
    }

    /// Formats a CLI target command while preserving arguments and quoting paths with spaces when needed.
    static func formatCLITarget(_ rawCommand: String) -> String {
        let trimmed = rawCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "<your-cli-or-app-command>" }

        // If the entire string is an existing path on disk (e.g. contains spaces), quote it cleanly.
        if FileManager.default.fileExists(atPath: trimmed) {
            return ScopedLauncher.shellQuote(trimmed)
        }

        // Single token without spaces: quote only if it contains shell-special characters.
        if trimmed.rangeOfCharacter(from: .whitespacesAndNewlines) == nil {
            return ScopedLauncher.shellQuote(trimmed)
        }

        // Preserve user-specified CLI commands and arguments verbatim.
        return trimmed
    }

    static func buildScopedLaunchCommand(
        port: String,
        certPath: String?,
        targetKind: AppTargetKind,
        targetPath: String,
        appendElectronProxyFlag: Bool,
        proxyMode: ProxyMode
    ) -> String {
        let validPort = canonicalPort(port)
        let proxyURL = "http://127.0.0.1:\(validPort)"

        let target: String
        switch targetKind {
        case .macOSApp:
            let resolved = ScopedLauncher.resolvedExecutablePath(for: targetPath)
            if resolved.isEmpty {
                target = "<your-cli-or-app-command>"
            } else {
                let quoted = ScopedLauncher.shellQuote(resolved)
                if proxyMode == .forward && appendElectronProxyFlag {
                    target = "\(quoted) --proxy-server=\(proxyURL)"
                } else {
                    target = quoted
                }
            }
        case .cliCommand:
            target = formatCLITarget(targetPath)
        case .genericProxy:
            target = "<your-cli-or-app-command>"
        }

        if proxyMode == .reverse {
            return "ANTHROPIC_BASE_URL=\(proxyURL) \(target)"
        }

        var parts = [
            "HTTP_PROXY=\(proxyURL)",
            "HTTPS_PROXY=\(proxyURL)"
        ]

        if let certPath, !certPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let quotedCert = ScopedLauncher.shellQuote(certPath)
            parts.append("NODE_EXTRA_CA_CERTS=\(quotedCert)")
            parts.append("SSL_CERT_FILE=\(quotedCert)")
        }

        parts.append(target)
        return parts.joined(separator: " ")
    }
}

// MARK: - Opt-In Starter Templates (Never Auto-Saved)

enum StarterTemplate: String, CaseIterable, Identifiable, Sendable {
    case claudeCodeAudit
    case claudeCodeQuickAPI
    case claudeDesktop

    var id: String { rawValue }

    var title: String {
        switch self {
        case .claudeCodeAudit:
            "Claude Code CLI — Complete Privacy Audit"
        case .claudeCodeQuickAPI:
            "Claude Code CLI — Quick API (ANTHROPIC_BASE_URL)"
        case .claudeDesktop:
            "Claude for Mac (Electron)"
        }
    }

    var subtitle: String {
        switch self {
        case .claudeCodeAudit:
            "Captures prompts, tool calls, telemetry, Statsig feature flags, and Sentry reports via an ephemeral Session CA."
        case .claudeCodeQuickAPI:
            "Instant setup with zero TLS certificates — inspects Anthropic Messages API turns via ANTHROPIC_BASE_URL."
        case .claudeDesktop:
            "Inspects HTTPS beacons and API traffic from a scoped Electron instance using Direct Leaf trust and User-Agent bypass."
        }
    }

    var systemImage: String {
        switch self {
        case .claudeCodeAudit: "terminal.fill"
        case .claudeCodeQuickAPI: "bolt.horizontal.fill"
        case .claudeDesktop: "desktopcomputer"
        }
    }

    var tags: [String] {
        switch self {
        case .claudeCodeAudit:
            ["CLI", "Forward MITM", "Session CA"]
        case .claudeCodeQuickAPI:
            ["CLI", "Reverse Proxy", "No Cert"]
        case .claudeDesktop:
            ["macOS App", "Electron", "Direct Leaf"]
        }
    }

    /// Creates an in-memory `AppProfile` from this template without persisting it to disk.
    func makeProfile(port: String = "8877") -> AppProfile {
        switch self {
        case .claudeCodeAudit:
            AppProfile(
                name: title,
                targetKind: .cliCommand,
                targetPath: "claude",
                appendElectronProxyFlag: false,
                proxyMode: .forward,
                reverseUpstream: "",
                hosts: "api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com,statsig.anthropic.com,o1158394.ingest.sentry.io",
                certMode: .ca,
                tunnelWithoutUA: "",
                captureProfile: "audit",
                redactionEnabled: true,
                port: port
            )
        case .claudeCodeQuickAPI:
            AppProfile(
                name: title,
                targetKind: .cliCommand,
                targetPath: "claude",
                appendElectronProxyFlag: false,
                proxyMode: .reverse,
                reverseUpstream: "https://api.anthropic.com",
                hosts: "",
                certMode: .ca,
                tunnelWithoutUA: "",
                captureProfile: "audit",
                redactionEnabled: true,
                port: port
            )
        case .claudeDesktop:
            AppProfile(
                name: title,
                targetKind: .macOSApp,
                targetPath: "/Applications/Claude.app",
                appendElectronProxyFlag: true,
                proxyMode: .forward,
                reverseUpstream: "",
                hosts: "api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com",
                certMode: .leaf,
                tunnelWithoutUA: "api.anthropic.com",
                captureProfile: "audit",
                redactionEnabled: true,
                port: port
            )
        }
    }
}

// MARK: - Profile Persistence Store

struct AppProfileStore: Sendable {
    static var defaultURL: URL {
        Engine.directory.appending(path: "profiles.json")
    }

    let fileURL: URL

    init(fileURL: URL = AppProfileStore.defaultURL) {
        self.fileURL = fileURL
    }

    /// Loads saved profiles from disk. Returns an empty array when the file does not exist
    /// (never pre-seeds vendor-specific profiles).
    func load() -> [AppProfile] {
        guard FileManager.default.fileExists(atPath: fileURL.path),
              let data = try? Data(contentsOf: fileURL) else {
            return []
        }
        let decoder = JSONDecoder()
        return (try? decoder.decode([AppProfile].self, from: data)) ?? []
    }

    /// Atomically persists profiles with owner-only `0600` permissions inside a `0700` directory.
    func save(_ profiles: [AppProfile]) throws {
        let fm = FileManager.default
        let parent = fileURL.deletingLastPathComponent()
        try fm.createDirectory(
            at: parent,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(profiles)
        try data.write(to: fileURL, options: [.atomic])
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }
}
