import AppKit
import Darwin
import Foundation

// MARK: - Live Environment Preflight Report

struct WizardPreflightReport: Sendable, Equatable {
    let claudeCLIPath: String?
    let claudeAppPath: String?
    let isClaudeAppRunning: Bool
    let checkedPort: UInt16
    let isPortAvailable: Bool
    let suggestedPort: UInt16
    let isITermInstalled: Bool
    let isTerminalAppInstalled: Bool
    let hasEmbeddedNetworkExtension: Bool
    let checkedAt: Date

    var isClaudeCLIInstalled: Bool {
        claudeCLIPath != nil
    }

    var isClaudeAppInstalled: Bool {
        claudeAppPath != nil
    }
}

// MARK: - Strictly Read-Only Environment Preflight Checker

enum WizardPreflightChecker: Sendable {
    static let defaultPort: UInt16 = 8877
    static let portScanLimit: UInt16 = 50
    static let claudeDesktopBundleIdentifier = "com.anthropic.claudefordesktop"

    /// Runs all read-only environment checks for the wizard without modifying system state,
    /// Keychain trust, proxy settings, or running applications.
    static func run(port: UInt16 = defaultPort) -> WizardPreflightReport {
        let validPort = port > 0 ? port : defaultPort
        let portFree = isLoopbackPortAvailable(validPort)
        let suggested = portFree ? validPort : findNextAvailablePort(startingAt: validPort)

        return WizardPreflightReport(
            claudeCLIPath: findClaudeCLI(),
            claudeAppPath: findClaudeApp(),
            isClaudeAppRunning: isClaudeAppRunning(),
            checkedPort: validPort,
            isPortAvailable: portFree,
            suggestedPort: suggested,
            isITermInstalled: ScopedLauncher.isITermInstalled(),
            isTerminalAppInstalled: isTerminalAppInstalled(),
            hasEmbeddedNetworkExtension: hasEmbeddedNetworkExtension(),
            checkedAt: Date()
        )
    }

    static func run(portString: String) -> WizardPreflightReport {
        let trimmed = portString.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsed = UInt16(trimmed) ?? defaultPort
        return run(port: parsed > 0 ? parsed : defaultPort)
    }

    /// Searches `PATH` and common macOS user/Homebrew/Node install locations for the `claude` binary.
    static func findClaudeCLI(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> String? {
        let fm = FileManager.default
        var candidates: [String] = []
        var seen: Set<String> = []

        func appendCandidate(_ path: String) {
            let normalized = URL(fileURLWithPath: path).standardizedFileURL.path
            if seen.insert(normalized).inserted {
                candidates.append(normalized)
            }
        }

        if let pathEnv = environment["PATH"], !pathEnv.isEmpty {
            for dir in pathEnv.split(separator: ":") {
                let dirString = String(dir).trimmingCharacters(in: .whitespacesAndNewlines)
                guard !dirString.isEmpty else { continue }
                let expandedDir = dirString.hasPrefix("~")
                    ? homeDirectory + String(dirString.dropFirst())
                    : dirString
                appendCandidate((expandedDir as NSString).appendingPathComponent("claude"))
            }
        }

        let commonLocations = [
            "\(homeDirectory)/.local/bin/claude",
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude",
            "\(homeDirectory)/.npm-global/bin/claude",
            "\(homeDirectory)/.volta/bin/claude"
        ]
        for location in commonLocations {
            appendCandidate(location)
        }

        for candidate in candidates {
            var isDirectory: ObjCBool = false
            if fm.fileExists(atPath: candidate, isDirectory: &isDirectory),
               !isDirectory.boolValue,
               fm.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return nil
    }

    /// Checks standard macOS application folders for `Claude.app` without launching it.
    static func findClaudeApp(
        homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path
    ) -> String? {
        let fm = FileManager.default
        let candidates = [
            "/Applications/Claude.app",
            "\(homeDirectory)/Applications/Claude.app"
        ]
        for path in candidates {
            var isDirectory: ObjCBool = false
            if fm.fileExists(atPath: path, isDirectory: &isDirectory), isDirectory.boolValue {
                return path
            }
        }
        return nil
    }

    /// Read-only inspection of running applications to detect an active Claude for Mac instance.
    /// Never signals, activates, or terminates any application.
    static func isClaudeAppRunning() -> Bool {
        NSWorkspace.shared.runningApplications.contains { app in
            if app.bundleIdentifier == claudeDesktopBundleIdentifier {
                return true
            }
            if app.localizedName == "Claude" {
                return true
            }
            return false
        }
    }

    /// Tests whether `127.0.0.1:<port>` is free using a local IPv4 TCP socket with `SO_REUSEADDR` disabled,
    /// closing the socket immediately after the bind check.
    static func isLoopbackPortAvailable(_ port: UInt16) -> Bool {
        guard port > 0 else { return false }

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var reuseAddr: Int32 = 0
        _ = withUnsafePointer(to: &reuseAddr) { ptr in
            Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, ptr, socklen_t(MemoryLayout<Int32>.size))
        }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return bindResult == 0
    }

    /// Finds the first available IPv4 loopback port starting at `startingAt`, scanning up to +50 ports.
    static func findNextAvailablePort(startingAt: UInt16) -> UInt16 {
        let base = startingAt > 0 ? startingAt : defaultPort
        for offset in 0...Int(portScanLimit) {
            let candidate = Int(base) + offset
            guard candidate > 0 && candidate <= Int(UInt16.max) else { break }
            let port = UInt16(candidate)
            if isLoopbackPortAvailable(port) {
                return port
            }
        }
        return base
    }

    /// Checks whether macOS Terminal.app is present.
    static func isTerminalAppInstalled() -> Bool {
        let fm = FileManager.default
        if fm.fileExists(atPath: "/System/Applications/Utilities/Terminal.app") {
            return true
        }
        if fm.fileExists(atPath: "/Applications/Utilities/Terminal.app") {
            return true
        }
        return NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") != nil
    }

    /// Checks whether the running bundle contains an embedded helper or system extension.
    /// Informational only — proxy recording never requires a Network Extension.
    static func hasEmbeddedNetworkExtension(in bundle: Bundle = .main) -> Bool {
        let urls = Monitor.bundleAndHelperURLs(for: bundle.bundleURL)
        if urls.count > 1 {
            return true
        }
        let sysExtDir = bundle.bundleURL.appending(path: "Contents/Library/SystemExtensions")
        if let items = try? FileManager.default.contentsOfDirectory(
            at: sysExtDir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) {
            return items.contains { $0.pathExtension.lowercased() == "systemextension" }
        }
        return false
    }
}
