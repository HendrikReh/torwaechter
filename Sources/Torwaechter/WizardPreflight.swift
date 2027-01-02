import AppKit
import Darwin
import Foundation

// MARK: - Universal Target Inspection Models

enum AppRuntimeKind: String, Sendable, Equatable {
    case electron
    case nativeApp
    case cli
    case genericProxy
}

struct TargetInspectionResult: Sendable, Equatable {
    let runtimeKind: AppRuntimeKind
    let exists: Bool
    let resolvedPath: String?
    let bundleIdentifier: String?
    let displayName: String
    let isCurrentlyRunning: Bool
    let suggestedElectronProxyFlag: Bool
    let suggestedCertMode: CertMode
    let summaryNote: String
}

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
    let binarySurface: BinarySurfaceReport?
    let checkedAt: Date

    init(
        claudeCLIPath: String?,
        claudeAppPath: String?,
        isClaudeAppRunning: Bool,
        checkedPort: UInt16,
        isPortAvailable: Bool,
        suggestedPort: UInt16,
        isITermInstalled: Bool,
        isTerminalAppInstalled: Bool,
        hasEmbeddedNetworkExtension: Bool,
        binarySurface: BinarySurfaceReport? = nil,
        checkedAt: Date
    ) {
        self.claudeCLIPath = claudeCLIPath
        self.claudeAppPath = claudeAppPath
        self.isClaudeAppRunning = isClaudeAppRunning
        self.checkedPort = checkedPort
        self.isPortAvailable = isPortAvailable
        self.suggestedPort = suggestedPort
        self.isITermInstalled = isITermInstalled
        self.isTerminalAppInstalled = isTerminalAppInstalled
        self.hasEmbeddedNetworkExtension = hasEmbeddedNetworkExtension
        self.binarySurface = binarySurface
        self.checkedAt = checkedAt
    }

    func withBinarySurface(_ surface: BinarySurfaceReport?) -> WizardPreflightReport {
        WizardPreflightReport(
            claudeCLIPath: claudeCLIPath,
            claudeAppPath: claudeAppPath,
            isClaudeAppRunning: isClaudeAppRunning,
            checkedPort: checkedPort,
            isPortAvailable: isPortAvailable,
            suggestedPort: suggestedPort,
            isITermInstalled: isITermInstalled,
            isTerminalAppInstalled: isTerminalAppInstalled,
            hasEmbeddedNetworkExtension: hasEmbeddedNetworkExtension,
            binarySurface: surface,
            checkedAt: checkedAt
        )
    }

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

    /// Runs read-only environment preflight plus bounded asynchronous local binary surface inspection.
    /// Returns `binarySurface == nil` gracefully for Generic Local Proxy or unresolved targets.
    static func runAsync(
        port: UInt16 = defaultPort,
        targetKind: AppTargetKind = .genericProxy,
        targetPath: String = "",
        inspection: TargetInspectionResult? = nil,
        timeout: Duration = BinarySurfaceInspector.defaultTimeout
    ) async -> WizardPreflightReport {
        let baseReport = run(port: port)
        let resolvedInspection = inspection ?? inspectTarget(kind: targetKind, pathOrCommand: targetPath)
        let surface = await BinarySurfaceInspector.inspect(
            targetKind: targetKind,
            inspection: resolvedInspection,
            timeout: timeout
        )
        return baseReport.withBinarySurface(surface)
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

    // MARK: - Universal Read-Only Target Inspection

    /// Inspects any target (macOS `.app` bundle, CLI command, or generic proxy) strictly read-only.
    /// Never launches, signals, activates, or terminates any application.
    static func inspectTarget(
        kind: AppTargetKind,
        pathOrCommand: String,
        searchPaths: [String]? = nil
    ) -> TargetInspectionResult {
        switch kind {
        case .genericProxy:
            return TargetInspectionResult(
                runtimeKind: .genericProxy,
                exists: true,
                resolvedPath: nil,
                bundleIdentifier: nil,
                displayName: "Local Proxy",
                isCurrentlyRunning: false,
                suggestedElectronProxyFlag: false,
                suggestedCertMode: .ca,
                summaryNote: "Generic loopback proxy on 127.0.0.1. Route any app or CLI tool via HTTP_PROXY / HTTPS_PROXY."
            )

        case .macOSApp:
            return inspectMacOSApp(pathOrCommand: pathOrCommand)

        case .cliCommand:
            return inspectCLICommand(pathOrCommand: pathOrCommand, searchPaths: searchPaths)
        }
    }

    private static func inspectMacOSApp(pathOrCommand: String) -> TargetInspectionResult {
        let trimmed = pathOrCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return TargetInspectionResult(
                runtimeKind: .nativeApp,
                exists: false,
                resolvedPath: nil,
                bundleIdentifier: nil,
                displayName: "macOS Application",
                isCurrentlyRunning: false,
                suggestedElectronProxyFlag: false,
                suggestedCertMode: .ca,
                summaryNote: "Select a .app bundle or macOS executable to inspect."
            )
        }

        let expanded = (trimmed as NSString).expandingTildeInPath
        let standardizedURL = URL(fileURLWithPath: expanded).standardizedFileURL
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        let exists = fm.fileExists(atPath: standardizedURL.path, isDirectory: &isDirectory)

        let bundleURL = enclosingAppBundleURL(for: standardizedURL) ?? standardizedURL
        let fallbackName = bundleURL.deletingPathExtension().lastPathComponent
        guard exists else {
            return TargetInspectionResult(
                runtimeKind: .nativeApp,
                exists: false,
                resolvedPath: nil,
                bundleIdentifier: nil,
                displayName: fallbackName.isEmpty ? "macOS Application" : fallbackName,
                isCurrentlyRunning: false,
                suggestedElectronProxyFlag: false,
                suggestedCertMode: .ca,
                summaryNote: "Application not found at \(trimmed). Choose an installed .app bundle or verify the path."
            )
        }

        let bundle = Bundle(url: bundleURL)
        let bundleIdentifier = bundle?.bundleIdentifier
        let displayName = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? (fallbackName.isEmpty ? "macOS Application" : fallbackName)

        let isElectron = isElectronOrChromiumBundle(at: bundleURL)
        let isRunning = isAppCurrentlyRunning(
            bundleIdentifier: bundleIdentifier,
            bundleURL: bundleURL,
            displayName: displayName
        )

        let runtimeKind: AppRuntimeKind = isElectron ? .electron : .nativeApp
        let suggestedElectronFlag = isElectron
        let suggestedCertMode: CertMode = isElectron ? .leaf : .ca

        var note: String
        if isElectron {
            note = "Detected Electron/Chromium app (\(displayName)). Recommends --proxy-server and Direct Leaf (--leaf-out) certificate mode."
        } else {
            note = "Detected native macOS app (\(displayName)). Recommends Session CA (--ca-out) certificate mode with scoped HTTP_PROXY / HTTPS_PROXY."
        }
        if isRunning {
            note += " Currently running — launch a separate scoped instance or quit it yourself before testing."
        }

        return TargetInspectionResult(
            runtimeKind: runtimeKind,
            exists: true,
            resolvedPath: standardizedURL.path,
            bundleIdentifier: bundleIdentifier,
            displayName: displayName,
            isCurrentlyRunning: isRunning,
            suggestedElectronProxyFlag: suggestedElectronFlag,
            suggestedCertMode: suggestedCertMode,
            summaryNote: note
        )
    }

    private static func enclosingAppBundleURL(for url: URL) -> URL? {
        var current = url.standardizedFileURL
        while current.path != "/" && !current.path.isEmpty {
            if current.pathExtension.lowercased() == "app" {
                return current
            }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            current = parent
        }
        return nil
    }

    private static func isElectronOrChromiumBundle(at bundleURL: URL) -> Bool {
        let fm = FileManager.default
        let knownFrameworks = [
            bundleURL.appending(path: "Contents/Frameworks/Electron Framework.framework"),
            bundleURL.appending(path: "Contents/Frameworks/Chromium Embedded Framework.framework")
        ]
        for framework in knownFrameworks {
            if fm.fileExists(atPath: framework.path) {
                return true
            }
        }

        let candidateDirs = [
            bundleURL.appending(path: "Contents/Frameworks"),
            bundleURL.appending(path: "Contents/Helpers")
        ]
        for dir in candidateDirs {
            guard let items = try? fm.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
            ) else {
                continue
            }
            for item in items {
                let name = item.lastPathComponent
                let lowered = name.lowercased()
                if lowered.contains("electron framework")
                    || lowered.contains("chromium embedded framework")
                    || (item.pathExtension.lowercased() == "app" && lowered.contains("helper")) {
                    return true
                }
            }
        }
        return false
    }

    private static func isAppCurrentlyRunning(
        bundleIdentifier: String?,
        bundleURL: URL,
        displayName: String
    ) -> Bool {
        let targetBundlePath = bundleURL.standardizedFileURL.path
        return NSWorkspace.shared.runningApplications.contains { app in
            if let bundleIdentifier, !bundleIdentifier.isEmpty, app.bundleIdentifier == bundleIdentifier {
                return true
            }
            if let runningURL = app.bundleURL?.standardizedFileURL.path, runningURL == targetBundlePath {
                return true
            }
            if !displayName.isEmpty, app.localizedName == displayName {
                return true
            }
            return false
        }
    }

    private static func inspectCLICommand(
        pathOrCommand: String,
        searchPaths: [String]?
    ) -> TargetInspectionResult {
        let trimmed = pathOrCommand.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return TargetInspectionResult(
                runtimeKind: .cli,
                exists: false,
                resolvedPath: nil,
                bundleIdentifier: nil,
                displayName: "CLI Tool",
                isCurrentlyRunning: false,
                suggestedElectronProxyFlag: false,
                suggestedCertMode: .ca,
                summaryNote: "Enter a CLI binary name or command to inspect."
            )
        }

        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path

        // First check if the entire trimmed string is an existing executable file path (e.g. path with spaces).
        let fullExpanded = expandTilde(trimmed, homeDirectory: home)
        let executableToken: String
        var isFullDir: ObjCBool = false
        if fm.fileExists(atPath: fullExpanded, isDirectory: &isFullDir),
           !isFullDir.boolValue,
           fm.isExecutableFile(atPath: fullExpanded) {
            executableToken = fullExpanded
        } else {
            executableToken = expandTilde(extractLeadingExecutableToken(from: trimmed), homeDirectory: home)
        }

        let displayName = URL(fileURLWithPath: executableToken).lastPathComponent
        let resolved = resolveCLIExecutable(
            token: executableToken,
            searchPaths: searchPaths,
            homeDirectory: home
        )

        if let resolved {
            return TargetInspectionResult(
                runtimeKind: .cli,
                exists: true,
                resolvedPath: resolved,
                bundleIdentifier: nil,
                displayName: displayName,
                isCurrentlyRunning: false,
                suggestedElectronProxyFlag: false,
                suggestedCertMode: .ca,
                summaryNote: "Found CLI executable at \(resolved). Uses scoped HTTP_PROXY / HTTPS_PROXY and Session CA (--ca-out)."
            )
        }

        return TargetInspectionResult(
            runtimeKind: .cli,
            exists: false,
            resolvedPath: nil,
            bundleIdentifier: nil,
            displayName: displayName.isEmpty ? trimmed : displayName,
            isCurrentlyRunning: false,
            suggestedElectronProxyFlag: false,
            suggestedCertMode: .ca,
            summaryNote: "Executable “\(executableToken)” was not found in PATH or standard macOS bin directories."
        )
    }

    private static func expandTilde(_ path: String, homeDirectory: String) -> String {
        if path == "~" {
            return homeDirectory
        }
        if path.hasPrefix("~/") {
            return homeDirectory + String(path.dropFirst())
        }
        return path
    }

    private static func extractLeadingExecutableToken(from command: String) -> String {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first else { return "" }

        if first == "'" || first == "\"" {
            var token = ""
            var escaped = false
            for ch in trimmed.dropFirst() {
                if first == "\"" && escaped {
                    token.append(ch)
                    escaped = false
                    continue
                }
                if first == "\"" && ch == "\\" {
                    escaped = true
                    continue
                }
                if ch == first {
                    break
                }
                token.append(ch)
            }
            return token
        }

        if let wsIndex = trimmed.rangeOfCharacter(from: .whitespacesAndNewlines)?.lowerBound {
            return String(trimmed[..<wsIndex])
        }
        return trimmed
    }

    private static func resolveCLIExecutable(
        token: String,
        searchPaths: [String]?,
        homeDirectory: String
    ) -> String? {
        let fm = FileManager.default
        guard !token.isEmpty else { return nil }

        if token.contains("/") {
            let normalized = URL(fileURLWithPath: token).standardizedFileURL.path
            var isDirectory: ObjCBool = false
            if fm.fileExists(atPath: normalized, isDirectory: &isDirectory),
               !isDirectory.boolValue,
               fm.isExecutableFile(atPath: normalized) {
                return normalized
            }
            return nil
        }

        var directories: [String] = []
        var seen: Set<String> = []
        func appendDir(_ dir: String) {
            let trimmed = dir.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }
            let expanded = expandTilde(trimmed, homeDirectory: homeDirectory)
            let normalized = URL(fileURLWithPath: expanded).standardizedFileURL.path
            if seen.insert(normalized).inserted {
                directories.append(normalized)
            }
        }

        if let searchPaths {
            for dir in searchPaths {
                appendDir(dir)
            }
        } else {
            if let pathEnv = ProcessInfo.processInfo.environment["PATH"], !pathEnv.isEmpty {
                for dir in pathEnv.split(separator: ":") {
                    appendDir(String(dir))
                }
            }
            let standardDirs = [
                "\(homeDirectory)/.local/bin",
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/usr/bin",
                "/bin"
            ]
            for dir in standardDirs {
                appendDir(dir)
            }
        }

        for dir in directories {
            let candidate = URL(fileURLWithPath: dir)
                .appending(path: token)
                .standardizedFileURL.path
            var isDirectory: ObjCBool = false
            if fm.fileExists(atPath: candidate, isDirectory: &isDirectory),
               !isDirectory.boolValue,
               fm.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return nil
    }
}
