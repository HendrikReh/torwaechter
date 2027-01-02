import Foundation
import os
import SwiftUI

// MARK: - Local Binary Surface Models (Strictly Read-Only)

enum BinarySurfaceKind: String, Sendable, Equatable {
    case machO
    case script
    case unavailable

    var badgeLabel: String {
        switch self {
        case .machO: "Mach-O"
        case .script: "Script"
        case .unavailable: "Unavailable"
        }
    }
}

enum BinaryImportCategory: String, CaseIterable, Sendable, Equatable, Hashable, Identifiable {
    case keychain
    case hardwareOS
    case inputHID
    case processEnv
    case crypto

    var id: String { rawValue }

    var title: String {
        switch self {
        case .keychain: "Keychain"
        case .hardwareOS: "Hardware / OS"
        case .inputHID: "Input / HID"
        case .processEnv: "Process / Env"
        case .crypto: "Crypto"
        }
    }

    var systemImage: String {
        switch self {
        case .keychain: "key.fill"
        case .hardwareOS: "cpu"
        case .inputHID: "keyboard"
        case .processEnv: "terminal"
        case .crypto: "lock.shield"
        }
    }

    func accentColor(for scheme: ColorScheme) -> Color {
        switch self {
        case .keychain:
            return TorwaechterTheme.categoryColor("opaque-payload", scheme: scheme)
        case .hardwareOS:
            return TorwaechterTheme.categoryColor("fingerprinting", scheme: scheme)
        case .inputHID:
            return TorwaechterTheme.categoryColor("error-reporting", scheme: scheme)
        case .processEnv:
            return TorwaechterTheme.categoryColor("telemetry", scheme: scheme)
        case .crypto:
            return TorwaechterTheme.categoryColor("api", scheme: scheme)
        }
    }
}

struct BinaryImportedSymbol: Sendable, Equatable, Hashable, Identifiable {
    let symbol: String
    let category: BinaryImportCategory

    var id: String { "\(category.rawValue):\(symbol)" }
}

struct BinaryEntitlement: Sendable, Equatable, Hashable, Identifiable {
    let key: String
    let label: String
    let valueSummary: String?
    let isElevated: Bool

    var id: String { key }
}

struct BinarySurfaceReport: Sendable, Equatable {
    let targetPath: String
    let executablePath: String?
    let targetDisplayName: String
    let kind: BinarySurfaceKind
    let interpreterHint: String?
    let linkedFrameworks: [String]
    let highSignalImports: [BinaryImportedSymbol]
    let notableEntitlements: [BinaryEntitlement]
    let esloggerCommand: String
    let note: String?

    var isMachO: Bool {
        kind == .machO
    }

    var hasFindings: Bool {
        !linkedFrameworks.isEmpty || !highSignalImports.isEmpty || !notableEntitlements.isEmpty
    }

    var totalSignalCount: Int {
        linkedFrameworks.count + highSignalImports.count + notableEntitlements.count
    }

    var importsByCategory: [(category: BinaryImportCategory, symbols: [BinaryImportedSymbol])] {
        BinaryImportCategory.allCases.compactMap { category in
            let matches = highSignalImports.filter { $0.category == category }
            return matches.isEmpty ? nil : (category, matches)
        }
    }

    var summaryBadgeText: String {
        switch kind {
        case .machO:
            if !hasFindings {
                return "Mach-O · No Flagged Imports"
            }
            var parts: [String] = []
            if !linkedFrameworks.isEmpty {
                parts.append("\(linkedFrameworks.count) \(linkedFrameworks.count == 1 ? "framework" : "frameworks")")
            }
            if !highSignalImports.isEmpty {
                parts.append("\(highSignalImports.count) \(highSignalImports.count == 1 ? "import" : "imports")")
            }
            if !notableEntitlements.isEmpty {
                parts.append("\(notableEntitlements.count) \(notableEntitlements.count == 1 ? "entitlement" : "entitlements")")
            }
            return parts.joined(separator: " · ")
        case .script:
            if let interpreterHint, !interpreterHint.isEmpty {
                return "Script (\(interpreterHint))"
            }
            return "Interpreted Script"
        case .unavailable:
            return "Unavailable"
        }
    }
}

// MARK: - Read-Only Local Binary Surface Inspector

enum BinarySurfaceInspector: Sendable {
    static let defaultTimeout: Duration = .seconds(3)
    private static let maxToolOutputBytes = 4 * 1024 * 1024

    /// Curated privacy-relevant Apple frameworks checked in `otool -L` output (canonical display order).
    static let privacyRelevantFrameworks: [String] = [
        "Security",
        "IOKit",
        "CoreGraphics",
        "AVFoundation",
        "SystemConfiguration",
        "LocalAuthentication",
        "CoreLocation"
    ]

    private struct EntitlementSpec: Sendable {
        let key: String
        let label: String
        let isElevated: Bool
    }

    private static let notableEntitlementSpecs: [EntitlementSpec] = [
        EntitlementSpec(key: "keychain-access-groups", label: "Keychain Groups", isElevated: true),
        EntitlementSpec(key: "com.apple.security.cs.disable-library-validation", label: "Disable Library Validation", isElevated: true),
        EntitlementSpec(key: "com.apple.security.cs.allow-dyld-environment-variables", label: "Allow DYLD Env Vars", isElevated: true),
        EntitlementSpec(key: "com.apple.security.cs.allow-unsigned-executable-memory", label: "Unsigned Exec Memory", isElevated: true),
        EntitlementSpec(key: "com.apple.security.get-task-allow", label: "Get Task Allow", isElevated: true),
        EntitlementSpec(key: "com.apple.security.device.audio-input", label: "Audio Input", isElevated: true),
        EntitlementSpec(key: "com.apple.security.device.camera", label: "Camera", isElevated: true),
        EntitlementSpec(key: "com.apple.security.personal-information.location", label: "Location", isElevated: true),
        EntitlementSpec(key: "com.apple.security.personal-information.addressbook", label: "Contacts", isElevated: true),
        EntitlementSpec(key: "com.apple.security.automation.apple-events", label: "Apple Events", isElevated: true),
        EntitlementSpec(key: "com.apple.security.cs.allow-jit", label: "Allow JIT", isElevated: false),
        EntitlementSpec(key: "com.apple.security.network.client", label: "Network Client", isElevated: false),
        EntitlementSpec(key: "com.apple.security.network.server", label: "Network Server", isElevated: false),
        EntitlementSpec(key: "com.apple.security.app-sandbox", label: "App Sandbox", isElevated: false)
    ]

    private static let exactSymbolCategories: [String: BinaryImportCategory] = [
        // Keychain
        "SecItemCopyMatching": .keychain,
        "SecItemAdd": .keychain,
        "SecItemUpdate": .keychain,
        "SecItemDelete": .keychain,
        "SecKeychainFindGenericPassword": .keychain,
        "SecKeychainFindInternetPassword": .keychain,

        // Hardware / OS
        "sysctl": .hardwareOS,
        "sysctlbyname": .hardwareOS,
        "sysctlnametomib": .hardwareOS,
        "IORegistryEntryCreateCFProperty": .hardwareOS,
        "IORegistryEntrySearchCFProperty": .hardwareOS,
        "IOServiceMatching": .hardwareOS,
        "IOServiceGetMatchingService": .hardwareOS,
        "IOServiceGetMatchingServices": .hardwareOS,
        "IOMainPort": .hardwareOS,
        "IOMasterPort": .hardwareOS,

        // Input / HID
        "CGEventTapCreate": .inputHID,
        "CGEventTapEnable": .inputHID,
        "CGWindowListCopyWindowInfo": .inputHID,
        "CGDisplayCreateImage": .inputHID,

        // Process / Env
        "proc_listpids": .processEnv,
        "proc_pidpath": .processEnv,
        "proc_pidinfo": .processEnv,
        "getenv": .processEnv,
        "NSGetEnviron": .processEnv,

        // Crypto
        "CCCrypt": .crypto,
        "CCCryptorCreate": .crypto,
        "CCCryptorCreateWithMode": .crypto,
        "CCHmac": .crypto,
        "CCKeyDerivationPBKDF": .crypto,
        "CC_MD5": .crypto
    ]

    // MARK: - Pure Static Parsers (100% Deterministic & Unit-Testable)

    /// Extracts linked privacy-relevant Apple frameworks from `otool -L <binary>` output.
    static func parseOtoolOutput(_ output: String) -> [String] {
        var found: Set<String> = []

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasSuffix(":") else { continue }

            // `otool -L` lines look like:
            // `/System/Library/Frameworks/Security.framework/Versions/A/Security (compatibility version ...)`
            let pathPart: String
            if let parenRange = line.range(of: " (") {
                pathPart = String(line[..<parenRange.lowerBound])
            } else {
                pathPart = line
            }

            for framework in privacyRelevantFrameworks {
                let marker = "\(framework).framework"
                if pathPart.contains("/\(marker)/")
                    || pathPart.hasSuffix("/\(marker)")
                    || pathPart.hasPrefix("\(marker)/")
                    || pathPart == marker {
                    found.insert(framework)
                }
            }
        }

        return privacyRelevantFrameworks.filter { found.contains($0) }
    }

    /// Extracts high-signal native imported symbols grouped by category from `nm -u <binary>` output.
    static func parseNmOutput(_ output: String) -> [BinaryImportedSymbol] {
        var seen: Set<BinaryImportedSymbol> = []

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasSuffix(":") else { continue }

            guard let lastTokenSubstr = line.split(whereSeparator: \.isWhitespace).last else {
                continue
            }

            let cleaned = normalizeSymbolName(String(lastTokenSubstr))
            guard !cleaned.isEmpty, let category = classifyImportedSymbol(cleaned) else {
                continue
            }

            seen.insert(BinaryImportedSymbol(symbol: cleaned, category: category))
        }

        let categoryOrder = Dictionary(
            uniqueKeysWithValues: BinaryImportCategory.allCases.enumerated().map { ($1, $0) }
        )

        return seen.sorted { lhs, rhs in
            let leftRank = categoryOrder[lhs.category] ?? Int.max
            let rightRank = categoryOrder[rhs.category] ?? Int.max
            if leftRank != rightRank {
                return leftRank < rightRank
            }
            return lhs.symbol.localizedStandardCompare(rhs.symbol) == .orderedAscending
        }
    }

    private static func normalizeSymbolName(_ rawToken: String) -> String {
        var token = rawToken
        if token.hasPrefix("_") {
            token.removeFirst()
        }
        if let dollarIndex = token.firstIndex(of: "$") {
            token = String(token[..<dollarIndex])
        }
        return token
    }

    private static func classifyImportedSymbol(_ symbol: String) -> BinaryImportCategory? {
        if let exact = exactSymbolCategories[symbol] {
            return exact
        }
        if symbol.hasPrefix("IOHIDManager") {
            return .inputHID
        }
        if symbol.hasPrefix("CC_SHA") {
            return .crypto
        }
        return nil
    }

    /// Parses XML plist entitlements from `codesign -d --entitlements :- <target>` output.
    static func parseEntitlementsPlist(_ output: String) -> [BinaryEntitlement] {
        guard let plistData = extractXMLPlistData(from: output) else {
            return []
        }

        guard let rawObject = try? PropertyListSerialization.propertyList(
            from: plistData,
            options: [],
            format: nil
        ), let dict = rawObject as? [String: Any] else {
            return []
        }

        var results: [BinaryEntitlement] = []
        for spec in notableEntitlementSpecs {
            guard let rawValue = dict[spec.key] else { continue }
            guard let summary = summarizeEntitlementValue(rawValue) else { continue }
            results.append(
                BinaryEntitlement(
                    key: spec.key,
                    label: spec.label,
                    valueSummary: summary,
                    isElevated: spec.isElevated
                )
            )
        }
        return results
    }

    private static func extractXMLPlistData(from raw: String) -> Data? {
        let startRange = raw.range(of: "<?xml") ?? raw.range(of: "<plist")
        guard let start = startRange?.lowerBound else { return nil }
        guard let endRange = raw.range(of: "</plist>", range: start..<raw.endIndex) else {
            return nil
        }
        let xmlSlice = raw[start..<endRange.upperBound]
        return xmlSlice.data(using: .utf8)
    }

    private static func summarizeEntitlementValue(_ value: Any) -> String? {
        if let boolVal = value as? Bool {
            return boolVal ? "true" : nil
        }
        if let number = value as? NSNumber {
            // Distinguish CFBoolean from numeric values cleanly.
            if CFGetTypeID(number) == CFBooleanGetTypeID() {
                return number.boolValue ? "true" : nil
            }
            return number.intValue != 0 ? number.stringValue : nil
        }
        if let stringVal = value as? String {
            let trimmed = stringVal.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }
        if let arrayVal = value as? [Any] {
            let strings = arrayVal
                .compactMap { $0 as? String }
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            guard !strings.isEmpty else { return nil }
            if strings.count == 1 {
                return strings[0]
            }
            return "\(strings[0]) +\(strings.count - 1)"
        }
        return nil
    }

    /// Generates a single-line, safely escaped `sudo eslogger ... | jq -c ...` command for the target executable or app.
    static func esloggerCommand(forExecutablePath path: String) -> String {
        let matcher = extractEsloggerMatcher(from: path)
        let regexEscaped = escapeRegexMetacharacters(matcher)
        let jqStringEscaped = escapeForJQDoubleQuotedString(regexEscaped)
        let jqFilter = "select(.process.executable.path | test(\"\(jqStringEscaped)\"; \"i\"))"
        let shellQuotedFilter = escapeForPOSIXSingleQuotes(jqFilter)
        return "sudo eslogger exec open iokit_open get_task | jq -c '\(shellQuotedFilter)'"
    }

    private static func extractEsloggerMatcher(from rawPath: String) -> String {
        let sanitized = rawPath
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\0", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard !sanitized.isEmpty else { return "target" }

        let url = URL(fileURLWithPath: sanitized)
        let lastComponent = url.lastPathComponent
        let candidate: String
        if url.pathExtension.lowercased() == "app" {
            candidate = url.deletingPathExtension().lastPathComponent
        } else {
            candidate = lastComponent
        }

        let cleaned = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "target" : cleaned
    }

    private static func escapeRegexMetacharacters(_ input: String) -> String {
        let metaCharacters: Set<Character> = [
            "\\", ".", "+", "*", "?", "^", "$", "(", ")", "[", "]", "{", "}", "|"
        ]
        var result = ""
        result.reserveCapacity(input.count * 2)
        for ch in input {
            if metaCharacters.contains(ch) {
                result.append("\\")
            }
            result.append(ch)
        }
        return result
    }

    private static func escapeForJQDoubleQuotedString(_ input: String) -> String {
        var result = ""
        result.reserveCapacity(input.count + 8)
        for ch in input {
            switch ch {
            case "\\": result.append("\\\\")
            case "\"": result.append("\\\"")
            case "\t": result.append("\\t")
            default: result.append(ch)
            }
        }
        return result
    }

    private static func escapeForPOSIXSingleQuotes(_ input: String) -> String {
        input.replacingOccurrences(of: "'", with: "'\\''")
    }

    // MARK: - Executable Resolution & Mach-O vs Script Detection

    struct ResolvedExecutableTarget: Sendable, Equatable {
        let targetPath: String
        let executablePath: String?
        let codesignTargetPath: String
        let displayName: String
    }

    /// Resolves a `.app` bundle (via `Contents/Info.plist` `CFBundleExecutable`) or direct CLI executable path.
    static func resolveExecutableTarget(forTargetPath rawPath: String) -> ResolvedExecutableTarget {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let expanded = (trimmed as NSString).expandingTildeInPath
        let url = URL(fileURLWithPath: expanded).standardizedFileURL
        let fm = FileManager.default

        if let appBundleURL = enclosingOrDirectAppBundleURL(for: url) {
            let infoPlistURL = appBundleURL.appending(path: "Contents/Info.plist")
            let infoDict = readInfoPlistDictionary(at: infoPlistURL)

            let displayName = (infoDict?["CFBundleDisplayName"] as? String)
                ?? (infoDict?["CFBundleName"] as? String)
                ?? appBundleURL.deletingPathExtension().lastPathComponent

            var resolvedExec: String? = nil
            // If caller already pointed to a file inside Contents/MacOS/, use it directly when regular file.
            var isDir: ObjCBool = false
            if url.path != appBundleURL.path,
               fm.fileExists(atPath: url.path, isDirectory: &isDir),
               !isDir.boolValue {
                resolvedExec = url.resolvingSymlinksInPath().path
            } else if let cfBundleExecutable = infoDict?["CFBundleExecutable"] as? String,
                      !cfBundleExecutable.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let candidate = appBundleURL
                    .appending(path: "Contents/MacOS")
                    .appending(path: cfBundleExecutable)
                var execIsDir: ObjCBool = false
                if fm.fileExists(atPath: candidate.path, isDirectory: &execIsDir), !execIsDir.boolValue {
                    resolvedExec = candidate.resolvingSymlinksInPath().path
                }
            } else if let bundleExecURL = Bundle(url: appBundleURL)?.executableURL {
                var execIsDir: ObjCBool = false
                if fm.fileExists(atPath: bundleExecURL.path, isDirectory: &execIsDir), !execIsDir.boolValue {
                    resolvedExec = bundleExecURL.resolvingSymlinksInPath().path
                }
            }

            return ResolvedExecutableTarget(
                targetPath: url.path,
                executablePath: resolvedExec,
                codesignTargetPath: appBundleURL.path,
                displayName: displayName.isEmpty ? appBundleURL.deletingPathExtension().lastPathComponent : displayName
            )
        }

        // Direct CLI binary or script
        let displayName = url.lastPathComponent
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir), !isDir.boolValue else {
            return ResolvedExecutableTarget(
                targetPath: url.path,
                executablePath: nil,
                codesignTargetPath: url.path,
                displayName: displayName
            )
        }

        let resolved = url.resolvingSymlinksInPath().path
        return ResolvedExecutableTarget(
            targetPath: url.path,
            executablePath: resolved,
            codesignTargetPath: resolved,
            displayName: displayName
        )
    }

    private static func enclosingOrDirectAppBundleURL(for url: URL) -> URL? {
        var current = url.standardizedFileURL
        while current.path != "/" && !current.path.isEmpty {
            if current.pathExtension.lowercased() == "app" {
                var isDir: ObjCBool = false
                if FileManager.default.fileExists(atPath: current.path, isDirectory: &isDir), isDir.boolValue {
                    return current
                }
            }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            current = parent
        }
        return nil
    }

    private static func readInfoPlistDictionary(at url: URL) -> [String: Any]? {
        guard let data = try? Data(contentsOf: url),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = plist as? [String: Any] else {
            return nil
        }
        return dict
    }

    /// Reads the leading header bytes of a file to classify Mach-O binaries vs interpreted scripts safely.
    static func classifyExecutableFile(atPath path: String) -> (kind: BinarySurfaceKind, interpreterHint: String?) {
        guard let handle = FileHandle(forReadingAtPath: path) else {
            return (.unavailable, nil)
        }
        defer { try? handle.close() }

        guard let header = try? handle.read(upToCount: 256), !header.isEmpty else {
            return (.unavailable, nil)
        }

        return classifyFileHeaderBytes(header, fileExtension: URL(fileURLWithPath: path).pathExtension)
    }

    /// Pure header-byte classifier for Mach-O magic vs shebang/text scripts.
    static func classifyFileHeaderBytes(
        _ data: Data,
        fileExtension: String = ""
    ) -> (kind: BinarySurfaceKind, interpreterHint: String?) {
        guard !data.isEmpty else { return (.unavailable, nil) }

        if data.count >= 4 {
            let magic = (UInt32(data[0]) << 24)
                | (UInt32(data[1]) << 16)
                | (UInt32(data[2]) << 8)
                | UInt32(data[3])

            switch magic {
            case 0xFEEDFACE, 0xCEFAEDFE, // MH_MAGIC / MH_CIGAM (32-bit)
                 0xFEEDFACF, 0xCFFAEDFE, // MH_MAGIC_64 / MH_CIGAM_64 (64-bit)
                 0xCAFEBABF, 0xBFBAFECA, // FAT_MAGIC_64 / FAT_CIGAM_64
                 0xBEBAFECA:             // FAT_CIGAM (little-endian fat)
                return (.machO, nil)
            case 0xCAFEBABE:
                // Distinguish Universal Mach-O fat binary from Java .class files by nfat_arch count.
                if data.count >= 8 {
                    let nfatArch = (UInt32(data[4]) << 24)
                        | (UInt32(data[5]) << 16)
                        | (UInt32(data[6]) << 8)
                        | UInt32(data[7])
                    if nfatArch >= 1 && nfatArch <= 32 {
                        return (.machO, nil)
                    }
                } else {
                    return (.machO, nil)
                }
            default:
                break
            }
        }

        // Check shebang `#!`
        if data.count >= 2 && data[0] == 0x23 && data[1] == 0x21 {
            let shebangData = data.dropFirst(2)
            let firstLineData = shebangData.prefix { $0 != 0x0A && $0 != 0x0D }
            if let line = String(data: firstLineData, encoding: .utf8) {
                return (.script, parseShebangInterpreter(line))
            }
            return (.script, nil)
        }

        // Text-only script without shebang (no NUL bytes, valid UTF-8)
        if !data.contains(0x00), String(data: data, encoding: .utf8) != nil {
            let extHint = interpreterHint(forExtension: fileExtension)
            return (.script, extHint)
        }

        return (.unavailable, nil)
    }

    private static func parseShebangInterpreter(_ line: String) -> String? {
        let tokens = line
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
        guard let first = tokens.first, !first.isEmpty else { return nil }

        let firstName = URL(fileURLWithPath: first).lastPathComponent
        if firstName == "env" {
            for token in tokens.dropFirst() {
                if token.hasPrefix("-") { continue }
                if token.contains("=") { continue }
                let resolved = URL(fileURLWithPath: token).lastPathComponent
                return resolved.isEmpty ? nil : resolved
            }
            return "env"
        }
        return firstName
    }

    private static func interpreterHint(forExtension ext: String) -> String? {
        switch ext.lowercased() {
        case "sh", "bash", "zsh": return ext.lowercased()
        case "py": return "python"
        case "js", "mjs", "cjs": return "node"
        case "ts": return "typescript"
        case "rb": return "ruby"
        case "pl": return "perl"
        default: return nil
        }
    }

    // MARK: - Asynchronous Bounded Read-Only Inspection

    /// Inspects a target executable or `.app` bundle strictly read-only with bounded timeouts.
    /// Returns `nil` for Generic Local Proxy or unresolved/missing targets.
    static func inspect(
        targetKind: AppTargetKind,
        inspection: TargetInspectionResult?,
        timeout: Duration = defaultTimeout
    ) async -> BinarySurfaceReport? {
        guard targetKind != .genericProxy else { return nil }
        guard let inspection, inspection.exists, let resolvedPath = inspection.resolvedPath else {
            return nil
        }
        return await inspect(
            targetPath: resolvedPath,
            displayName: inspection.displayName,
            timeout: timeout
        )
    }

    /// Inspects a local `.app` bundle or CLI executable strictly read-only (`otool -L`, `nm -u`, `codesign -d --entitlements :-`).
    static func inspect(
        targetPath: String,
        displayName: String? = nil,
        timeout: Duration = defaultTimeout
    ) async -> BinarySurfaceReport {
        let resolved = resolveExecutableTarget(forTargetPath: targetPath)
        let effectiveName = (displayName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
            ? displayName!.trimmingCharacters(in: .whitespacesAndNewlines)
            : resolved.displayName
        let esloggerCmd = esloggerCommand(forExecutablePath: resolved.targetPath)

        guard let execPath = resolved.executablePath else {
            return BinarySurfaceReport(
                targetPath: resolved.targetPath,
                executablePath: nil,
                targetDisplayName: effectiveName,
                kind: .unavailable,
                interpreterHint: nil,
                linkedFrameworks: [],
                highSignalImports: [],
                notableEntitlements: [],
                esloggerCommand: esloggerCmd,
                note: "Could not resolve a Mach-O executable from \(resolved.targetPath)."
            )
        }

        let classification = classifyExecutableFile(atPath: execPath)
        switch classification.kind {
        case .script:
            let interpreterLabel = classification.interpreterHint.map { " (\($0))" } ?? ""
            return BinarySurfaceReport(
                targetPath: resolved.targetPath,
                executablePath: execPath,
                targetDisplayName: effectiveName,
                kind: .script,
                interpreterHint: classification.interpreterHint,
                linkedFrameworks: [],
                highSignalImports: [],
                notableEntitlements: [],
                esloggerCommand: esloggerCmd,
                note: "Detected interpreted script\(interpreterLabel) rather than a native Mach-O binary. Static otool/nm import scanning does not apply; use eslogger for live OS events or inspect native .node/.dylib addons directly."
            )

        case .unavailable:
            return BinarySurfaceReport(
                targetPath: resolved.targetPath,
                executablePath: execPath,
                targetDisplayName: effectiveName,
                kind: .unavailable,
                interpreterHint: nil,
                linkedFrameworks: [],
                highSignalImports: [],
                notableEntitlements: [],
                esloggerCommand: esloggerCmd,
                note: "Target file is not a readable Mach-O executable."
            )

        case .machO:
            async let otoolResult = runReadOnlyTool(
                executablePath: "/usr/bin/otool",
                arguments: ["-L", execPath],
                timeout: timeout
            )
            async let nmResult = runReadOnlyTool(
                executablePath: "/usr/bin/nm",
                arguments: ["-u", execPath],
                timeout: timeout
            )
            async let codesignResult = runReadOnlyTool(
                executablePath: "/usr/bin/codesign",
                arguments: ["-d", "--entitlements", ":-", resolved.codesignTargetPath],
                timeout: timeout
            )

            let (otoolOut, nmOut, codesignOut) = await (otoolResult, nmResult, codesignResult)

            let frameworks = otoolOut.output.map(parseOtoolOutput) ?? []
            let imports = nmOut.output.map(parseNmOutput) ?? []
            let entitlements = codesignOut.output.map(parseEntitlementsPlist) ?? []

            let timedOutTools = [
                otoolOut.timedOut ? "otool" : nil,
                nmOut.timedOut ? "nm" : nil,
                codesignOut.timedOut ? "codesign" : nil
            ].compactMap { $0 }

            let note: String?
            if !timedOutTools.isEmpty {
                note = "Partial scan — \(timedOutTools.joined(separator: ", ")) exceeded the read-only timeout."
            } else {
                note = nil
            }

            return BinarySurfaceReport(
                targetPath: resolved.targetPath,
                executablePath: execPath,
                targetDisplayName: effectiveName,
                kind: .machO,
                interpreterHint: nil,
                linkedFrameworks: frameworks,
                highSignalImports: imports,
                notableEntitlements: entitlements,
                esloggerCommand: esloggerCmd,
                note: note
            )
        }
    }

    // MARK: - Bounded Subprocess Runner

    private struct ToolExecutionResult: Sendable {
        let output: String?
        let timedOut: Bool
    }

    private static func runReadOnlyTool(
        executablePath: String,
        arguments: [String],
        timeout: Duration
    ) async -> ToolExecutionResult {
        guard FileManager.default.isExecutableFile(atPath: executablePath) else {
            return ToolExecutionResult(output: nil, timedOut: false)
        }

        let timeoutSeconds = max(0.25, Double(timeout.components.seconds) + Double(timeout.components.attoseconds) / 1e18)

        return await Task.detached(priority: .utility) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executablePath)
            process.arguments = arguments
            process.standardInput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice

            let stdoutPipe = Pipe()
            process.standardOutput = stdoutPipe

            do {
                try process.run()
            } catch {
                try? stdoutPipe.fileHandleForReading.close()
                return ToolExecutionResult(output: nil, timedOut: false)
            }

            let timeoutFlag = OSAllocatedUnfairLock(initialState: false)

            let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
            timer.schedule(deadline: .now() + timeoutSeconds)
            timer.setEventHandler {
                timeoutFlag.withLock { $0 = true }
                if process.isRunning {
                    process.terminate()
                }
            }
            timer.resume()

            // Read stdout incrementally with a hard byte cap to avoid pipe deadlocks or OOM on huge binaries.
            let reader = stdoutPipe.fileHandleForReading
            var collected = Data()
            var reachedCap = false
            while true {
                let chunk: Data
                do {
                    guard let next = try reader.read(upToCount: 65_536), !next.isEmpty else {
                        break
                    }
                    chunk = next
                } catch {
                    break
                }
                if collected.count < maxToolOutputBytes {
                    let remaining = maxToolOutputBytes - collected.count
                    if chunk.count <= remaining {
                        collected.append(chunk)
                    } else {
                        collected.append(chunk.prefix(remaining))
                        reachedCap = true
                    }
                } else {
                    reachedCap = true
                }
                if reachedCap && process.isRunning {
                    process.terminate()
                    break
                }
            }
            try? reader.close()

            process.waitUntilExit()
            timer.cancel()

            let timedOut = timeoutFlag.withLock { $0 }

            let output = String(data: collected, encoding: .utf8)
                ?? String(decoding: collected, as: UTF8.self)
            return ToolExecutionResult(
                output: output.isEmpty ? nil : output,
                timedOut: timedOut
            )
        }.value
    }
}
