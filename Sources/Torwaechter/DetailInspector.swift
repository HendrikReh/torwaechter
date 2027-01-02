import AppKit
import SwiftUI

// MARK: - 78-Field Sift Baseline & Field Extraction

enum SiftBaseline {
    static let keys: [String] = [
        "S", "ab", "bk", "bn", "cd", "ce", "cf", "cs", "d", "db",
        "fa", "fad", "fc", "fcd", "fce", "fcg", "fdm", "ffc", "fhc", "fhdr",
        "fin", "fl", "fls", "fm", "fmf", "fp", "fpdf", "fph", "frm", "fsh",
        "fss", "fsw", "ft", "fte", "ftp", "fts", "fvch", "fvf", "h", "hc",
        "in", "inc", "je", "l", "ls", "mh", "nm", "np", "npe", "oh",
        "ol", "ow", "p", "pf", "pfe", "ph", "pr", "ps", "r", "rf",
        "sh", "sri", "ss", "sw", "t", "tb", "tl", "to", "tp", "tr",
        "ts", "u", "ua", "uu", "v", "vd", "wd", "z"
    ]

    static let keySet: Set<String> = Set(keys)
}

enum FieldCaptureStatus: String, Sendable, CaseIterable, Identifiable {
    case retained = "Retained"
    case redacted = "Redacted credential"
    case withheld = "Withheld by profile"

    var id: String { rawValue }

    var color: Color {
        switch self {
        case .retained: .green
        case .redacted: .purple
        case .withheld: .secondary
        }
    }

    var systemImage: String {
        switch self {
        case .retained: "checkmark.circle.fill"
        case .redacted: "lock.shield.fill"
        case .withheld: "eye.slash.fill"
        }
    }
}

enum FieldOrigin: String, Sendable {
    case query = "Query"
    case body = "Body"
    case response = "Resp"
}

struct ExtractedField: Identifiable, Sendable, Equatable, Hashable {
    let id: String
    let keyPath: String
    let value: String
    let status: FieldCaptureStatus
    let origin: FieldOrigin
}

enum BaselineCellState: Sendable, Equatable {
    case retained
    case redacted
    case missing
}

struct BaselineGridItem: Identifiable, Sendable, Equatable {
    let key: String
    let state: BaselineCellState
    let value: String?

    var id: String { key }
}

struct FingerprintingGridSummary: Sendable, Equatable {
    let inference: String
    let matchedCount: Int
    let totalBaseline: Int
    let missingFields: [String]
    let additionalFields: [String]
    let cells: [BaselineGridItem]
}

struct SensitiveTrackerContextField: Identifiable, Sendable, Equatable {
    let key: String
    let label: String
    let detail: String
    let value: String?
    let status: FieldCaptureStatus

    var id: String { key }
}

enum CNAMELookupState: Sendable, Equatable {
    case idle
    case resolving
    case resolved(CNAMELookupResult)
    case unavailable(String)
}

struct CNAMELookupResult: Sendable, Equatable {
    let queriedHost: String
    let cnameChain: [String]
    let resolvedAddresses: [String]
    let queriedDomain: String
    let targetDomain: String?

    var isThirdPartyCloaking: Bool {
        guard let targetDomain, !cnameChain.isEmpty else { return false }
        return targetDomain != queriedDomain
    }
}

enum CNAMEResolver {
    private static let multiLabelSuffixes: Set<String> = [
        "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au",
        "co.jp", "ne.jp", "or.jp", "go.jp",
        "com.br", "com.cn", "co.nz", "co.in", "com.sg", "co.kr", "com.hk", "com.tw"
    ]

    /// Extracts and validates a DNS hostname (no port, no IP literal, no flags/metacharacters).
    static func normalizedHostname(from rawHost: String) -> String? {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else { return nil }
        if host.hasPrefix("[") {
            return nil // IPv6 literal
        }
        if let colon = host.firstIndex(of: ":") {
            host = String(host[..<colon])
        }
        while host.hasSuffix(".") {
            host.removeLast()
        }
        host = host.lowercased()
        guard !host.isEmpty, host.count <= 253, !host.hasPrefix("-") else { return nil }

        // Reject IPv4 literals and single-label loopback/local names.
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return nil }
        if labels.count == 4 && labels.allSatisfy({ Int($0) != nil }) {
            return nil
        }

        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-")
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return nil }
            guard !label.hasPrefix("-"), !label.hasSuffix("-") else { return nil }
            guard label.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        }
        return host
    }

    static func registrableDomain(for host: String) -> String {
        let labels = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .split(separator: ".")
            .map(String.init)
        guard labels.count >= 2 else { return host.lowercased() }
        let lastTwo = "\(labels[labels.count - 2]).\(labels[labels.count - 1])"
        if labels.count >= 3 && multiLabelSuffixes.contains(lastTwo) {
            return "\(labels[labels.count - 3]).\(lastTwo)"
        }
        return lastTwo
    }

    static func parseDigAnswer(_ output: String, queriedHost: String) -> CNAMELookupResult {
        var chain: [String] = []
        var addresses: [String] = []

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix(";") { continue }
            let parts = trimmed.split(whereSeparator: \.isWhitespace).map(String.init)
            // Expected answer format: NAME TTL CLASS TYPE RDATA
            guard parts.count >= 5 else { continue }
            let recordType = parts[3].uppercased()
            let rdata = parts[4].trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            if recordType == "CNAME", !rdata.isEmpty {
                if !chain.contains(rdata) {
                    chain.append(rdata)
                }
            } else if (recordType == "A" || recordType == "AAAA"), !rdata.isEmpty {
                if !addresses.contains(rdata) {
                    addresses.append(rdata)
                }
            }
        }

        let queriedDomain = registrableDomain(for: queriedHost)
        let targetDomain = chain.last.map { registrableDomain(for: $0) }
        return CNAMELookupResult(
            queriedHost: queriedHost,
            cnameChain: chain,
            resolvedAddresses: addresses,
            queriedDomain: queriedDomain,
            targetDomain: targetDomain
        )
    }

    private static func runDig(host: String, recordType: String) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/dig")
        process.arguments = ["+noall", "+answer", "+time=3", "+tries=1", "--", host, recordType]
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        try process.run()
        process.waitUntilExit()
        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        if process.terminationStatus != 0 {
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let errText = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw NSError(
                domain: "Torwaechter.CNAMEResolver",
                code: Int(process.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: errText.isEmpty ? "DNS query failed (exit \(process.terminationStatus))." : errText]
            )
        }
        return String(decoding: data, as: UTF8.self)
    }

    static func lookup(rawHost: String) async -> CNAMELookupState {
        guard let cleanHost = normalizedHostname(from: rawHost) else {
            return .unavailable("CNAME lookup applies to domain hostnames (not IP literals or loopback hosts).")
        }
        return await Task.detached(priority: .userInitiated) {
            do {
                let answerA = try runDig(host: cleanHost, recordType: "A")
                var result = parseDigAnswer(answerA, queriedHost: cleanHost)
                if result.cnameChain.isEmpty {
                    let answerCNAME = try runDig(host: cleanHost, recordType: "CNAME")
                    let cnameOnly = parseDigAnswer(answerCNAME, queriedHost: cleanHost)
                    if !cnameOnly.cnameChain.isEmpty {
                        result = CNAMELookupResult(
                            queriedHost: cleanHost,
                            cnameChain: cnameOnly.cnameChain,
                            resolvedAddresses: result.resolvedAddresses,
                            queriedDomain: result.queriedDomain,
                            targetDomain: cnameOnly.targetDomain
                        )
                    }
                }
                return .resolved(result)
            } catch {
                return .unavailable(error.localizedDescription)
            }
        }.value
    }
}

struct LLMTurnPreview: Identifiable, Sendable, Equatable {
    let id: Int
    let role: String
    let text: String
    let toolCalls: [String]
    let hasToolResult: Bool

    init(
        id: Int,
        role: String,
        text: String,
        toolCalls: [String] = [],
        hasToolResult: Bool = false
    ) {
        self.id = id
        self.role = role
        self.text = text
        self.toolCalls = toolCalls
        self.hasToolResult = hasToolResult
    }
}

struct LLMExchangeSummary: Sendable, Equatable {
    let format: String
    let model: String?
    let stopReason: String?
    let inputTokens: Int?
    let outputTokens: Int?
    let cacheReadTokens: Int?
    let cacheCreationTokens: Int?
    let messageCount: Int?
    let systemChars: Int?
    let declaredTools: [String]
    let toolsUsed: [String]
    let eventCount: Int?
    let assistantPreview: String?
    let systemPromptPreview: String?
    let turnPreviews: [LLMTurnPreview]

    init(
        format: String,
        model: String?,
        stopReason: String?,
        inputTokens: Int?,
        outputTokens: Int?,
        cacheReadTokens: Int?,
        cacheCreationTokens: Int?,
        messageCount: Int?,
        systemChars: Int?,
        declaredTools: [String],
        toolsUsed: [String],
        eventCount: Int?,
        assistantPreview: String?,
        systemPromptPreview: String? = nil,
        turnPreviews: [LLMTurnPreview] = []
    ) {
        self.format = format
        self.model = model
        self.stopReason = stopReason
        self.inputTokens = inputTokens
        self.outputTokens = outputTokens
        self.cacheReadTokens = cacheReadTokens
        self.cacheCreationTokens = cacheCreationTokens
        self.messageCount = messageCount
        self.systemChars = systemChars
        self.declaredTools = declaredTools
        self.toolsUsed = toolsUsed
        self.eventCount = eventCount
        self.assistantPreview = assistantPreview
        self.systemPromptPreview = systemPromptPreview
        self.turnPreviews = turnPreviews
    }

    var hasUsage: Bool {
        inputTokens != nil || outputTokens != nil || cacheReadTokens != nil || cacheCreationTokens != nil
    }
}

enum DetailFieldExtractor {
    private static func intValue(_ value: JSONValue?) -> Int? {
        guard case .number(let n) = value else { return nil }
        return Int(n)
    }

    private static func stringValue(_ value: JSONValue?) -> String? {
        guard case .string(let s) = value, !s.isEmpty else { return nil }
        return s
    }

    private static func extractTurnPreview(_ value: JSONValue, index: Int) -> LLMTurnPreview {
        guard case .object(let obj) = value else {
            return LLMTurnPreview(id: index, role: "unknown", text: String(value.scalarString.prefix(500)))
        }
        let role = stringValue(obj["role"]) ?? "unknown"
        var textParts: [String] = []
        var toolCalls: [String] = []
        var hasToolResult = false

        switch obj["content"] {
        case .string(let s):
            if !s.isEmpty { textParts.append(s) }
        case .array(let blocks):
            for block in blocks {
                if case .object(let b) = block {
                    let bType = stringValue(b["type"]) ?? ""
                    if let text = stringValue(b["text"]) {
                        textParts.append(text)
                    } else if bType == "tool_use", let name = stringValue(b["name"]) {
                        if !toolCalls.contains(name) { toolCalls.append(name) }
                        if case .object(let input) = b["input"], !input.isEmpty {
                            let summary = input.keys.sorted().prefix(3).compactMap { key -> String? in
                                guard let val = input[key] else { return nil }
                                return "\(key)=\(String(val.scalarString.prefix(48)))"
                            }.joined(separator: ", ")
                            textParts.append("[\(name)(\(summary))]")
                        } else {
                            textParts.append("[tool_use: \(name)]")
                        }
                    } else if bType == "tool_result" {
                        hasToolResult = true
                        if let contentStr = stringValue(b["content"]) {
                            textParts.append("[tool_result] \(contentStr)")
                        } else if case .array(let nested) = b["content"] {
                            let inner = nested.compactMap { item -> String? in
                                if case .object(let itemObj) = item { return stringValue(itemObj["text"]) }
                                return nil
                            }.joined(separator: " ")
                            textParts.append(inner.isEmpty ? "[tool_result]" : "[tool_result] \(inner)")
                        } else {
                            textParts.append("[tool_result]")
                        }
                    } else if !bType.isEmpty {
                        textParts.append("[\(bType)]")
                    }
                }
            }
        default:
            if let scalar = obj["content"]?.scalarString, !scalar.isEmpty {
                textParts.append(scalar)
            }
        }

        // Handle OpenAI-style `tool_calls` array on assistant messages
        if case .array(let calls) = obj["tool_calls"] {
            for call in calls {
                if case .object(let callObj) = call,
                   case .object(let fn) = callObj["function"],
                   let name = stringValue(fn["name"]) {
                    if !toolCalls.contains(name) { toolCalls.append(name) }
                    textParts.append("[tool_call: \(name)]")
                }
            }
        }

        let joined = textParts.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        let clipped = joined.count > 500 ? String(joined.prefix(500)) + "…" : joined
        return LLMTurnPreview(
            id: index,
            role: role,
            text: clipped,
            toolCalls: toolCalls,
            hasToolResult: hasToolResult
        )
    }

    static func llmSummary(for row: Row) -> LLMExchangeSummary? {
        var format = ""
        var modelName: String?
        var stopReason: String?
        var inputTokens: Int?
        var outputTokens: Int?
        var cacheReadTokens: Int?
        var cacheCreationTokens: Int?
        var messageCount: Int?
        var systemChars: Int?
        var declaredTools: [String] = []
        var toolsUsed: [String] = []
        var eventCount: Int?
        var assistantPreview: String?
        var systemPromptPreview: String?
        var turnPreviews: [LLMTurnPreview] = []

        if case .object(let req) = row.requestBody {
            let looksLikeLLM = req["messages"] != nil && (req["model"] != nil || row.path.contains("/messages") || row.path.contains("/chat/completions"))
            if looksLikeLLM {
                format = row.path.contains("/chat/completions") ? "openai-request" : "anthropic-messages"
                modelName = stringValue(req["model"])
                if case .array(let msgs) = req["messages"] {
                    messageCount = msgs.count
                    turnPreviews = msgs.enumerated().map { idx, msg in
                        extractTurnPreview(msg, index: idx)
                    }
                    // OpenAI-style system role inside messages array
                    if systemPromptPreview == nil {
                        let sysMsgs = msgs.compactMap { msg -> String? in
                            guard case .object(let obj) = msg, stringValue(obj["role"]) == "system" else { return nil }
                            return stringValue(obj["content"])
                        }
                        if !sysMsgs.isEmpty {
                            let combined = sysMsgs.joined(separator: "\n\n")
                            systemChars = combined.count
                            systemPromptPreview = combined.count > 1800 ? String(combined.prefix(1800)) + "…" : combined
                        }
                    }
                }
                if let sys = req["system"] {
                    switch sys {
                    case .string(let s):
                        systemChars = s.count
                        if !s.isEmpty {
                            systemPromptPreview = s.count > 1800 ? String(s.prefix(1800)) + "…" : s
                        }
                    case .array(let arr):
                        var pieces: [String] = []
                        var total = 0
                        for item in arr {
                            if case .object(let obj) = item, case .string(let text) = obj["text"] {
                                total += text.count
                                if !text.isEmpty { pieces.append(text) }
                            }
                        }
                        if total > 0 {
                            systemChars = total
                            let combined = pieces.joined(separator: "\n\n")
                            systemPromptPreview = combined.count > 1800 ? String(combined.prefix(1800)) + "…" : combined
                        }
                    default:
                        break
                    }
                }
                if case .array(let tools) = req["tools"] {
                    for tool in tools {
                        if case .object(let obj) = tool {
                            if let name = stringValue(obj["name"]) {
                                declaredTools.append(name)
                            } else if case .object(let fn) = obj["function"], let name = stringValue(fn["name"]) {
                                declaredTools.append(name)
                            }
                        }
                    }
                }
            }
        }

        if case .object(let resp) = row.responseBody {
            let respFormat = stringValue(resp["format"])
            if respFormat == "anthropic-sse" || respFormat == "openai-sse" {
                format = respFormat ?? format
                modelName = stringValue(resp["model"]) ?? modelName
                stopReason = stringValue(resp["stop_reason"]) ?? stopReason
                eventCount = intValue(resp["event_count"])
                if case .object(let usage) = resp["usage"] {
                    inputTokens = intValue(usage["input_tokens"]) ?? intValue(usage["prompt_tokens"]) ?? inputTokens
                    outputTokens = intValue(usage["output_tokens"]) ?? intValue(usage["completion_tokens"]) ?? outputTokens
                    cacheReadTokens = intValue(usage["cache_read_input_tokens"]) ?? cacheReadTokens
                    cacheCreationTokens = intValue(usage["cache_creation_input_tokens"]) ?? cacheCreationTokens
                }
                if case .array(let used) = resp["tools_used"] {
                    toolsUsed = used.compactMap { stringValue($0) }
                }
                if case .array(let blocks) = resp["content_blocks"] {
                    var pieces: [String] = []
                    for block in blocks {
                        if case .object(let obj) = block {
                            if let text = stringValue(obj["text"]) {
                                pieces.append(text)
                            } else if stringValue(obj["type"]) == "tool_use", let name = stringValue(obj["name"]) {
                                pieces.append("[tool_use: \(name)]")
                            }
                        }
                    }
                    if !pieces.isEmpty {
                        assistantPreview = String(pieces.joined(separator: "\n").prefix(600))
                    }
                } else if let text = stringValue(resp["text"]) {
                    assistantPreview = String(text.prefix(600))
                }
            } else if resp["usage"] != nil && (resp["content"] != nil || resp["choices"] != nil) {
                if format.isEmpty { format = "llm-json" }
                modelName = stringValue(resp["model"]) ?? modelName
                stopReason = stringValue(resp["stop_reason"]) ?? stopReason
                if case .object(let usage) = resp["usage"] {
                    inputTokens = intValue(usage["input_tokens"]) ?? intValue(usage["prompt_tokens"]) ?? inputTokens
                    outputTokens = intValue(usage["output_tokens"]) ?? intValue(usage["completion_tokens"]) ?? outputTokens
                    cacheReadTokens = intValue(usage["cache_read_input_tokens"]) ?? cacheReadTokens
                    cacheCreationTokens = intValue(usage["cache_creation_input_tokens"]) ?? cacheCreationTokens
                }
                if case .array(let blocks) = resp["content"] {
                    var pieces: [String] = []
                    for block in blocks {
                        if case .object(let obj) = block {
                            if stringValue(obj["type"]) == "tool_use", let name = stringValue(obj["name"]) {
                                if !toolsUsed.contains(name) { toolsUsed.append(name) }
                                pieces.append("[tool_use: \(name)]")
                            } else if let text = stringValue(obj["text"]) {
                                pieces.append(text)
                            }
                        }
                    }
                    if !pieces.isEmpty {
                        assistantPreview = String(pieces.joined(separator: "\n").prefix(600))
                    }
                }
            }
        }

        guard !format.isEmpty else { return nil }
        return LLMExchangeSummary(
            format: format,
            model: modelName,
            stopReason: stopReason,
            inputTokens: inputTokens,
            outputTokens: outputTokens,
            cacheReadTokens: cacheReadTokens,
            cacheCreationTokens: cacheCreationTokens,
            messageCount: messageCount,
            systemChars: systemChars,
            declaredTools: declaredTools,
            toolsUsed: toolsUsed,
            eventCount: eventCount,
            assistantPreview: assistantPreview,
            systemPromptPreview: systemPromptPreview,
            turnPreviews: turnPreviews
        )
    }

    static func classify(value: String) -> FieldCaptureStatus {
        if value == "[redacted]" { return .redacted }
        if value == "[withheld]" { return .withheld }
        return .retained
    }

    static func extract(from row: Row) -> [ExtractedField] {
        var result: [ExtractedField] = []
        for (idx, pair) in row.query.enumerated() {
            result.append(ExtractedField(
                id: "q-\(idx)-\(pair.key)",
                keyPath: pair.key,
                value: pair.value,
                status: classify(value: pair.value),
                origin: .query
            ))
        }
        if let body = row.requestBody {
            for (idx, flat) in body.flattened().enumerated() {
                result.append(ExtractedField(
                    id: "b-\(idx)-\(flat.keyPath)",
                    keyPath: flat.keyPath,
                    value: flat.value,
                    status: classify(value: flat.value),
                    origin: .body
                ))
            }
        }
        return result
    }

    static func extractResponse(from row: Row) -> [ExtractedField] {
        guard let body = row.responseBody else { return [] }
        return body.flattened().enumerated().map { idx, flat in
            ExtractedField(
                id: "rb-\(idx)-\(flat.keyPath)",
                keyPath: flat.keyPath,
                value: flat.value,
                status: classify(value: flat.value),
                origin: .response
            )
        }
    }

    static func grouped(from row: Row) -> [(status: FieldCaptureStatus, fields: [ExtractedField])] {
        let all = extract(from: row)
        return FieldCaptureStatus.allCases.compactMap { status in
            let items = all.filter { $0.status == status }
            return items.isEmpty ? nil : (status, items)
        }
    }

    static func groupedResponse(from row: Row) -> [(status: FieldCaptureStatus, fields: [ExtractedField])] {
        let all = extractResponse(from: row)
        return FieldCaptureStatus.allCases.compactMap { status in
            let items = all.filter { $0.status == status }
            return items.isEmpty ? nil : (status, items)
        }
    }

    static func prettyPrintedJSON(_ value: JSONValue) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        if let data = try? encoder.encode(value),
           let str = String(data: data, encoding: .utf8) {
            return str
        }
        return value.scalarString
    }

    static func prettyPrintedJSONString(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return raw }
        if !trimmed.contains("\n"),
           let data = trimmed.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data),
           JSONSerialization.isValidJSONObject(obj),
           let formatted = try? JSONSerialization.data(
               withJSONObject: obj,
               options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
           ),
           let str = String(data: formatted, encoding: .utf8) {
            return str
        }
        return raw
    }

    static func sensitiveTrackerContext(for row: Row) -> [SensitiveTrackerContextField] {
        let trackerFindings = row.findings.filter {
            $0.category == "fingerprinting" || $0.category == "telemetry"
        }
        guard !trackerFindings.isEmpty else { return [] }

        let definitions: [(key: String, label: String, detail: String)] = [
            ("t", "Page / Chat Title", "Can expose active conversation, workspace, or document titles."),
            ("u", "Full URL", "Can expose full page or chat URLs, slugs, and resource IDs."),
            ("rf", "HTTP Referrer", "Reveals the previous URL or navigation origin."),
            ("uu", "Persistent User UUID", "Cross-session identifier linking beacons to the same user."),
            ("ui", "User / Account ID", "Account-linked identifier sent alongside tracking signals.")
        ]

        var queryLookup: [String: String] = [:]
        for pair in row.query {
            queryLookup[pair.key] = pair.value
        }

        var flaggedKeys = Set<String>()
        for finding in trackerFindings {
            if let explicit = finding.sensitiveContextFields {
                flaggedKeys.formUnion(explicit)
            }
        }
        // Fallback for older sessions stored before sensitive_context_fields existed.
        for def in definitions where queryLookup[def.key] != nil {
            flaggedKeys.insert(def.key)
        }

        return definitions.compactMap { def in
            guard flaggedKeys.contains(def.key) else { return nil }
            let val = queryLookup[def.key]
            let status: FieldCaptureStatus = val.map { classify(value: $0) } ?? .withheld
            return SensitiveTrackerContextField(
                key: def.key,
                label: def.label,
                detail: def.detail,
                value: val,
                status: status
            )
        }
    }

    static func fingerprintingGrid(for row: Row) -> FingerprintingGridSummary? {
        guard let finding = row.findings.first(where: { $0.category == "fingerprinting" }) else {
            return nil
        }
        var queryLookup: [String: String] = [:]
        for pair in row.query {
            queryLookup[pair.key] = pair.value
        }

        let observedSet: Set<String>
        if let evidenceFields = finding.evidence?.fields, !evidenceFields.isEmpty {
            observedSet = Set(evidenceFields)
        } else {
            observedSet = Set(row.query.map(\.key))
        }

        let missingSet: Set<String>
        if let explicitMissing = finding.missingFields {
            missingSet = Set(explicitMissing)
        } else {
            missingSet = SiftBaseline.keySet.subtracting(observedSet)
        }

        let additional: [String]
        if let explicitAdditional = finding.additionalFields {
            additional = explicitAdditional.sorted()
        } else {
            additional = observedSet.subtracting(SiftBaseline.keySet).sorted()
        }

        var matchedCount = 0
        let cells: [BaselineGridItem] = SiftBaseline.keys.map { key in
            if missingSet.contains(key) {
                return BaselineGridItem(key: key, state: .missing, value: nil)
            }
            matchedCount += 1
            let val = queryLookup[key]
            let state: BaselineCellState = (val == "[redacted]") ? .redacted : .retained
            return BaselineGridItem(key: key, state: state, value: val)
        }

        return FingerprintingGridSummary(
            inference: finding.inference,
            matchedCount: matchedCount,
            totalBaseline: SiftBaseline.keys.count,
            missingFields: missingSet.sorted(),
            additionalFields: additional,
            cells: cells
        )
    }
}

// MARK: - 4-Tab Pro Detail Inspector

enum DetailTab: String, CaseIterable, Sendable, Identifiable {
    case overview = "Overview"
    case headers = "Headers"
    case payload = "JSON"
    case connection = "Trust"

    // Backward-compatibility aliases for existing callers and tests
    static let whatLeft: DetailTab = .overview
    static let rawJSON: DetailTab = .payload

    var id: String { rawValue }

    var systemImage: String {
        switch self {
        case .overview: "shield.lefthalf.filled"
        case .headers: "list.bullet.rectangle"
        case .payload: "curlybraces"
        case .connection: "lock.shield"
        }
    }

    var tooltip: String {
        switch self {
        case .overview: "Overview & Privacy — LLM summary, privacy inferences, 78-field Sift baseline, and grouped fields"
        case .headers: "Headers & Query — searchable request headers, response headers, and URL query parameters"
        case .payload: "JSON & Payload — syntax-highlighted request body, response body, and full exchange record"
        case .connection: "Connection & Trust — app attribution, visibility tier, primary failure evidence, and byte breakdown"
        }
    }
}

enum PayloadSource: String, CaseIterable, Sendable, Identifiable {
    case request = "Request"
    case response = "Response"
    case fullRecord = "Full Record"

    var id: String { rawValue }

    static func defaultSource(for row: Row) -> PayloadSource {
        if row.requestBody != nil { return .request }
        if row.responseBody != nil { return .response }
        return .fullRecord
    }
}

struct DetailInspector: View {
    @ObservedObject var model: Recorder
    @Environment(\.colorScheme) private var colorScheme
    @State private var tab: DetailTab
    @State private var payloadSource: PayloadSource?
    @State private var jsonSearchText: String
    @State private var headerSearchText: String
    @State private var copiedJSON = false

    init(
        model: Recorder,
        initialTab: DetailTab = .overview,
        initialPayloadSource: PayloadSource? = nil,
        initialJSONSearch: String = "",
        initialHeaderSearch: String = ""
    ) {
        self.model = model
        self._tab = State(initialValue: initialTab)
        self._payloadSource = State(initialValue: initialPayloadSource)
        self._jsonSearchText = State(initialValue: initialJSONSearch)
        self._headerSearchText = State(initialValue: initialHeaderSearch)
    }

    var body: some View {
        Group {
            if let item = model.current {
                VStack(spacing: 0) {
                    // Pinned Pro Exchange Header & 4-Tab Bar
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(alignment: .center, spacing: 6) {
                            ProMethodPill(method: item.method)
                            Text(item.host)
                                .font(.system(size: 13, weight: .semibold))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer(minLength: 4)
                            ProStatusBadge(status: item.status, tier: item.visibilityTier)
                            ProLatencyBadge(ms: item.duration)
                        }

                        HStack(alignment: .center, spacing: 6) {
                            if !item.path.isEmpty {
                                Text(item.path)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)
                            } else {
                                Text(item.protocolName.isEmpty ? "CONNECT tunnel" : item.protocolName)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 4)
                            VisibilityTierBadge(tier: item.visibilityTier)
                        }

                        InspectorTabStrip(selection: $tab, row: item)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(TorwaechterTheme.elevatedBackground(for: colorScheme))

                    Rectangle()
                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                        .frame(height: 1)

                    switch tab {
                    case .overview:
                        OverviewTabView(row: item, onViewFailureEvidence: { tab = .connection })
                    case .headers:
                        HeadersTabView(row: item, searchText: $headerSearchText)
                    case .payload:
                        PayloadJSONTabView(
                            row: item,
                            selectedSource: $payloadSource,
                            searchText: $jsonSearchText,
                            copied: $copiedJSON
                        )
                    case .connection:
                        ConnectionTrustTabView(row: item)
                    }
                }
                .background(TorwaechterTheme.canvasBackground(for: colorScheme))
            } else {
                ContentUnavailableView(
                    "Select an exchange",
                    systemImage: "sidebar.right",
                    description: Text("Click a host, timeline marker, or exchange row to inspect what left your Mac.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(TorwaechterTheme.canvasBackground(for: colorScheme))
            }
        }
        .onChange(of: model.selected) { _, _ in
            copiedJSON = false
            payloadSource = nil
        }
    }
}

private struct InspectorTabStrip: View {
    @Environment(\.colorScheme) private var colorScheme
    @Binding var selection: DetailTab
    let row: Row

    private func badgeCount(for tab: DetailTab) -> Int? {
        switch tab {
        case .overview:
            return row.findings.isEmpty ? nil : row.findings.count
        case .headers:
            let total = row.requestHeaders.count + row.responseHeaders.count + row.query.count
            return total > 0 ? total : nil
        case .payload:
            return nil
        case .connection:
            return (row.tlsFailure != nil || row.tunnelFailure != nil) ? 1 : nil
        }
    }

    var body: some View {
        let containerShape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        HStack(spacing: 3) {
            ForEach(DetailTab.allCases) { item in
                let isSelected = (selection == item)
                let count = badgeCount(for: item)
                let isErrorBadge = (item == .connection && count != nil)
                Button {
                    selection = item
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: item.systemImage)
                            .font(.system(size: 10, weight: .semibold))
                        Text(item.rawValue)
                            .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                            .lineLimit(1)
                        if let count {
                            Text("\(count)")
                                .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(
                                    isErrorBadge
                                        ? TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
                                        : (isSelected ? Color.accentColor : Color.secondary)
                                )
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .background(
                                    (isErrorBadge
                                        ? TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
                                        : (isSelected ? Color.accentColor : Color.secondary)
                                    ).opacity(colorScheme == .dark ? 0.20 : 0.12),
                                    in: Capsule()
                                )
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 5)
                    .padding(.horizontal, 5)
                    .foregroundStyle(isSelected ? .primary : .secondary)
                    .background(
                        isSelected ? TorwaechterTheme.cardBackground(for: colorScheme) : Color.clear,
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(
                                isSelected ? TorwaechterTheme.hairline(for: colorScheme) : Color.clear,
                                lineWidth: 1
                            )
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(item.tooltip)
            }
        }
        .padding(3)
        .background(TorwaechterTheme.subtleTint(for: colorScheme), in: containerShape)
        .overlay(
            containerShape.strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
        )
    }
}

// MARK: - Tab 1: Overview & Privacy

private struct OverviewTabView: View {
    @Environment(\.colorScheme) private var colorScheme
    let row: Row
    let onViewFailureEvidence: () -> Void

    private var groups: [(status: FieldCaptureStatus, fields: [ExtractedField])] {
        DetailFieldExtractor.grouped(from: row)
    }

    private var responseGroups: [(status: FieldCaptureStatus, fields: [ExtractedField])] {
        DetailFieldExtractor.groupedResponse(from: row)
    }

    private var fingerprintGrid: FingerprintingGridSummary? {
        DetailFieldExtractor.fingerprintingGrid(for: row)
    }

    private var sensitiveTrackerContext: [SensitiveTrackerContextField] {
        DetailFieldExtractor.sensitiveTrackerContext(for: row)
    }

    private var llmSummary: LLMExchangeSummary? {
        DetailFieldExtractor.llmSummary(for: row)
    }

    private var isFailureTier: Bool {
        row.visibilityTier == .tlsFailed || row.visibilityTier == .tunnelError
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if isFailureTier {
                    FailureHighlightCard(row: row, onViewFailureEvidence: onViewFailureEvidence)
                }

                if let llm = llmSummary {
                    LLMSummaryCard(summary: llm)
                }

                if !row.findings.isEmpty {
                    ProCard(padding: 12) {
                        VStack(alignment: .leading, spacing: 8) {
                            ProSectionHeader(
                                title: "Privacy Inferences",
                                systemImage: "exclamationmark.shield.fill",
                                count: row.findings.count,
                                tint: TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                            )

                            Rectangle()
                                .fill(TorwaechterTheme.hairline(for: colorScheme))
                                .frame(height: 1)

                            VStack(alignment: .leading, spacing: 8) {
                                ForEach(row.findings) { finding in
                                    HStack(alignment: .top, spacing: 8) {
                                        CategoryBadge(category: finding.category)
                                        VStack(alignment: .leading, spacing: 4) {
                                            Text(finding.inference)
                                                .font(.callout.weight(.medium))
                                            HStack(spacing: 5) {
                                                let sevColor = TorwaechterTheme.privacySeverityColor(finding.confidence, scheme: colorScheme)
                                                Text(finding.confidence.uppercased())
                                                    .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                                                    .foregroundStyle(sevColor)
                                                    .padding(.horizontal, 5)
                                                    .padding(.vertical, 1.5)
                                                    .background(TorwaechterTheme.badgeFill(sevColor, scheme: colorScheme), in: Capsule())
                                                Text("rule match confidence")
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                            }
                                            .help("Rule match strength (high/medium/low/route-only) based on host, path, and observed field evidence.")

                                            if let evidence = finding.evidence,
                                               evidence.entropyBits != nil || evidence.opaqueBlobBytes != nil {
                                                let pillAccent = TorwaechterTheme.categoryColor(finding.category, scheme: colorScheme)
                                                FlowChipLayout(spacing: 6) {
                                                    if let entropy = evidence.entropyBits {
                                                        HStack(spacing: 4) {
                                                            Image(systemName: "waveform.path.ecg")
                                                                .font(.system(size: 9, weight: .semibold))
                                                            Text(String(format: "Entropy: %.2f bits/B", entropy))
                                                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                                                .monospacedDigit()
                                                        }
                                                        .foregroundStyle(pillAccent)
                                                        .padding(.horizontal, 7)
                                                        .padding(.vertical, 2.5)
                                                        .background(TorwaechterTheme.badgeFill(pillAccent, scheme: colorScheme), in: Capsule())
                                                        .overlay(
                                                            Capsule().strokeBorder(TorwaechterTheme.badgeStroke(pillAccent, scheme: colorScheme), lineWidth: 0.75)
                                                        )
                                                        .help("Shannon entropy in bits per byte (max 8.0). High values indicate encrypted, compressed, or obfuscated payloads.")
                                                    }
                                                    if let blobBytes = evidence.opaqueBlobBytes {
                                                        HStack(spacing: 4) {
                                                            Image(systemName: "lock.doc.fill")
                                                                .font(.system(size: 9, weight: .semibold))
                                                            Text("Opaque blob: \(ByteFormatter.format(blobBytes))")
                                                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                                                .monospacedDigit()
                                                        }
                                                        .foregroundStyle(pillAccent)
                                                        .padding(.horizontal, 7)
                                                        .padding(.vertical, 2.5)
                                                        .background(TorwaechterTheme.badgeFill(pillAccent, scheme: colorScheme), in: Capsule())
                                                        .overlay(
                                                            Capsule().strokeBorder(TorwaechterTheme.badgeStroke(pillAccent, scheme: colorScheme), lineWidth: 0.75)
                                                        )
                                                        .help("Size of the high-entropy or unparseable binary/encoded payload segment observed in this exchange.")
                                                    }
                                                }
                                                .padding(.top, 1)
                                            }

                                            if finding.category == "opaque-payload" {
                                                Text(TrafficCategory.explanation(for: "opaque-payload"))
                                                    .font(.caption2)
                                                    .foregroundStyle(.secondary)
                                                    .fixedSize(horizontal: false, vertical: true)
                                            }
                                        }
                                        Spacer(minLength: 0)
                                    }
                                    if finding.id != row.findings.last?.id {
                                        Rectangle()
                                            .fill(TorwaechterTheme.hairline(for: colorScheme))
                                            .frame(height: 1)
                                            .opacity(0.6)
                                    }
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if !sensitiveTrackerContext.isEmpty {
                    SensitiveTrackerContextCard(items: sensitiveTrackerContext)
                }

                if let grid = fingerprintGrid {
                    FingerprintingBaselineCard(summary: grid)
                }

                if groups.isEmpty && responseGroups.isEmpty {
                    if !isFailureTier {
                        ProCard(padding: 12) {
                            VStack(alignment: .leading, spacing: 6) {
                                Label(
                                    row.visibilityTier == .opaqueTunnel
                                        ? "Opaque encrypted tunnel — no payload fields visible"
                                        : "No outbound query or JSON body fields captured",
                                    systemImage: row.visibilityTier == .opaqueTunnel ? "lock.fill" : "doc.text"
                                )
                                .font(.callout.weight(.medium))

                                if row.visibilityTier == .opaqueTunnel {
                                    Text("Only host, timing, and directional byte counts are recorded for encrypted tunnels. Add this host under Inspect HTTPS hosts in Record Setup to opt it into inspection.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else if !row.requestState.isEmpty {
                                    Text("Request body state: \(row.requestState) (\(ByteFormatter.format(row.requestBytes)))")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                } else {
                    if !groups.isEmpty {
                        HStack(spacing: 6) {
                            ProSectionHeader(title: "Captured Request Fields", systemImage: "arrow.up.right")
                            HelpPopoverButton(
                                title: "Field Capture States",
                                message: "All listed fields were sent by the app. Retained values were saved as observed. Redacted credential values were detected as secrets (tokens, keys, auth) and scrubbed before saving. Withheld by profile values were intentionally omitted from storage by your active privacy profile (e.g. metadata or audit)."
                            )
                        }

                        ForEach(groups, id: \.status) { group in
                            FieldGroupCard(status: group.status, fields: group.fields)
                        }
                    }

                    if !responseGroups.isEmpty {
                        ProSectionHeader(title: "Captured Response Fields", systemImage: "arrow.down.left")
                        ForEach(responseGroups, id: \.status) { group in
                            FieldGroupCard(status: group.status, fields: group.fields)
                        }
                    }
                }
            }
            .padding(12)
        }
    }
}

private struct LLMSummaryCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let summary: LLMExchangeSummary
    @State private var showSystemPrompt = false
    @State private var showConversationTurns = false
    @State private var copiedSystem = false

    private var accentColor: Color {
        TorwaechterTheme.categoryColor("api", scheme: colorScheme)
    }

    var body: some View {
        ProCard(tint: accentColor, padding: 12) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: "sparkles")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(accentColor)
                    Text("LLM SUMMARY")
                        .font(.system(size: 11, weight: .semibold))
                        .tracking(0.5)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if let model = summary.model {
                        Text(model)
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(accentColor)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2.5)
                            .background(TorwaechterTheme.badgeFill(accentColor, scheme: colorScheme), in: Capsule())
                            .overlay(
                                Capsule().strokeBorder(TorwaechterTheme.badgeStroke(accentColor, scheme: colorScheme), lineWidth: 0.75)
                            )
                            .lineLimit(1)
                            .fixedSize()
                    }
                    if let stop = summary.stopReason {
                        let stopTint = stop == "tool_use"
                            ? TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                            : Color.secondary
                        Text(stop)
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(stopTint)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2.5)
                            .background(TorwaechterTheme.badgeFill(stopTint, scheme: colorScheme), in: Capsule())
                            .fixedSize()
                    }
                }

                if summary.hasUsage {
                    FlowChipLayout(spacing: 6) {
                        if let input = summary.inputTokens {
                            TokenPill(
                                label: "in",
                                count: input,
                                color: TorwaechterTheme.methodColor("GET", scheme: colorScheme)
                            )
                        }
                        if let output = summary.outputTokens {
                            TokenPill(
                                label: "out",
                                count: output,
                                color: TorwaechterTheme.methodColor("POST", scheme: colorScheme)
                            )
                        }
                        if let cacheRead = summary.cacheReadTokens, cacheRead > 0 {
                            TokenPill(
                                label: "cache read",
                                count: cacheRead,
                                color: TorwaechterTheme.categoryColor("telemetry", scheme: colorScheme)
                            )
                        }
                        if let cacheWrite = summary.cacheCreationTokens, cacheWrite > 0 {
                            TokenPill(
                                label: "cache write",
                                count: cacheWrite,
                                color: TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                            )
                        }
                    }
                }

                FlowChipLayout(spacing: 10) {
                    if let msgs = summary.messageCount {
                        Label("\(msgs) turn\(msgs == 1 ? "" : "s")", systemImage: "bubble.left.and.bubble.right")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let sys = summary.systemChars {
                        Label("System: \(sys) chars", systemImage: "doc.plaintext")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    if !summary.declaredTools.isEmpty {
                        Label("\(summary.declaredTools.count) declared tool\(summary.declaredTools.count == 1 ? "" : "s")", systemImage: "wrench.and.screwdriver")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let events = summary.eventCount {
                        Label("\(events) SSE events", systemImage: "waveform.path")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }

                if !summary.toolsUsed.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("TOOLS INVOKED")
                            .font(.system(size: 9.5, weight: .semibold))
                            .tracking(0.45)
                            .foregroundStyle(.secondary)
                        FlowChipLayout(spacing: 5) {
                            let toolAccent = TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                            ForEach(summary.toolsUsed, id: \.self) { tool in
                                HStack(spacing: 3) {
                                    Image(systemName: "bolt.fill")
                                        .font(.system(size: 8.5))
                                    Text(tool)
                                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                }
                                .foregroundStyle(toolAccent)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2.5)
                                .background(TorwaechterTheme.badgeFill(toolAccent, scheme: colorScheme), in: Capsule())
                                .overlay(
                                    Capsule().strokeBorder(TorwaechterTheme.badgeStroke(toolAccent, scheme: colorScheme), lineWidth: 0.75)
                                )
                            }
                        }
                    }
                }

                if !summary.declaredTools.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("DECLARED TOOLS")
                            .font(.system(size: 9.5, weight: .semibold))
                            .tracking(0.45)
                            .foregroundStyle(.secondary)
                        FlowChipLayout(spacing: 5) {
                            ForEach(summary.declaredTools.prefix(12), id: \.self) { tool in
                                let wasUsed = summary.toolsUsed.contains(tool)
                                let chipColor = wasUsed
                                    ? TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                                    : TorwaechterTheme.categoryColor("sdk", scheme: colorScheme)
                                Text(tool)
                                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                                    .foregroundStyle(chipColor)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(TorwaechterTheme.badgeFill(chipColor, scheme: colorScheme), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                            }
                            if summary.declaredTools.count > 12 {
                                Text("+\(summary.declaredTools.count - 12) more")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if let sysPreview = summary.systemPromptPreview, !sysPreview.isEmpty {
                    Rectangle()
                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                        .frame(height: 1)

                    DisclosureGroup(isExpanded: $showSystemPrompt) {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("\(summary.systemChars ?? sysPreview.count) characters")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button {
                                    ScopedLauncher.copyToPasteboard(sysPreview)
                                    copiedSystem = true
                                } label: {
                                    Label(copiedSystem ? "Copied" : "Copy", systemImage: copiedSystem ? "checkmark" : "doc.on.doc")
                                        .font(.caption2)
                                }
                                .buttonStyle(.borderless)
                            }
                            Text(sysPreview)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                                .background(
                                    TorwaechterTheme.consoleBackground(for: colorScheme),
                                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                                )
                        }
                        .padding(.top, 6)
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "doc.plaintext")
                                .font(.caption)
                                .foregroundStyle(accentColor)
                            Text("System Prompt Preview")
                                .font(.caption.weight(.semibold))
                            Spacer()
                            if let chars = summary.systemChars {
                                Text("\(chars) chars")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                if !summary.turnPreviews.isEmpty || (summary.assistantPreview != nil && !(summary.assistantPreview?.isEmpty ?? true)) {
                    Rectangle()
                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                        .frame(height: 1)

                    DisclosureGroup(isExpanded: $showConversationTurns) {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(summary.turnPreviews) { turn in
                                let roleColor: Color = {
                                    switch turn.role.lowercased() {
                                    case "user": TorwaechterTheme.methodColor("GET", scheme: colorScheme)
                                    case "assistant": TorwaechterTheme.methodColor("POST", scheme: colorScheme)
                                    case "system": TorwaechterTheme.categoryColor("telemetry", scheme: colorScheme)
                                    default: TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                                    }
                                }()
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 6) {
                                        Text("#\(turn.id + 1)")
                                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                        Text(turn.role.uppercased())
                                            .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                                            .foregroundStyle(roleColor)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1.5)
                                            .background(TorwaechterTheme.badgeFill(roleColor, scheme: colorScheme), in: Capsule())
                                        ForEach(turn.toolCalls, id: \.self) { tool in
                                            Text("⚡ \(tool)")
                                                .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                                .foregroundStyle(TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme))
                                        }
                                        if turn.hasToolResult {
                                            Text("tool_result")
                                                .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                    }
                                    if !turn.text.isEmpty {
                                        Text(turn.text)
                                            .font(.system(size: 11, design: .monospaced))
                                            .textSelection(.enabled)
                                            .lineLimit(5)
                                    }
                                }
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    TorwaechterTheme.consoleBackground(for: colorScheme),
                                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                                )
                            }

                            if let preview = summary.assistantPreview, !preview.isEmpty {
                                let respColor = TorwaechterTheme.methodColor("POST", scheme: colorScheme)
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 6) {
                                        Text("RESPONSE")
                                            .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                                            .foregroundStyle(respColor)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1.5)
                                            .background(TorwaechterTheme.badgeFill(respColor, scheme: colorScheme), in: Capsule())
                                        Spacer()
                                    }
                                    Text(preview)
                                        .font(.system(size: 11, design: .monospaced))
                                        .textSelection(.enabled)
                                        .lineLimit(6)
                                }
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    TorwaechterTheme.consoleBackground(for: colorScheme),
                                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        .strokeBorder(respColor.opacity(0.35), lineWidth: 1)
                                )
                            }
                        }
                        .padding(.top, 6)
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "bubble.left.and.bubble.right")
                                .font(.caption)
                                .foregroundStyle(accentColor)
                            Text("Conversation Turns & Tool Calls")
                                .font(.caption.weight(.semibold))
                            Spacer()
                            Text("\(summary.turnPreviews.count)\(summary.assistantPreview != nil ? " + resp" : "")")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct TokenPill: View {
    @Environment(\.colorScheme) private var colorScheme
    let label: String
    let count: Int
    let color: Color

    var body: some View {
        HStack(spacing: 4) {
            Text(label)
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(color)
            Text("\(count)")
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(.primary)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(TorwaechterTheme.badgeFill(color, scheme: colorScheme), in: Capsule())
        .overlay(
            Capsule().strokeBorder(TorwaechterTheme.badgeStroke(color, scheme: colorScheme), lineWidth: 0.75)
        )
    }
}

private struct FailureHighlightCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let row: Row
    let onViewFailureEvidence: () -> Void

    private var accent: Color {
        row.visibilityTier == .tlsFailed
            ? TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
            : TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
    }

    private var title: String {
        row.visibilityTier == .tlsFailed
            ? "TLS handshake failed before HTTP exchange"
            : "Tunnel relay ended with a socket error"
    }

    private var failureDetail: String {
        if let tls = row.tlsFailure, !tls.isEmpty {
            return "TLS failure: \(tls)"
        }
        if let tf = row.tunnelFailure {
            return "Tunnel failure: \(tf.summary)"
        }
        return "Coverage state: \(row.coverage.isEmpty ? "unknown" : row.coverage)"
    }

    var body: some View {
        ProCard(tint: accent, padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                Label(title, systemImage: row.visibilityTier.systemImage)
                    .font(.subheadline.bold())
                    .foregroundStyle(accent)

                Text(failureDetail)
                    .font(.system(size: 11.5, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(7)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        TorwaechterTheme.consoleBackground(for: colorScheme),
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(accent.opacity(0.30), lineWidth: 1)
                    )

                if let progress = row.tlsProgress, !progress.isEmpty {
                    Text("Progress: \(progress)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }

                Text("No decrypted HTTP payload was captured. Primary failure evidence is preserved verbatim without retries.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Button("View Failure Evidence →", action: onViewFailureEvidence)
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct SensitiveTrackerContextCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let items: [SensitiveTrackerContextField]

    private var alertTint: Color {
        TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
    }

    var body: some View {
        ProCard(tint: alertTint, padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "person.badge.shield.exclamationmark.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(alertTint)
                    Text("SENSITIVE CONTEXT ON TRACKER BEACON")
                        .font(.system(size: 11, weight: .semibold))
                        .tracking(0.5)
                        .foregroundStyle(alertTint)
                    Spacer()
                    Text("\(items.count)")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(alertTint)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.badgeFill(alertTint, scheme: colorScheme), in: Capsule())
                }

                Text("This tracking/fingerprinting beacon includes user or session context fields alongside device signals:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Rectangle()
                    .fill(TorwaechterTheme.hairline(for: colorScheme))
                    .frame(height: 1)

                VStack(alignment: .leading, spacing: 7) {
                    ForEach(items) { item in
                        HStack(alignment: .top, spacing: 8) {
                            Text(item.key)
                                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                .foregroundStyle(alertTint)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(TorwaechterTheme.badgeFill(alertTint, scheme: colorScheme), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                                        .strokeBorder(TorwaechterTheme.badgeStroke(alertTint, scheme: colorScheme), lineWidth: 0.75)
                                )
                                .frame(minWidth: 28)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.label)
                                    .font(.caption.weight(.semibold))
                                Text(item.detail)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }

                            Spacer(minLength: 6)

                            if let val = item.value {
                                if let sentinel = ProSentinelPill(sentinel: val) {
                                    sentinel
                                } else {
                                    Text(val)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(.primary)
                                        .multilineTextAlignment(.trailing)
                                        .lineLimit(2)
                                        .textSelection(.enabled)
                                }
                            } else {
                                ProSentinelPill(sentinel: "[withheld]")
                            }
                        }

                        if item.id != items.last?.id {
                            Rectangle()
                                .fill(TorwaechterTheme.hairline(for: colorScheme))
                                .frame(height: 1)
                                .opacity(0.45)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct FingerprintingBaselineCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let summary: FingerprintingGridSummary
    @State private var showAllBaselineKeys: Bool

    init(summary: FingerprintingGridSummary, initiallyExpanded: Bool = true) {
        self.summary = summary
        self._showAllBaselineKeys = State(initialValue: initiallyExpanded)
    }

    private let columns = [GridItem(.adaptive(minimum: 48, maximum: 70), spacing: 4)]

    private var redactedCount: Int {
        summary.cells.filter { $0.state == .redacted }.count
    }

    private var amberAccent: Color {
        TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
    }

    var body: some View {
        ProCard(tint: amberAccent, padding: 12) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: "square.grid.3x3.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(amberAccent)
                    Text("78-FIELD SIFT BASELINE")
                        .font(.system(size: 11, weight: .semibold))
                        .tracking(0.5)
                        .foregroundStyle(.secondary)
                    HelpPopoverButton(
                        title: "78-Field Sift Fingerprinting Baseline",
                        message: "Compares outbound query keys against a known 78-field device/browser fingerprinting schema (used by fraud & analytics SDKs like Sift). Green keys were sent and captured, purple lock keys were scrubbed as credentials, dashed gray keys were absent, and amber 'Unexpected' keys are extra parameters beyond the baseline."
                    )
                    Spacer()
                    Text("\(summary.matchedCount) / \(summary.totalBaseline)")
                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(amberAccent)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(TorwaechterTheme.badgeFill(amberAccent, scheme: colorScheme), in: Capsule())
                        .overlay(
                            Capsule().strokeBorder(TorwaechterTheme.badgeStroke(amberAccent, scheme: colorScheme), lineWidth: 0.75)
                        )
                }

                FlowChipLayout(spacing: 10) {
                    Label("\(summary.matchedCount) retained", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(TorwaechterTheme.methodColor("POST", scheme: colorScheme))
                    Label("\(redactedCount) redacted", systemImage: "lock.fill")
                        .foregroundStyle(redactedCount > 0 ? SyntaxPalette.forScheme(colorScheme).redactedFg : Color.secondary)
                    Label("\(summary.missingFields.count) missing", systemImage: "minus.circle")
                        .foregroundStyle(.secondary)
                    Label("\(summary.additionalFields.count) unexpected", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(summary.additionalFields.isEmpty ? Color.secondary : amberAccent)
                }
                .font(.caption)

                if !summary.additionalFields.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("UNEXPECTED / NEWLY ADDED FIELDS")
                            .font(.system(size: 9.5, weight: .bold))
                            .tracking(0.45)
                            .foregroundStyle(amberAccent)
                        FlowChipLayout(spacing: 5) {
                            ForEach(summary.additionalFields, id: \.self) { key in
                                HStack(spacing: 4) {
                                    Image(systemName: "plus.circle.fill")
                                        .font(.system(size: 9.5))
                                    Text(key)
                                        .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                }
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(TorwaechterTheme.badgeFill(amberAccent, scheme: colorScheme), in: Capsule())
                                .foregroundStyle(amberAccent)
                                .overlay(
                                    Capsule().strokeBorder(TorwaechterTheme.badgeStroke(amberAccent, scheme: colorScheme), lineWidth: 0.85)
                                )
                                .help("Key '\(key)' was sent in this request but is not part of the 78-field Sift baseline.")
                            }
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        amberAccent.opacity(colorScheme == .dark ? 0.10 : 0.06),
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .strokeBorder(amberAccent.opacity(colorScheme == .dark ? 0.30 : 0.22), lineWidth: 0.75)
                    )
                }

                DisclosureGroup("Baseline field matrix (\(summary.totalBaseline) keys)", isExpanded: $showAllBaselineKeys) {
                    LazyVGrid(columns: columns, alignment: .leading, spacing: 4) {
                        ForEach(summary.cells) { cell in
                            BaselineFieldChip(cell: cell)
                        }
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.medium))
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct BaselineFieldChip: View {
    @Environment(\.colorScheme) private var colorScheme
    let cell: BaselineGridItem

    private var retainedAccent: Color {
        TorwaechterTheme.methodColor("POST", scheme: colorScheme)
    }

    private var palette: SyntaxPalette {
        SyntaxPalette.forScheme(colorScheme)
    }

    private var bg: Color {
        switch cell.state {
        case .retained: TorwaechterTheme.badgeFill(retainedAccent, scheme: colorScheme)
        case .redacted: palette.redactedBg
        case .missing: TorwaechterTheme.subtleTint(for: colorScheme)
        }
    }

    private var fg: Color {
        switch cell.state {
        case .retained: retainedAccent
        case .redacted: palette.redactedFg
        case .missing: .secondary
        }
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 4, style: .continuous)
        HStack(spacing: 2) {
            if cell.state == .redacted {
                Image(systemName: "lock.fill").font(.system(size: 7.5))
            }
            Text(cell.key)
                .font(.system(size: 10, weight: cell.state == .missing ? .regular : .semibold, design: .monospaced))
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 3.5)
        .padding(.horizontal, 3)
        .background(bg, in: shape)
        .foregroundStyle(fg)
        .overlay(
            shape.strokeBorder(
                cell.state == .missing
                    ? TorwaechterTheme.hairline(for: colorScheme)
                    : (cell.state == .retained
                        ? TorwaechterTheme.badgeStroke(retainedAccent, scheme: colorScheme)
                        : palette.redactedFg.opacity(0.32)),
                style: cell.state == .missing
                    ? StrokeStyle(lineWidth: 0.75, dash: [3, 2])
                    : StrokeStyle(lineWidth: 0.75)
            )
        )
        .help(helpText)
    }

    private var helpText: String {
        switch cell.state {
        case .retained: "\(cell.key) = \(cell.value ?? "(present)")"
        case .redacted: "\(cell.key): redacted credential"
        case .missing: "\(cell.key): absent in this request"
        }
    }
}

private struct FieldGroupCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let status: FieldCaptureStatus
    let fields: [ExtractedField]

    private var statusAccent: Color {
        switch status {
        case .retained: TorwaechterTheme.methodColor("POST", scheme: colorScheme)
        case .redacted: SyntaxPalette.forScheme(colorScheme).redactedFg
        case .withheld: SyntaxPalette.forScheme(colorScheme).withheldFg
        }
    }

    var body: some View {
        let palette = SyntaxPalette.forScheme(colorScheme)
        ProCard(padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                ProSectionHeader(
                    title: status.rawValue,
                    systemImage: status.systemImage,
                    count: fields.count,
                    tint: statusAccent
                )

                Rectangle()
                    .fill(TorwaechterTheme.hairline(for: colorScheme))
                    .frame(height: 1)

                VStack(alignment: .leading, spacing: 6) {
                    ForEach(fields) { field in
                        HStack(alignment: .top, spacing: 8) {
                            Text(field.origin.rawValue.uppercased())
                                .font(.system(size: 9, weight: .bold, design: .monospaced))
                                .padding(.horizontal, 4.5)
                                .padding(.vertical, 2)
                                .background(
                                    TorwaechterTheme.subtleTint(for: colorScheme),
                                    in: RoundedRectangle(cornerRadius: 3.5, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 3.5, style: .continuous)
                                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 0.5)
                                )
                                .foregroundStyle(.secondary)
                                .help(originHelp(for: field.origin))

                            Text(field.keyPath)
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .foregroundStyle(palette.key)
                                .textSelection(.enabled)

                            Spacer(minLength: 8)

                            if let sentinelPill = ProSentinelPill(sentinel: field.value) {
                                sentinelPill
                            } else {
                                Text(field.value)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.primary)
                                    .multilineTextAlignment(.trailing)
                                    .lineLimit(3)
                                    .textSelection(.enabled)
                            }
                        }
                        if field.id != fields.last?.id {
                            Rectangle()
                                .fill(TorwaechterTheme.hairline(for: colorScheme))
                                .frame(height: 1)
                                .opacity(0.45)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func originHelp(for origin: FieldOrigin) -> String {
        switch origin {
        case .query: "Sent in the URL query string."
        case .body: "Sent inside the request JSON body."
        case .response: "Returned inside the response JSON body."
        }
    }
}

// MARK: - Tab 2: Headers & Query

private struct HeadersTabView: View {
    @Environment(\.colorScheme) private var colorScheme
    let row: Row
    @Binding var searchText: String
    @State private var copiedAll = false
    @State private var resetAllTask: Task<Void, Never>?

    private var trimmedQuery: String {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func matches(_ pair: KeyValuePair) -> Bool {
        guard !trimmedQuery.isEmpty else { return true }
        return pair.key.localizedCaseInsensitiveContains(trimmedQuery)
            || pair.value.localizedCaseInsensitiveContains(trimmedQuery)
    }

    private var filteredRequestHeaders: [KeyValuePair] {
        row.requestHeaders.filter(matches)
    }

    private var filteredResponseHeaders: [KeyValuePair] {
        row.responseHeaders.filter(matches)
    }

    private var filteredQuery: [KeyValuePair] {
        row.query.filter(matches)
    }

    private var totalMatches: Int {
        filteredRequestHeaders.count + filteredResponseHeaders.count + filteredQuery.count
    }

    private var totalAvailable: Int {
        row.requestHeaders.count + row.responseHeaders.count + row.query.count
    }

    private func formattedAllHeaders() -> String {
        var sections: [String] = []
        if !filteredRequestHeaders.isEmpty {
            let lines = filteredRequestHeaders.map { "\($0.key): \($0.value)" }.joined(separator: "\n")
            sections.append("# Request Headers\n" + lines)
        }
        if !filteredResponseHeaders.isEmpty {
            let lines = filteredResponseHeaders.map { "\($0.key): \($0.value)" }.joined(separator: "\n")
            sections.append("# Response Headers\n" + lines)
        }
        if !filteredQuery.isEmpty {
            let lines = filteredQuery.map { "\($0.key)=\($0.value)" }.joined(separator: "\n")
            sections.append("# Query Parameters\n" + lines)
        }
        return sections.joined(separator: "\n\n")
    }

    var body: some View {
        VStack(spacing: 0) {
            // Inline Search & Copy All Bar
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    TextField("Filter headers & query…", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5, design: .monospaced))
                    if !trimmedQuery.isEmpty {
                        Text("\(totalMatches) match\(totalMatches == 1 ? "" : "es")")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help("Clear header filter")
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(
                    TorwaechterTheme.cardBackground(for: colorScheme),
                    in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                )

                Button {
                    ScopedLauncher.copyToPasteboard(formattedAllHeaders())
                    copiedAll = true
                    resetAllTask?.cancel()
                    resetAllTask = Task {
                        try? await Task.sleep(for: .seconds(1.8))
                        if !Task.isCancelled { copiedAll = false }
                    }
                } label: {
                    Label(copiedAll ? "Copied" : "Copy All", systemImage: copiedAll ? "checkmark" : "doc.on.doc")
                        .font(.caption.weight(.medium))
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(totalMatches == 0)
                .help("Copy all visible headers and query parameters to the clipboard.")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(TorwaechterTheme.elevatedBackground(for: colorScheme))

            Rectangle()
                .fill(TorwaechterTheme.hairline(for: colorScheme))
                .frame(height: 1)

            if totalAvailable == 0 {
                ContentUnavailableView(
                    "No headers captured",
                    systemImage: "list.bullet.rectangle",
                    description: Text(
                        row.visibilityTier == .opaqueTunnel
                            ? "Encrypted CONNECT tunnels do not expose HTTP headers."
                            : "No request headers, response headers, or query parameters were recorded for this exchange."
                    )
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if totalMatches == 0 {
                ContentUnavailableView {
                    Label("No matching headers", systemImage: "magnifyingglass")
                } description: {
                    Text("No headers or query parameters match \"\(trimmedQuery)\".")
                } actions: {
                    Button("Clear Search") { searchText = "" }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        if !filteredRequestHeaders.isEmpty {
                            HeaderTableCard(
                                title: "Request Headers",
                                systemImage: "arrow.up.right",
                                tint: TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme),
                                pairs: filteredRequestHeaders,
                                searchQuery: trimmedQuery
                            )
                        }
                        if !filteredResponseHeaders.isEmpty {
                            HeaderTableCard(
                                title: "Response Headers",
                                systemImage: "arrow.down.left",
                                tint: TorwaechterTheme.categoryColor("api", scheme: colorScheme),
                                pairs: filteredResponseHeaders,
                                searchQuery: trimmedQuery
                            )
                        }
                        if !filteredQuery.isEmpty {
                            HeaderTableCard(
                                title: "Query Parameters",
                                systemImage: "questionmark.circle",
                                tint: TorwaechterTheme.categoryColor("configuration", scheme: colorScheme),
                                pairs: filteredQuery,
                                searchQuery: trimmedQuery
                            )
                        }
                    }
                    .padding(12)
                }
            }
        }
        .onDisappear {
            resetAllTask?.cancel()
        }
    }
}

private struct HeaderTableCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    let systemImage: String
    let tint: Color
    let pairs: [KeyValuePair]
    let searchQuery: String

    var body: some View {
        ProCard(padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                ProSectionHeader(
                    title: title,
                    systemImage: systemImage,
                    count: pairs.count,
                    tint: tint
                )

                Rectangle()
                    .fill(TorwaechterTheme.hairline(for: colorScheme))
                    .frame(height: 1)

                VStack(alignment: .leading, spacing: 0) {
                    ForEach(pairs) { pair in
                        HeaderPairRow(pair: pair, searchQuery: searchQuery)
                        if pair.id != pairs.last?.id {
                            Rectangle()
                                .fill(TorwaechterTheme.hairline(for: colorScheme))
                                .frame(height: 1)
                                .opacity(0.45)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct HeaderPairRow: View {
    @Environment(\.colorScheme) private var colorScheme
    let pair: KeyValuePair
    let searchQuery: String
    @State private var copied = false
    @State private var isHovered = false
    @State private var resetTask: Task<Void, Never>?

    private func highlightedText(_ raw: String, baseColor: Color, bold: Bool = false) -> AttributedString {
        let palette = SyntaxPalette.forScheme(colorScheme)
        var attr = AttributedString(raw)
        attr.foregroundColor = baseColor
        if bold {
            attr.font = .system(size: 11, weight: .semibold, design: .monospaced)
        } else {
            attr.font = .system(size: 11, design: .monospaced)
        }
        if !searchQuery.isEmpty {
            ANSIRenderer.applySearchHighlight(to: &attr, query: searchQuery, background: palette.searchMatchBg)
        }
        return attr
    }

    var body: some View {
        let palette = SyntaxPalette.forScheme(colorScheme)
        HStack(alignment: .top, spacing: 8) {
            Text(highlightedText(pair.key, baseColor: palette.key, bold: true))
                .textSelection(.enabled)
                .frame(minWidth: 92, alignment: .leading)

            Spacer(minLength: 6)

            if let sentinelPill = ProSentinelPill(sentinel: pair.value) {
                sentinelPill
            } else {
                Text(highlightedText(pair.value, baseColor: palette.consoleDefaultFg))
                    .multilineTextAlignment(.trailing)
                    .lineLimit(4)
                    .textSelection(.enabled)
            }

            Button {
                ScopedLauncher.copyToPasteboard(pair.value)
                copied = true
                resetTask?.cancel()
                resetTask = Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    if !Task.isCancelled { copied = false }
                }
            } label: {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(
                        copied
                            ? TorwaechterTheme.methodColor("POST", scheme: colorScheme)
                            : Color.secondary
                    )
                    .frame(width: 20, height: 18)
            }
            .buttonStyle(.plain)
            .opacity(isHovered || copied ? 1.0 : 0.45)
            .help("Copy value for \(pair.key)")
        }
        .padding(.vertical, 6)
        .padding(.horizontal, 4)
        .background(
            isHovered ? TorwaechterTheme.subtleTint(for: colorScheme) : Color.clear,
            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
        )
        .onHover { isHovered = $0 }
        .onDisappear { resetTask?.cancel() }
    }
}

// MARK: - Tab 3: JSON & Payload (Syntax-Highlighted)

private struct PayloadJSONTabView: View {
    @Environment(\.colorScheme) private var colorScheme
    let row: Row
    @Binding var selectedSource: PayloadSource?
    @Binding var searchText: String
    @Binding var copied: Bool
    @State private var resetTask: Task<Void, Never>?

    private var activeSource: PayloadSource {
        selectedSource ?? PayloadSource.defaultSource(for: row)
    }

    private var activeJSONText: String? {
        switch activeSource {
        case .request:
            return row.requestBody.map { DetailFieldExtractor.prettyPrintedJSON($0) }
        case .response:
            return row.responseBody.map { DetailFieldExtractor.prettyPrintedJSON($0) }
        case .fullRecord:
            return DetailFieldExtractor.prettyPrintedJSONString(row.details)
        }
    }

    private var trimmedSearch: String {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func sizeBadge(for source: PayloadSource) -> String {
        switch source {
        case .request:
            return row.requestBody != nil ? ByteFormatter.format(row.requestBytes) : "—"
        case .response:
            return row.responseBody != nil ? ByteFormatter.format(row.responseBytes) : "—"
        case .fullRecord:
            return ByteFormatter.format(row.details.utf8.count)
        }
    }

    var body: some View {
        let jsonText = activeJSONText ?? ""
        let highlightedLines = JSONSyntaxHighlighter.highlightLines(
            jsonText,
            scheme: colorScheme,
            searchQuery: trimmedSearch
        )
        let matchCount = ANSIRenderer.matchCount(in: jsonText, query: trimmedSearch)
        let palette = SyntaxPalette.forScheme(colorScheme)

        VStack(spacing: 0) {
            // Segmented Payload Source + Search + Copy Toolbar
            VStack(spacing: 8) {
                HStack(spacing: 4) {
                    ForEach(PayloadSource.allCases) { source in
                        let isSelected = (activeSource == source)
                        let hasContent: Bool = {
                            switch source {
                            case .request: row.requestBody != nil
                            case .response: row.responseBody != nil
                            case .fullRecord: !row.details.isEmpty
                            }
                        }()
                        Button {
                            selectedSource = source
                            copied = false
                        } label: {
                            HStack(spacing: 4) {
                                Text(source.rawValue)
                                    .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                                    .lineLimit(1)
                                Text(sizeBadge(for: source))
                                    .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 4.5)
                            .padding(.horizontal, 6)
                            .foregroundStyle(hasContent ? (isSelected ? .primary : .secondary) : .tertiary)
                            .background(
                                isSelected ? TorwaechterTheme.cardBackground(for: colorScheme) : Color.clear,
                                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(
                                        isSelected ? TorwaechterTheme.hairline(for: colorScheme) : Color.clear,
                                        lineWidth: 1
                                    )
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(3)
                .background(
                    TorwaechterTheme.subtleTint(for: colorScheme),
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                )

                HStack(spacing: 8) {
                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                        TextField("Search JSON…", text: $searchText)
                            .textFieldStyle(.plain)
                            .font(.system(size: 11.5, design: .monospaced))
                        if !trimmedSearch.isEmpty {
                            Text("\(matchCount) match\(matchCount == 1 ? "" : "es")")
                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(matchCount > 0 ? Color.accentColor : Color.secondary)
                            Button {
                                searchText = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .help("Clear JSON search")
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 5)
                    .background(
                        TorwaechterTheme.cardBackground(for: colorScheme),
                        in: RoundedRectangle(cornerRadius: 7, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                    )

                    Button {
                        ScopedLauncher.copyToPasteboard(jsonText)
                        copied = true
                        resetTask?.cancel()
                        resetTask = Task {
                            try? await Task.sleep(for: .seconds(1.8))
                            if !Task.isCancelled { copied = false }
                        }
                    } label: {
                        Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
                            .font(.caption.weight(.medium))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(jsonText.isEmpty)
                    .help("Copy the active JSON payload to the clipboard.")
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(TorwaechterTheme.elevatedBackground(for: colorScheme))

            Rectangle()
                .fill(TorwaechterTheme.hairline(for: colorScheme))
                .frame(height: 1)

            if highlightedLines.isEmpty {
                ContentUnavailableView(
                    "No \(activeSource.rawValue.lowercased()) body captured",
                    systemImage: "curlybraces",
                    description: Text(emptyBodyExplanation)
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                let gutterWidth = CGFloat(max(30, String(highlightedLines.count).count * 8 + 14))
                VStack(spacing: 0) {
                    // Subtle status bar showing line count & state
                    HStack(spacing: 8) {
                        Label("\(highlightedLines.count) lines", systemImage: "text.alignleft")
                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                        Spacer()
                        if activeSource == .request && !row.requestState.isEmpty {
                            Text("state: \(row.requestState)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                        } else if activeSource == .response && !row.responseState.isEmpty {
                            Text("state: \(row.responseState)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(TorwaechterTheme.elevatedBackground(for: colorScheme))

                    Rectangle()
                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                        .frame(height: 1)

                    ScrollView([.vertical, .horizontal]) {
                        LazyVStack(alignment: .leading, spacing: 2) {
                            ForEach(highlightedLines) { line in
                                HStack(alignment: .top, spacing: 0) {
                                    Text("\(line.number)")
                                        .font(.system(size: 11, design: .monospaced))
                                        .monospacedDigit()
                                        .foregroundStyle(palette.lineNumber)
                                        .frame(width: gutterWidth, alignment: .trailing)
                                        .padding(.trailing, 8)

                                    Rectangle()
                                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                                        .frame(width: 1)
                                        .padding(.trailing, 10)

                                    Text(line.attributed)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .textSelection(.enabled)
                                        .fixedSize(horizontal: true, vertical: false)
                                }
                                .padding(.horizontal, 6)
                            }
                        }
                        .padding(.vertical, 10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .background(TorwaechterTheme.consoleBackground(for: colorScheme))
                }
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                )
                .padding(12)
            }
        }
        .onDisappear {
            resetTask?.cancel()
        }
    }

    private var emptyBodyExplanation: String {
        switch activeSource {
        case .request:
            return row.requestState.isEmpty
                ? "This exchange did not capture a structured JSON request body. Switch to Full Record to inspect the complete exchange JSON."
                : "Request body state is '\(row.requestState)' (\(ByteFormatter.format(row.requestBytes))). Switch to Full Record for metadata."
        case .response:
            return row.responseState.isEmpty
                ? "This exchange did not capture a structured JSON or SSE response body. Switch to Full Record to inspect the complete exchange JSON."
                : "Response body state is '\(row.responseState)' (\(ByteFormatter.format(row.responseBytes))). Switch to Full Record for metadata."
        case .fullRecord:
            return "No serialized record JSON is available."
        }
    }
}

// MARK: - Tab 4: Connection & Trust

private struct ConnectionTrustTabView: View {
    @Environment(\.colorScheme) private var colorScheme
    let row: Row

    private var sentRatio: Double {
        let total = row.requestBytes + row.responseBytes
        guard total > 0 else { return 0 }
        return Double(row.requestBytes) / Double(total)
    }

    private var sentPercent: Int {
        let total = row.requestBytes + row.responseBytes
        guard total > 0 else { return 0 }
        return Int((sentRatio * 100).rounded())
    }

    var body: some View {
        let outboundColor = TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
        let inboundColor = TorwaechterTheme.categoryColor("api", scheme: colorScheme)

        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                // Verbatim Primary Failure Evidence Banner (top priority when present!)
                if row.tlsFailure != nil || row.tunnelFailure != nil {
                    let failureTint = row.visibilityTier == .tlsFailed
                        ? TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
                        : outboundColor
                    InspectorSectionCard(
                        title: "Primary Failure Evidence",
                        systemImage: "exclamationmark.triangle.fill",
                        tint: failureTint,
                        helpTitle: "Primary Failure Evidence",
                        helpMessage: "Torwächter never retries failed encrypted calls or suppresses transport errors. TLS failure records why a handshake failed (e.g., certificate pinning or unknown CA). Client EOF / Origin EOF shows which side closed the TCP connection cleanly before a reset or error occurred."
                    ) {
                        if let tls = row.tlsFailure {
                            LabeledRow("TLS failure", value: tls, monospaced: true)
                        }
                        if let progress = row.tlsProgress {
                            LabeledRow("TLS progress", value: progress, monospaced: true)
                        }
                        if let tf = row.tunnelFailure {
                            LabeledRow("Tunnel failure", value: tf.summary, monospaced: true)
                            LabeledRow("Client EOF", value: tf.clientEof ? "yes" : "no", monospaced: true)
                                .help("Whether the local app (Client) sent a clean TCP end-of-file before the error.")
                            LabeledRow("Origin EOF", value: tf.originEof ? "yes" : "no", monospaced: true)
                                .help("Whether the remote server (Origin) sent a clean TCP end-of-file before the error.")
                        }
                    }
                }

                // Local Client Attribution Card
                InspectorSectionCard(title: "Local Client Attribution", systemImage: "app.connected.to.app.below.fill") {
                    if let client = row.client {
                        LabeledRow("Application", value: client.app)
                        LabeledRow("Process", value: client.process, monospaced: true)
                        LabeledRow("PID", value: String(client.pid), monospaced: true)
                    } else {
                        Text("Unattributed (pre-attribution record or short-lived local process)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                // Protocol, HTTP Status, Latency & Visibility Tier Card
                InspectorSectionCard(
                    title: "Visibility & Transport Summary",
                    systemImage: row.visibilityTier.systemImage,
                    helpTitle: "Visibility Tiers & Coverage",
                    helpMessage: "Inspected: decrypted via explicit session trust. Opaque Tunnel: encrypted CONNECT relay (host & bytes only). TLS Failed: handshake failed before HTTP—original TLS error preserved. Tunnel Error: socket reset or dropped mid-relay.",
                    helpTip: "The raw coverage code on the right is the exact recorder state."
                ) {
                    HStack(spacing: 6) {
                        VisibilityTierBadge(tier: row.visibilityTier)
                        ProStatusBadge(status: row.status, tier: row.visibilityTier)
                        ProLatencyBadge(ms: row.duration)
                        Spacer()
                        Text(row.coverage.isEmpty ? "unknown" : row.coverage)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .help("Exact recorder coverage state for this exchange.")
                    }

                    Text(row.visibilityTier.explanation)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Rectangle()
                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                        .frame(height: 1)

                    LabeledRow("Protocol", value: row.protocolName.isEmpty ? "—" : row.protocolName, monospaced: true)
                    LabeledRow("Scheme", value: row.scheme.isEmpty ? "—" : row.scheme, monospaced: true)
                    LabeledRow("Session", value: row.session, monospaced: true)
                    if row.time > 0 {
                        LabeledRow("Observed", value: row.timestampDate.formatted(date: .abbreviated, time: .standard))
                    }
                }

                // Directional Byte Comparison Card
                InspectorSectionCard(title: "Directional Byte Breakdown", systemImage: "arrow.up.arrow.down") {
                    HStack {
                        Label("↑ Outbound \(ByteFormatter.format(row.requestBytes))", systemImage: "arrow.up.right")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(outboundColor)
                        Spacer()
                        Label("↓ Inbound \(ByteFormatter.format(row.responseBytes))", systemImage: "arrow.down.left")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(inboundColor)
                    }

                    GeometryReader { geo in
                        let width = max(geo.size.width, 1)
                        if row.totalBytes == 0 {
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(TorwaechterTheme.subtleTint(for: colorScheme))
                        } else if row.requestBytes > 0 && row.responseBytes > 0 {
                            let spacing: CGFloat = 2
                            let available = max(width - spacing, 1)
                            let minSeg = min(4.0, available / 2.0)
                            let sentWidth = min(available - minSeg, max(minSeg, available * sentRatio))
                            let recvWidth = max(minSeg, available - sentWidth)
                            HStack(spacing: spacing) {
                                RoundedRectangle(cornerRadius: 4, style: .continuous)
                                    .fill(outboundColor)
                                    .frame(width: sentWidth)
                                RoundedRectangle(cornerRadius: 4, style: .continuous)
                                    .fill(inboundColor)
                                    .frame(width: recvWidth)
                            }
                        } else if row.requestBytes > 0 {
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(outboundColor)
                        } else {
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(inboundColor)
                        }
                    }
                    .frame(height: 10)

                    HStack {
                        Text("\(sentPercent)% outbound · \(row.totalBytes > 0 ? 100 - sentPercent : 0)% inbound")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text("Total \(ByteFormatter.format(row.totalBytes))")
                            .font(.caption2.bold().monospacedDigit())
                            .foregroundStyle(.secondary)
                    }

                    Rectangle()
                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                        .frame(height: 1)

                    HStack {
                        Text("Request state: \(row.requestState.isEmpty ? "—" : row.requestState)")
                            .help("How the HTTP body was handled by your capture profile (e.g. captured, withheld, omitted, empty).")
                        Spacer()
                        Text("Response state: \(row.responseState.isEmpty ? "—" : row.responseState)")
                            .help("How the HTTP body was handled by your capture profile (e.g. captured, withheld, omitted, empty).")
                    }
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                }

                // Opt-In DNS & CNAME Cloaking Check Card (zero automatic lookups)
                DNSCloakingCheckCard(host: row.host)

                // Visibility & Scope Boundary Card
                InspectorSectionCard(
                    title: "Visibility & Scope Boundary",
                    systemImage: "eye.trianglebadge.exclamationmark"
                ) {
                    VStack(alignment: .leading, spacing: 6) {
                        scopeBoundaryRow(
                            icon: "checkmark.circle.fill",
                            color: TorwaechterTheme.methodColor("POST", scheme: colorScheme),
                            heading: "What TLS inspection proves",
                            detail: "Hosts, methods, paths, headers, query keys, and policy-allowed plaintext bodies routed through this loopback proxy, plus verbatim TLS and socket errors."
                        )
                        Rectangle()
                            .fill(TorwaechterTheme.hairline(for: colorScheme))
                            .frame(height: 1)
                            .opacity(0.5)
                        scopeBoundaryRow(
                            icon: "exclamationmark.triangle.fill",
                            color: TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme),
                            heading: "What it cannot prove",
                            detail: "Cannot decrypt application-layer encrypted payloads (e.g., native telemetry blobs), trace local OS syscalls, or detect traffic suppressed by proxy-aware modules when HTTP_PROXY / --proxy-server is present. Absence of captured traffic does not prove absence of collection."
                        )
                    }
                }
            }
            .padding(12)
        }
    }

    private func scopeBoundaryRow(icon: String, color: Color, heading: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: icon)
                .font(.caption)
                .foregroundStyle(color)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 2) {
                Text(heading)
                    .font(.caption.weight(.semibold))
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct DNSCloakingCheckCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let host: String
    @State private var lookupState: CNAMELookupState = .idle
    @State private var activeTask: Task<Void, Never>?

    private var cleanHost: String? {
        CNAMEResolver.normalizedHostname(from: host)
    }

    private var cardTint: Color? {
        if case .resolved(let result) = lookupState, result.isThirdPartyCloaking {
            return TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
        }
        return nil
    }

    var body: some View {
        InspectorSectionCard(
            title: "DNS & CNAME Cloaking Check",
            systemImage: "arrow.triangle.branch",
            tint: cardTint,
            helpTitle: "Opt-In CNAME Cloaking Check",
            helpMessage: "First-party subdomains (e.g., s-cdn.example.com) can silently point to third-party tracking or anti-fraud providers via DNS CNAME records. Torwächter never contacts external DNS automatically — this check runs only when you click Resolve CNAME."
        ) {
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(cleanHost ?? host)
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Text("OPT-IN")
                            .font(.system(size: 9, weight: .bold, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                    }
                    Text("No automatic DNS lookups are performed while recording or viewing.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                Button {
                    triggerLookup()
                } label: {
                    if case .resolving = lookupState {
                        HStack(spacing: 5) {
                            ProgressView()
                                .controlSize(.small)
                            Text("Resolving…")
                        }
                    } else {
                        Label(
                            lookupState == .idle ? "Resolve CNAME" : "Re-check",
                            systemImage: "magnifyingglass"
                        )
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(cleanHost == nil || lookupState == .resolving)
                .help("Run a single read-only macOS DNS lookup (/usr/bin/dig) to check whether this host delegates to a third-party domain via CNAME.")
            }

            switch lookupState {
            case .idle:
                if cleanHost == nil {
                    Text("CNAME lookup applies to domain hostnames (skipped for IP literals or loopback hosts).")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            case .resolving:
                EmptyView()
            case .unavailable(let reason):
                Label(reason, systemImage: "info.circle")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            case .resolved(let result):
                Rectangle()
                    .fill(TorwaechterTheme.hairline(for: colorScheme))
                    .frame(height: 1)

                if result.cnameChain.isEmpty {
                    Label("No CNAME alias observed (direct DNS record).", systemImage: "checkmark.circle")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if !result.resolvedAddresses.isEmpty {
                        LabeledRow("Resolved IP", value: result.resolvedAddresses.joined(separator: ", "), monospaced: true)
                    }
                } else {
                    let amber = TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                    let okColor = TorwaechterTheme.categoryColor("configuration", scheme: colorScheme)
                    let statusColor = result.isThirdPartyCloaking ? amber : okColor

                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: result.isThirdPartyCloaking ? "exclamationmark.triangle.fill" : "arrow.triangle.branch")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(statusColor)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(
                                result.isThirdPartyCloaking
                                    ? "Third-party CNAME delegation detected"
                                    : "Same-domain CNAME alias"
                            )
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(statusColor)

                            if let targetDomain = result.targetDomain {
                                Text(
                                    result.isThirdPartyCloaking
                                        ? "\(result.queriedDomain) → \(targetDomain) (different registrable domain — inspect for CNAME-cloaked third-party trackers or CDNs)."
                                        : "Stays within \(result.queriedDomain)."
                                )
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }

                    // Ordered CNAME chain display
                    VStack(alignment: .leading, spacing: 3) {
                        Text("CNAME CHAIN")
                            .font(.system(size: 9.5, weight: .bold))
                            .tracking(0.45)
                            .foregroundStyle(.secondary)
                        Text(([result.queriedHost] + result.cnameChain).joined(separator: " → "))
                            .font(.system(size: 11, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(7)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                TorwaechterTheme.consoleBackground(for: colorScheme),
                                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(statusColor.opacity(0.30), lineWidth: 1)
                            )
                    }

                    if !result.resolvedAddresses.isEmpty {
                        LabeledRow("Final IP", value: result.resolvedAddresses.joined(separator: ", "), monospaced: true)
                    }
                }
            }
        }
        .onChange(of: host) { _, _ in
            activeTask?.cancel()
            activeTask = nil
            lookupState = .idle
        }
        .onDisappear {
            activeTask?.cancel()
            activeTask = nil
        }
    }

    private func triggerLookup() {
        activeTask?.cancel()
        lookupState = .resolving
        let target = host
        activeTask = Task {
            let result = await CNAMEResolver.lookup(rawHost: target)
            if !Task.isCancelled {
                lookupState = result
            }
        }
    }
}

// MARK: - Reusable Shared Badges & Layout Helpers

struct VisibilityTierBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let tier: VisibilityTier

    private var accent: Color {
        switch tier {
        case .inspected: TorwaechterTheme.methodColor("POST", scheme: colorScheme)
        case .opaqueTunnel: TorwaechterTheme.methodColor("GET", scheme: colorScheme)
        case .tlsFailed: TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
        case .tunnelError: TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
        }
    }

    var body: some View {
        Label(tier.title, systemImage: tier.systemImage)
            .font(.system(size: 10, weight: .bold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2.5)
            .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
            .overlay(
                Capsule().strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
            )
            .foregroundStyle(accent)
            .fixedSize()
            .help(tier.explanation)
    }
}

struct CategoryBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let category: String

    var body: some View {
        let color = TorwaechterTheme.categoryColor(category, scheme: colorScheme)
        Label(TrafficCategory.title(for: category), systemImage: TrafficCategory.icon(for: category))
            .font(.system(size: 10, weight: .bold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2.5)
            .background(TorwaechterTheme.badgeFill(color, scheme: colorScheme), in: Capsule())
            .overlay(
                Capsule().strokeBorder(TorwaechterTheme.badgeStroke(color, scheme: colorScheme), lineWidth: 0.75)
            )
            .foregroundStyle(color)
            .fixedSize()
            .help(TrafficCategory.explanation(for: category))
    }
}

private struct InspectorSectionCard<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    let systemImage: String
    var tint: Color? = nil
    var helpTitle: String? = nil
    var helpMessage: String? = nil
    var helpTip: String? = nil
    @ViewBuilder let content: () -> Content

    var body: some View {
        ProCard(tint: tint, padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    ProSectionHeader(title: title, systemImage: systemImage, tint: tint)
                    if let helpTitle, let helpMessage {
                        HelpPopoverButton(title: helpTitle, message: helpMessage, tip: helpTip)
                    }
                }
                Rectangle()
                    .fill(TorwaechterTheme.hairline(for: colorScheme))
                    .frame(height: 1)
                content()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct LabeledRow: View {
    let label: String
    let value: String
    var monospaced = false

    init(_ label: String, value: String, monospaced: Bool = false) {
        self.label = label
        self.value = value
        self.monospaced = monospaced
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            if let sentinelPill = ProSentinelPill(sentinel: value) {
                sentinelPill
            } else {
                Text(value)
                    .font(monospaced ? .system(size: 11, design: .monospaced) : .caption)
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .multilineTextAlignment(.trailing)
            }
        }
    }
}

/// Compact wrapping horizontal chip layout for field tags.
struct FlowChipLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let proposed = proposal.width
        let maxWidth: CGFloat = (proposed != nil && proposed!.isFinite && proposed! > 0) ? proposed! : 360
        let childProposal = ProposedViewSize(width: maxWidth, height: nil)
        var x: CGFloat = 0
        var y: CGFloat = 0
        var lineHeight: CGFloat = 0

        for subview in subviews {
            let rawSize = subview.sizeThatFits(childProposal)
            let width = min(rawSize.width, maxWidth)
            if x > 0 && x + width > maxWidth {
                x = 0
                y += lineHeight + spacing
                lineHeight = 0
            }
            x += width + spacing
            lineHeight = max(lineHeight, rawSize.height)
        }
        return CGSize(width: maxWidth, height: y + lineHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let maxWidth = max(bounds.width, 1)
        let childProposal = ProposedViewSize(width: maxWidth, height: nil)
        var x = bounds.minX
        var y = bounds.minY
        var lineHeight: CGFloat = 0

        for subview in subviews {
            let rawSize = subview.sizeThatFits(childProposal)
            let clampedWidth = min(rawSize.width, maxWidth)
            if x > bounds.minX && x + clampedWidth > bounds.maxX {
                x = bounds.minX
                y += lineHeight + spacing
                lineHeight = 0
            }
            subview.place(
                at: CGPoint(x: x, y: y),
                proposal: ProposedViewSize(width: clampedWidth, height: rawSize.height)
            )
            x += clampedWidth + spacing
            lineHeight = max(lineHeight, rawSize.height)
        }
    }
}
