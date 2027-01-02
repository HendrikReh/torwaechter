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

        if case .object(let req) = row.requestBody {
            let looksLikeLLM = req["messages"] != nil && (req["model"] != nil || row.path.contains("/messages") || row.path.contains("/chat/completions"))
            if looksLikeLLM {
                format = row.path.contains("/chat/completions") ? "openai-request" : "anthropic-messages"
                modelName = stringValue(req["model"])
                if case .array(let msgs) = req["messages"] {
                    messageCount = msgs.count
                }
                if let sys = req["system"] {
                    switch sys {
                    case .string(let s):
                        systemChars = s.count
                    case .array(let arr):
                        var total = 0
                        for item in arr {
                            if case .object(let obj) = item, case .string(let text) = obj["text"] {
                                total += text.count
                            }
                        }
                        if total > 0 { systemChars = total }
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
            assistantPreview: assistantPreview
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

    static func grouped(from row: Row) -> [(status: FieldCaptureStatus, fields: [ExtractedField])] {
        let all = extract(from: row)
        return FieldCaptureStatus.allCases.compactMap { status in
            let items = all.filter { $0.status == status }
            return items.isEmpty ? nil : (status, items)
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

// MARK: - 3-Tab Detail Inspector View

enum DetailTab: String, CaseIterable, Sendable, Identifiable {
    case whatLeft = "What Left"
    case connection = "Connection & Trust"
    case rawJSON = "Raw JSON"

    var id: String { rawValue }
}

struct DetailInspector: View {
    @ObservedObject var model: Recorder
    @State private var tab: DetailTab = .whatLeft
    @State private var copiedJSON = false

    init(model: Recorder, initialTab: DetailTab = .whatLeft) {
        self.model = model
        self._tab = State(initialValue: initialTab)
    }

    var body: some View {
        Group {
            if let item = model.current {
                VStack(spacing: 0) {
                    // Pinned Exchange Header & Tab Selector
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(alignment: .center, spacing: 7) {
                            HTTPMethodBadge(method: item.method)
                            Text(item.host)
                                .font(.headline)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer(minLength: 6)
                            VisibilityTierBadge(tier: item.visibilityTier)
                        }

                        if !item.path.isEmpty {
                            Text(item.path)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                                .textSelection(.enabled)
                        }

                        Picker("Inspector tab", selection: $tab) {
                            ForEach(DetailTab.allCases) { t in
                                Text(t.rawValue).tag(t)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                    .background(.bar)

                    Divider()

                    switch tab {
                    case .whatLeft:
                        WhatLeftTabView(row: item, onViewFailureEvidence: { tab = .connection })
                    case .connection:
                        ConnectionTrustTabView(row: item)
                    case .rawJSON:
                        RawJSONTabView(details: item.details, copied: $copiedJSON)
                    }
                }
                .background(Color(nsColor: .windowBackgroundColor))
            } else {
                ContentUnavailableView(
                    "Select an exchange",
                    systemImage: "sidebar.right",
                    description: Text("Click a host, timeline marker, or exchange row to inspect what left your Mac.")
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(nsColor: .windowBackgroundColor))
            }
        }
        .onChange(of: model.selected) { _, _ in
            copiedJSON = false
        }
    }
}

// MARK: - Tab 1: What Left

private struct WhatLeftTabView: View {
    let row: Row
    let onViewFailureEvidence: () -> Void

    private var groups: [(status: FieldCaptureStatus, fields: [ExtractedField])] {
        DetailFieldExtractor.grouped(from: row)
    }

    private var fingerprintGrid: FingerprintingGridSummary? {
        DetailFieldExtractor.fingerprintingGrid(for: row)
    }

    private var llmSummary: LLMExchangeSummary? {
        DetailFieldExtractor.llmSummary(for: row)
    }

    private var isFailureTier: Bool {
        row.visibilityTier == .tlsFailed || row.visibilityTier == .tunnelError
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if isFailureTier {
                    FailureHighlightCard(row: row, onViewFailureEvidence: onViewFailureEvidence)
                }

                if let llm = llmSummary {
                    LLMSummaryCard(summary: llm)
                }

                if !row.findings.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 6) {
                            Label("Observed Inferences", systemImage: "exclamationmark.shield.fill")
                                .font(.subheadline.bold())
                            Spacer()
                            Text("\(row.findings.count)")
                                .font(.caption.bold().monospacedDigit())
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.orange.opacity(0.15), in: Capsule())
                                .foregroundStyle(.orange)
                        }

                        Divider()

                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(row.findings) { finding in
                                HStack(alignment: .top, spacing: 8) {
                                    CategoryBadge(category: finding.category)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(finding.inference)
                                            .font(.callout.weight(.medium))
                                        Text("Confidence: \(finding.confidence)")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .help("Rule match strength (high/medium/low) based on host, path, and observed field evidence.")
                                    }
                                    Spacer()
                                }
                                if finding.id != row.findings.last?.id {
                                    Divider().opacity(0.4)
                                }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .torwaechterCard(padding: 12)
                }

                if let grid = fingerprintGrid {
                    FingerprintingBaselineCard(summary: grid)
                }

                if groups.isEmpty {
                    if !isFailureTier {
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
                        .torwaechterCard(padding: 12)
                    }
                } else {
                    HStack(spacing: 6) {
                        Text("Captured Outbound Fields")
                            .font(.caption.bold())
                            .foregroundStyle(.secondary)
                        HelpPopoverButton(
                            title: "Field Capture States",
                            message: "All listed fields were sent by the app. Retained values were saved as observed. Redacted credential values were detected as secrets (tokens, keys, auth) and scrubbed before saving. Withheld by profile values were intentionally omitted from storage by your active privacy profile (e.g. metadata or audit)."
                        )
                        Spacer()
                    }

                    ForEach(groups, id: \.status) { group in
                        FieldGroupCard(status: group.status, fields: group.fields)
                    }
                }
            }
            .padding(14)
        }
    }
}

private struct LLMSummaryCard: View {
    let summary: LLMExchangeSummary

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 6) {
                Label("LLM API Summary", systemImage: "sparkles")
                    .font(.subheadline.bold())
                Spacer()
                if let model = summary.model {
                    Text(model)
                        .font(.caption2.monospaced().weight(.semibold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.14), in: Capsule())
                        .foregroundStyle(Color.accentColor)
                }
                if let stop = summary.stopReason {
                    Text(stop)
                        .font(.caption2.monospaced())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.quaternary, in: Capsule())
                        .foregroundStyle(.secondary)
                }
            }

            if summary.hasUsage {
                HStack(spacing: 8) {
                    if let input = summary.inputTokens {
                        TokenPill(label: "In", count: input, color: .blue)
                    }
                    if let output = summary.outputTokens {
                        TokenPill(label: "Out", count: output, color: .green)
                    }
                    if let cacheRead = summary.cacheReadTokens, cacheRead > 0 {
                        TokenPill(label: "Cache R", count: cacheRead, color: .purple)
                    }
                    if let cacheWrite = summary.cacheCreationTokens, cacheWrite > 0 {
                        TokenPill(label: "Cache W", count: cacheWrite, color: .orange)
                    }
                    Spacer()
                }
            }

            HStack(spacing: 12) {
                if let msgs = summary.messageCount {
                    Label("\(msgs) messages", systemImage: "bubble.left.and.bubble.right")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let sys = summary.systemChars {
                    Label("System: \(sys) chars", systemImage: "doc.plaintext")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if !summary.declaredTools.isEmpty {
                    Label("\(summary.declaredTools.count) tools", systemImage: "wrench.and.screwdriver")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let events = summary.eventCount {
                    Label("\(events) SSE events", systemImage: "waveform.path")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if !summary.toolsUsed.isEmpty {
                HStack(spacing: 6) {
                    Text("Tools invoked:")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    ForEach(summary.toolsUsed, id: \.self) { tool in
                        Text(tool)
                            .font(.caption2.monospaced().weight(.medium))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.orange.opacity(0.14), in: Capsule())
                            .foregroundStyle(.orange)
                    }
                }
            }

            if let preview = summary.assistantPreview, !preview.isEmpty {
                Text(preview)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .lineLimit(8)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 6))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(tint: .accentColor, padding: 12)
    }
}

private struct TokenPill: View {
    let label: String
    let count: Int
    let color: Color

    var body: some View {
        HStack(spacing: 4) {
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(color)
            Text("\(count)")
                .font(.caption2.monospacedDigit())
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(color.opacity(0.12), in: Capsule())
    }
}

private struct FailureHighlightCard: View {
    let row: Row
    let onViewFailureEvidence: () -> Void

    private var accent: Color {
        row.visibilityTier == .tlsFailed ? .red : .orange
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
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: row.visibilityTier.systemImage)
                .font(.subheadline.bold())
                .foregroundStyle(accent)

            Text(failureDetail)
                .font(.caption.monospaced())
                .textSelection(.enabled)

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
        .torwaechterCard(tint: accent, padding: 12)
    }
}

struct FingerprintingBaselineCard: View {
    let summary: FingerprintingGridSummary
    @State private var showAllBaselineKeys = false

    init(summary: FingerprintingGridSummary) {
        self.summary = summary
    }

    private let columns = [GridItem(.adaptive(minimum: 52, maximum: 76), spacing: 5)]

    private var redactedCount: Int {
        summary.cells.filter { $0.state == .redacted }.count
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Label("78-Field Fingerprinting Baseline", systemImage: "square.grid.3x3.fill")
                    .font(.subheadline.bold())
                HelpPopoverButton(
                    title: "78-Field Sift Fingerprinting Baseline",
                    message: "Compares outbound query keys against a known 78-field device/browser fingerprinting schema (used by fraud & analytics SDKs like Sift). Green keys were sent and captured, purple lock keys were scrubbed as credentials, dashed gray keys were absent, and orange 'Unexpected' keys are extra parameters beyond the baseline."
                )
                Spacer()
                Text("\(summary.matchedCount) / \(summary.totalBaseline) matched")
                    .font(.caption.bold().monospacedDigit())
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.orange.opacity(0.18), in: Capsule())
                    .foregroundStyle(.orange)
            }

            FlowChipLayout(spacing: 10) {
                Label("\(summary.matchedCount) present", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                Label("\(redactedCount) redacted", systemImage: "lock.fill")
                    .foregroundStyle(redactedCount > 0 ? Color.purple : Color.secondary)
                Label("\(summary.missingFields.count) missing", systemImage: "minus.circle")
                    .foregroundStyle(.secondary)
                Label("\(summary.additionalFields.count) unexpected", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(summary.additionalFields.isEmpty ? Color.secondary : Color.orange)
            }
            .font(.caption)

            if !summary.additionalFields.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Newly Added / Unexpected Fields")
                        .font(.caption.bold())
                        .foregroundStyle(.orange)
                    FlowChipLayout(spacing: 6) {
                        ForEach(summary.additionalFields, id: \.self) { key in
                            HStack(spacing: 4) {
                                Image(systemName: "plus.circle.fill")
                                    .font(.caption2)
                                Text(key)
                                    .font(.caption.bold().monospaced())
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(Color.orange.opacity(0.22), in: Capsule())
                            .foregroundStyle(.orange)
                            .overlay(Capsule().strokeBorder(Color.orange.opacity(0.6), lineWidth: 0.75))
                            .help("Key '\(key)' was sent in this request but is not part of the 78-field Sift baseline.")
                        }
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            DisclosureGroup("Inspect all \(summary.totalBaseline) Sift baseline keys", isExpanded: $showAllBaselineKeys) {
                LazyVGrid(columns: columns, alignment: .leading, spacing: 5) {
                    ForEach(summary.cells) { cell in
                        BaselineFieldChip(cell: cell)
                    }
                }
                .padding(.top, 6)
            }
            .font(.caption.weight(.medium))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(tint: .orange, padding: 12)
    }
}

private struct BaselineFieldChip: View {
    let cell: BaselineGridItem

    private var bg: Color {
        switch cell.state {
        case .retained: .green.opacity(0.16)
        case .redacted: .purple.opacity(0.18)
        case .missing: .secondary.opacity(0.08)
        }
    }

    private var fg: Color {
        switch cell.state {
        case .retained: .primary
        case .redacted: .purple
        case .missing: .secondary
        }
    }

    var body: some View {
        HStack(spacing: 2) {
            if cell.state == .redacted {
                Image(systemName: "lock.fill").font(.system(size: 8))
            }
            Text(cell.key)
                .font(.caption2.monospaced())
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 4)
        .padding(.horizontal, 4)
        .background(bg, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
        .foregroundStyle(fg)
        .overlay(
            RoundedRectangle(cornerRadius: 5, style: .continuous)
                .strokeBorder(
                    cell.state == .missing ? Color.secondary.opacity(0.25) : Color.clear,
                    style: StrokeStyle(lineWidth: 0.75, dash: [3, 2])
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
    let status: FieldCaptureStatus
    let fields: [ExtractedField]

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: status.systemImage)
                    .foregroundStyle(status.color)
                Text(status.rawValue)
                    .font(.subheadline.bold())
                Spacer()
                Text("\(fields.count)")
                    .font(.caption.bold().monospacedDigit())
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(status.color.opacity(0.15), in: Capsule())
                    .foregroundStyle(status.color)
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                ForEach(fields) { field in
                    HStack(alignment: .top, spacing: 8) {
                        Text(field.origin.rawValue.uppercased())
                            .font(.system(size: 9, weight: .semibold, design: .monospaced))
                            .padding(.horizontal, 4)
                            .padding(.vertical, 2)
                            .background(.quaternary, in: RoundedRectangle(cornerRadius: 3, style: .continuous))
                            .foregroundStyle(.secondary)
                            .help(field.origin == .query ? "Sent in the URL query string." : "Sent inside the request JSON body.")
                        Text(field.keyPath)
                            .font(.caption.bold().monospaced())
                            .textSelection(.enabled)
                        Spacer(minLength: 8)
                        Text(field.value)
                            .font(.caption.monospaced())
                            .foregroundStyle(status == .retained ? Color.primary : status.color)
                            .multilineTextAlignment(.trailing)
                            .lineLimit(3)
                            .textSelection(.enabled)
                    }
                    if field.id != fields.last?.id {
                        Divider().opacity(0.4)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(padding: 12)
    }
}

// MARK: - Tab 2: Connection & Trust

private struct ConnectionTrustTabView: View {
    let row: Row

    private var sentRatio: Double {
        let total = row.requestBytes + row.responseBytes
        guard total > 0 else { return 0 }
        return Double(row.requestBytes) / Double(total)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                // Attribution Card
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

                // Visibility & Trust Card
                InspectorSectionCard(
                    title: "Visibility & Trust Tier",
                    systemImage: row.visibilityTier.systemImage,
                    helpTitle: "Visibility Tiers & Coverage",
                    helpMessage: "Inspected: decrypted via explicit session trust. Opaque Tunnel: encrypted CONNECT relay (host & bytes only). TLS Failed: handshake failed before HTTP—original TLS error preserved. Tunnel Error: socket reset or dropped mid-relay.",
                    helpTip: "The raw coverage code on the right is the exact recorder state."
                ) {
                    HStack {
                        VisibilityTierBadge(tier: row.visibilityTier)
                        Spacer()
                        Text(row.coverage.isEmpty ? "unknown" : row.coverage)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .help("Exact recorder coverage state for this exchange.")
                    }
                    Text(row.visibilityTier.explanation)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Divider()
                    LabeledRow("Protocol", value: row.protocolName.isEmpty ? "—" : row.protocolName, monospaced: true)
                    LabeledRow("Status", value: row.status == 0 ? "—" : String(row.status), monospaced: true)
                    LabeledRow("Duration", value: "\(row.duration) ms", monospaced: true)
                    LabeledRow("Session", value: row.session, monospaced: true)
                    if row.time > 0 {
                        LabeledRow("Observed", value: row.timestampDate.formatted(date: .abbreviated, time: .standard))
                    }
                }

                // TLS / Tunnel Failure Card
                if row.tlsFailure != nil || row.tunnelFailure != nil {
                    InspectorSectionCard(
                        title: "Primary Failure Evidence",
                        systemImage: "exclamationmark.triangle.fill",
                        tint: row.visibilityTier == .tlsFailed ? .red : .orange,
                        helpTitle: "Primary Failure Evidence",
                        helpMessage: "Torwächter never retries failed encrypted calls or hides transport errors. TLS failure records why a handshake failed (e.g., certificate pinning or unknown CA). Client EOF / Origin EOF shows which side closed the TCP connection cleanly before a reset or error occurred."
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
                                .help("Whether the local app (Client) or remote server (Origin) sent a clean TCP end-of-file before the error.")
                            LabeledRow("Origin EOF", value: tf.originEof ? "yes" : "no", monospaced: true)
                                .help("Whether the local app (Client) or remote server (Origin) sent a clean TCP end-of-file before the error.")
                        }
                    }
                }

                // Directional Byte Breakdown Card
                InspectorSectionCard(title: "Directional Byte Breakdown", systemImage: "arrow.up.arrow.down") {
                    HStack {
                        Label("↑ Sent \(ByteFormatter.format(row.requestBytes))", systemImage: "arrow.up.right")
                            .font(.caption.bold().monospacedDigit())
                            .foregroundStyle(.orange)
                        Spacer()
                        Label("↓ Received \(ByteFormatter.format(row.responseBytes))", systemImage: "arrow.down.left")
                            .font(.caption.bold().monospacedDigit())
                            .foregroundStyle(.blue)
                    }

                    GeometryReader { geo in
                        let width = max(geo.size.width, 1)
                        if row.totalBytes == 0 {
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(.quaternary)
                        } else if row.requestBytes > 0 && row.responseBytes > 0 {
                            let spacing: CGFloat = 2
                            let available = max(width - spacing, 1)
                            let minSeg = min(4.0, available / 2.0)
                            let sentWidth = min(available - minSeg, max(minSeg, available * sentRatio))
                            let recvWidth = max(minSeg, available - sentWidth)
                            HStack(spacing: spacing) {
                                RoundedRectangle(cornerRadius: 4, style: .continuous)
                                    .fill(Color.orange)
                                    .frame(width: sentWidth)
                                RoundedRectangle(cornerRadius: 4, style: .continuous)
                                    .fill(Color.blue)
                                    .frame(width: recvWidth)
                            }
                        } else if row.requestBytes > 0 {
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(Color.orange)
                        } else {
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(Color.blue)
                        }
                    }
                    .frame(height: 10)

                    HStack {
                        Text("Request state: \(row.requestState.isEmpty ? "—" : row.requestState)")
                            .help("How the HTTP body was handled by your capture profile (e.g. captured, withheld, omitted, empty).")
                        Spacer()
                        Text("Response state: \(row.responseState.isEmpty ? "—" : row.responseState)")
                            .help("How the HTTP body was handled by your capture profile (e.g. captured, withheld, omitted, empty).")
                    }
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }

                // Headers Summary
                if !row.requestHeaders.isEmpty || !row.responseHeaders.isEmpty {
                    InspectorSectionCard(title: "Headers", systemImage: "list.bullet") {
                        if !row.requestHeaders.isEmpty {
                            Text("Request Headers")
                                .font(.caption.bold())
                                .foregroundStyle(.secondary)
                            ForEach(row.requestHeaders) { h in
                                LabeledRow(h.key, value: h.value, monospaced: true)
                            }
                        }
                        if !row.responseHeaders.isEmpty {
                            if !row.requestHeaders.isEmpty { Divider() }
                            Text("Response Headers")
                                .font(.caption.bold())
                                .foregroundStyle(.secondary)
                            ForEach(row.responseHeaders) { h in
                                LabeledRow(h.key, value: h.value, monospaced: true)
                            }
                        }
                    }
                }
            }
            .padding(14)
        }
    }
}

// MARK: - Tab 3: Raw JSON

private struct RawJSONTabView: View {
    let details: String
    @Binding var copied: Bool
    @State private var resetTask: Task<Void, Never>?

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 0) {
                HStack {
                    Label("Pretty-printed exchange JSON", systemImage: "curlybraces")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button(copied ? "Copied" : "Copy JSON", systemImage: copied ? "checkmark" : "doc.on.doc") {
                        ScopedLauncher.copyToPasteboard(details)
                        copied = true
                        resetTask?.cancel()
                        resetTask = Task {
                            try? await Task.sleep(for: .seconds(2))
                            if !Task.isCancelled { copied = false }
                        }
                    }
                    .controlSize(.small)
                    .help("Copy the full pretty-printed exchange record to the clipboard.")
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)

                Divider()

                ScrollView([.vertical, .horizontal]) {
                    Text(details)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .torwaechterCard(padding: 0)
            .padding(14)
        }
        .onDisappear {
            resetTask?.cancel()
        }
    }
}

// MARK: - Reusable Shared Badges & Layout Helpers

struct VisibilityTierBadge: View {
    let tier: VisibilityTier

    var body: some View {
        Label(tier.title, systemImage: tier.systemImage)
            .font(.caption2.bold())
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(tier.color.opacity(0.16), in: Capsule())
            .foregroundStyle(tier.color)
            .help(tier.explanation)
    }
}

struct CategoryBadge: View {
    let category: String

    var body: some View {
        let color = TrafficCategory.color(for: category)
        Label(TrafficCategory.title(for: category), systemImage: TrafficCategory.icon(for: category))
            .font(.caption2.bold())
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.16), in: Capsule())
            .foregroundStyle(color)
            .help(TrafficCategory.explanation(for: category))
    }
}

private struct InspectorSectionCard<Content: View>: View {
    let title: String
    let systemImage: String
    var tint: Color? = nil
    var helpTitle: String? = nil
    var helpMessage: String? = nil
    var helpTip: String? = nil
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Label(title, systemImage: systemImage)
                    .font(.subheadline.bold())
                if let helpTitle, let helpMessage {
                    HelpPopoverButton(title: helpTitle, message: helpMessage, tip: helpTip)
                }
                Spacer()
            }
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(tint: tint, padding: 12)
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
            Spacer()
            Text(value)
                .font(monospaced ? .caption.monospaced() : .caption)
                .foregroundStyle(value == "[redacted]" ? .purple : .primary)
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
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
