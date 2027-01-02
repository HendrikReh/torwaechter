import Charts
import SwiftUI

// MARK: - Compare Computation Helpers

struct HostDeltaEntry: Identifiable, Sendable, Equatable {
    let host: String
    let bytesA: Int
    let bytesB: Int
    let isNewInB: Bool

    var id: String { host }
    var maxBytes: Int { max(bytesA, bytesB) }
}

private struct HostDeltaBarPoint: Identifiable {
    let id: String
    let host: String
    let slot: String
    let sessionLabel: String
    let bytes: Int
    let isNew: Bool
}

struct CompareSummary: Sendable, Equatable {
    let outboundA: Int
    let outboundB: Int
    let inboundA: Int
    let inboundB: Int
    let findingsA: Int
    let findingsB: Int
    let newlyContactedHosts: [String]
    let hostDeltas: [HostDeltaEntry]

    var outboundDelta: Int { outboundB - outboundA }
    var inboundDelta: Int { inboundB - inboundA }
    var findingsDelta: Int { findingsB - findingsA }

    static func build(statsA: StatsReport, statsB: StatsReport, routes: [CompareRouteRow]) -> CompareSummary {
        let hostsA = Set(statsA.hosts.map(\.host))
        let hostsB = Set(statsB.hosts.map(\.host))
        let newHosts = hostsB.subtracting(hostsA).sorted()

        var mapA: [String: Int] = [:]
        var mapB: [String: Int] = [:]
        for h in statsA.hosts { mapA[h.host] = h.totalBytes }
        for h in statsB.hosts { mapB[h.host] = h.totalBytes }

        // Fall back to route byte totals if stats are empty (e.g. compare-only fixtures)
        if mapA.isEmpty && mapB.isEmpty {
            for r in routes {
                mapA[r.host, default: 0] += r.bytesA
                mapB[r.host, default: 0] += r.bytesB
            }
        }

        let allHosts = Set(mapA.keys).union(mapB.keys)
        let deltas = allHosts.map { host -> HostDeltaEntry in
            let a = mapA[host] ?? 0
            let b = mapB[host] ?? 0
            return HostDeltaEntry(host: host, bytesA: a, bytesB: b, isNewInB: a == 0 && b > 0)
        }
        .sorted { $0.maxBytes > $1.maxBytes }

        let finalNewHosts = !newHosts.isEmpty
            ? newHosts
            : deltas.filter(\.isNewInB).map(\.host).sorted()

        return CompareSummary(
            outboundA: statsA.outboundBytes,
            outboundB: statsB.outboundBytes,
            inboundA: statsA.inboundBytes,
            inboundB: statsB.inboundBytes,
            findingsA: statsA.totalFindings,
            findingsB: statsB.totalFindings,
            newlyContactedHosts: finalNewHosts,
            hostDeltas: Array(deltas.prefix(12))
        )
    }
}

// MARK: - In-Session Request Turn Diff Model

enum CompareMode: String, CaseIterable, Sendable, Identifiable {
    case sessions
    case turnDiff

    var id: String { rawValue }

    var title: String {
        switch self {
        case .sessions: "Sessions (A vs B)"
        case .turnDiff: "Request Turn Diff"
        }
    }
}

struct FieldDeltaItem: Identifiable, Sendable, Equatable {
    let id: String
    let key: String
    let oldValue: String?
    let newValue: String?
}

struct LLMTurnMessagePreview: Identifiable, Sendable, Equatable {
    let id: Int
    let role: String
    let preview: String
}

struct ExchangeDiff: Sendable, Equatable {
    let older: Row
    let newer: Row
    let requestBytesDelta: Int
    let responseBytesDelta: Int
    let durationDeltaMs: Int
    let addedHeaders: [FieldDeltaItem]
    let removedHeaders: [FieldDeltaItem]
    let changedHeaders: [FieldDeltaItem]
    let addedQuery: [FieldDeltaItem]
    let removedQuery: [FieldDeltaItem]
    let changedQuery: [FieldDeltaItem]
    let addedBodyFields: [FieldDeltaItem]
    let removedBodyFields: [FieldDeltaItem]
    let changedBodyFields: [FieldDeltaItem]
    let llmMessageGrowth: Int?
    let newLLMMessages: [LLMTurnMessagePreview]
    let addedTools: [String]
    let removedTools: [String]
    let systemPromptChanged: Bool?

    var totalFieldChanges: Int {
        addedHeaders.count + removedHeaders.count + changedHeaders.count
            + addedQuery.count + removedQuery.count + changedQuery.count
            + addedBodyFields.count + removedBodyFields.count + changedBodyFields.count
    }

    private static func truncate(_ value: String, limit: Int = 240) -> String {
        if value.count <= limit { return value }
        return String(value.prefix(limit)) + "…"
    }

    private static func diffMaps(
        oldMap: [String: String],
        newMap: [String: String],
        prefix: String
    ) -> (added: [FieldDeltaItem], removed: [FieldDeltaItem], changed: [FieldDeltaItem]) {
        var added: [FieldDeltaItem] = []
        var removed: [FieldDeltaItem] = []
        var changed: [FieldDeltaItem] = []
        for key in Set(oldMap.keys).union(newMap.keys).sorted() {
            switch (oldMap[key], newMap[key]) {
            case (nil, let newVal?):
                added.append(FieldDeltaItem(id: "\(prefix)+:\(key)", key: key, oldValue: nil, newValue: truncate(newVal)))
            case (let oldVal?, nil):
                removed.append(FieldDeltaItem(id: "\(prefix)-:\(key)", key: key, oldValue: truncate(oldVal), newValue: nil))
            case (let oldVal?, let newVal?) where oldVal != newVal:
                changed.append(FieldDeltaItem(id: "\(prefix)~:\(key)", key: key, oldValue: truncate(oldVal), newValue: truncate(newVal)))
            default:
                break
            }
        }
        return (added, removed, changed)
    }

    private static func pairMap(_ pairs: [KeyValuePair]) -> [String: String] {
        var map: [String: String] = [:]
        for pair in pairs {
            if let existing = map[pair.key] {
                map[pair.key] = existing + ", " + pair.value
            } else {
                map[pair.key] = pair.value
            }
        }
        return map
    }

    private static func bodyMap(_ body: JSONValue?) -> [String: String] {
        guard let body else { return [:] }
        var map: [String: String] = [:]
        for entry in body.flattened() {
            map[entry.keyPath] = entry.value
        }
        return map
    }

    private static func extractToolNames(from body: JSONValue?) -> [String] {
        guard case .object(let obj) = body, case .array(let tools) = obj["tools"] else { return [] }
        var names: [String] = []
        for item in tools {
            if case .object(let toolObj) = item {
                if case .string(let name) = toolObj["name"] {
                    names.append(name)
                } else if case .object(let fn) = toolObj["function"], case .string(let name) = fn["name"] {
                    names.append(name)
                }
            }
        }
        return names
    }

    private static func previewMessage(_ value: JSONValue, index: Int) -> LLMTurnMessagePreview {
        guard case .object(let obj) = value else {
            return LLMTurnMessagePreview(id: index, role: "unknown", preview: truncate(value.scalarString, limit: 200))
        }
        let role: String = if case .string(let r) = obj["role"] { r } else { "unknown" }
        let contentSummary: String
        switch obj["content"] {
        case .string(let s):
            contentSummary = truncate(s, limit: 200)
        case .array(let blocks):
            var parts: [String] = []
            for block in blocks {
                if case .object(let b) = block {
                    let bType: String = if case .string(let t) = b["type"] { t } else { "block" }
                    if case .string(let text) = b["text"] {
                        parts.append(text)
                    } else if bType == "tool_use", case .string(let name) = b["name"] {
                        parts.append("[tool_use: \(name)]")
                    } else if bType == "tool_result" {
                        parts.append("[tool_result]")
                    } else {
                        parts.append("[\(bType)]")
                    }
                }
            }
            contentSummary = truncate(parts.joined(separator: " "), limit: 200)
        default:
            contentSummary = obj["content"]?.scalarString ?? ""
        }
        return LLMTurnMessagePreview(id: index, role: role, preview: contentSummary)
    }

    static func compare(older: Row, newer: Row) -> ExchangeDiff {
        let headerDiff = diffMaps(oldMap: pairMap(older.requestHeaders), newMap: pairMap(newer.requestHeaders), prefix: "h")
        let queryDiff = diffMaps(oldMap: pairMap(older.query), newMap: pairMap(newer.query), prefix: "q")
        let bodyDiff = diffMaps(oldMap: bodyMap(older.requestBody), newMap: bodyMap(newer.requestBody), prefix: "b")

        var messageGrowth: Int?
        var newMessages: [LLMTurnMessagePreview] = []
        var systemChanged: Bool?
        if case .object(let oldObj) = older.requestBody, case .object(let newObj) = newer.requestBody {
            if case .array(let oldMsgs) = oldObj["messages"], case .array(let newMsgs) = newObj["messages"] {
                messageGrowth = newMsgs.count - oldMsgs.count
                if newMsgs.count > oldMsgs.count {
                    for idx in oldMsgs.count..<newMsgs.count {
                        newMessages.append(previewMessage(newMsgs[idx], index: idx))
                    }
                }
            }
            if oldObj["system"] != nil || newObj["system"] != nil {
                systemChanged = (oldObj["system"] != newObj["system"])
            }
        }

        let oldTools = Set(extractToolNames(from: older.requestBody))
        let newTools = Set(extractToolNames(from: newer.requestBody))

        return ExchangeDiff(
            older: older,
            newer: newer,
            requestBytesDelta: newer.requestBytes - older.requestBytes,
            responseBytesDelta: newer.responseBytes - older.responseBytes,
            durationDeltaMs: newer.duration - older.duration,
            addedHeaders: headerDiff.added,
            removedHeaders: headerDiff.removed,
            changedHeaders: headerDiff.changed,
            addedQuery: queryDiff.added,
            removedQuery: queryDiff.removed,
            changedQuery: queryDiff.changed,
            addedBodyFields: bodyDiff.added,
            removedBodyFields: bodyDiff.removed,
            changedBodyFields: bodyDiff.changed,
            llmMessageGrowth: messageGrowth,
            newLLMMessages: newMessages,
            addedTools: newTools.subtracting(oldTools).sorted(),
            removedTools: oldTools.subtracting(newTools).sorted(),
            systemPromptChanged: systemChanged
        )
    }
}

// MARK: - Compare View

struct CompareView: View {
    @ObservedObject var model: Recorder
    var onStartRecording: (() -> Void)? = nil

    @State private var mode: CompareMode = .sessions
    @State private var olderRowID = ""
    @State private var newerRowID = ""
    @State private var sessionA: String
    @State private var sessionB: String
    @State private var routes: [CompareRouteRow]
    @State private var statsA: StatsReport
    @State private var statsB: StatsReport
    @State private var busy = false
    @State private var compareError = ""
    @State private var routeFilter = ""
    @State private var expandedRoutes: Set<String>

    private let hasPreloadedData: Bool

    init(
        model: Recorder,
        initialSessionA: String = "",
        initialSessionB: String = "",
        initialStatsA: StatsReport = .empty,
        initialStatsB: StatsReport = .empty,
        initialRoutes: [CompareRouteRow] = [],
        onStartRecording: (() -> Void)? = nil
    ) {
        self.model = model
        self.onStartRecording = onStartRecording
        self._sessionA = State(initialValue: initialSessionA)
        self._sessionB = State(initialValue: initialSessionB)
        self._statsA = State(initialValue: initialStatsA)
        self._statsB = State(initialValue: initialStatsB)
        self._routes = State(initialValue: initialRoutes)
        self._expandedRoutes = State(initialValue: Set(initialRoutes.filter { $0.totalFields <= 20 }.map(\.id)))
        self.hasPreloadedData = !initialRoutes.isEmpty || initialStatsA.records > 0 || initialStatsB.records > 0
    }

    private var summary: CompareSummary {
        CompareSummary.build(statsA: statsA, statsB: statsB, routes: routes)
    }

    private var isSameSessionSelected: Bool {
        !sessionA.isEmpty && sessionA == sessionB
    }

    private var canCompare: Bool {
        !busy && !sessionA.isEmpty && !sessionB.isEmpty && sessionA != sessionB
    }

    private var filteredRoutes: [CompareRouteRow] {
        let q = routeFilter.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return routes }
        return routes.filter { r in
            r.route.lowercased().contains(q)
                || r.stable.contains(where: { $0.lowercased().contains(q) })
                || r.changed.contains(where: { $0.lowercased().contains(q) })
                || r.added.contains(where: { $0.lowercased().contains(q) })
                || r.removed.contains(where: { $0.lowercased().contains(q) })
                || r.withheld.contains(where: { $0.lowercased().contains(q) })
        }
    }

    private var chartPoints: [HostDeltaBarPoint] {
        var pts: [HostDeltaBarPoint] = []
        for entry in summary.hostDeltas {
            pts.append(HostDeltaBarPoint(
                id: "\(entry.host)-A",
                host: entry.host,
                slot: "A",
                sessionLabel: "Session A",
                bytes: entry.bytesA,
                isNew: false
            ))
            pts.append(HostDeltaBarPoint(
                id: "\(entry.host)-B",
                host: entry.host,
                slot: "B",
                sessionLabel: entry.isNewInB ? "Session B (New Host)" : "Session B",
                bytes: entry.bytesB,
                isNew: entry.isNewInB
            ))
        }
        return pts
    }

    var body: some View {
        VStack(spacing: 0) {
            // Mode Switcher Bar
            HStack(spacing: 12) {
                Picker("Compare mode", selection: $mode) {
                    ForEach(CompareMode.allCases) { item in
                        Text(item.title).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 320)

                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)
            .padding(.bottom, 6)
            .background(.bar)

            if mode == .turnDiff {
                turnDiffBody
            } else {
                sessionCompareBody
            }
        }
        .onAppear {
            if !hasPreloadedData {
                syncDefaultSessions()
            }
            preselectLatestTurnsIfNeeded()
        }
        .onChange(of: model.sessions) { _, _ in
            if !hasPreloadedData {
                syncDefaultSessions()
            }
        }
        .onChange(of: model.rows) { _, _ in
            preselectLatestTurnsIfNeeded()
        }
    }

    private var turnCandidates: [Row] {
        model.visibleRows.filter { $0.visibilityTier == .inspected }
    }

    private var selectedTurnDiff: ExchangeDiff? {
        guard !olderRowID.isEmpty, !newerRowID.isEmpty, olderRowID != newerRowID,
              let older = turnCandidates.first(where: { $0.id == olderRowID }),
              let newer = turnCandidates.first(where: { $0.id == newerRowID }) else {
            return nil
        }
        return ExchangeDiff.compare(older: older, newer: newer)
    }

    private func preselectLatestTurnsIfNeeded() {
        let candidates = turnCandidates
        let llmPosts = candidates.filter { $0.method.uppercased() == "POST" && ($0.path.contains("/messages") || $0.requestBody != nil) }
        let pool = llmPosts.count >= 2 ? llmPosts : candidates
        guard pool.count >= 2 else { return }
        if newerRowID.isEmpty || !candidates.contains(where: { $0.id == newerRowID }) {
            newerRowID = pool[0].id
        }
        if olderRowID.isEmpty || !candidates.contains(where: { $0.id == olderRowID }) || olderRowID == newerRowID {
            olderRowID = pool[1].id
        }
    }

    private func turnLabel(for row: Row) -> String {
        let timeText = Date(timeIntervalSince1970: Double(row.time) / 1000.0)
            .formatted(date: .omitted, time: .standard)
        return "\(timeText) · \(row.method) \(row.host)\(row.path) (\(ByteFormatter.format(row.requestBytes)))"
    }

    private var turnDiffBody: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    Picker("Older turn", selection: $olderRowID) {
                        Text("Select Older Request").tag("")
                        ForEach(turnCandidates) { row in
                            Text(turnLabel(for: row)).tag(row.id)
                        }
                    }
                    .frame(maxWidth: 320)

                    Button {
                        swap(&olderRowID, &newerRowID)
                    } label: {
                        Image(systemName: "arrow.left.arrow.right")
                    }
                    .buttonStyle(.borderless)
                    .disabled(olderRowID.isEmpty && newerRowID.isEmpty)

                    Picker("Newer turn", selection: $newerRowID) {
                        Text("Select Newer Request").tag("")
                        ForEach(turnCandidates) { row in
                            Text(turnLabel(for: row)).tag(row.id)
                        }
                    }
                    .frame(maxWidth: 320)

                    Button("Latest 2 Turns") {
                        olderRowID = ""
                        newerRowID = ""
                        preselectLatestTurnsIfNeeded()
                    }
                    .disabled(turnCandidates.count < 2)
                    Spacer()
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(.bar)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let diff = selectedTurnDiff {
                        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12), count: 4), spacing: 12) {
                            DeltaMetricCard(
                                title: "Request Size Δ",
                                systemImage: "arrow.up.right",
                                value: ByteFormatter.signedDelta(diff.requestBytesDelta),
                                subtitle: "\(ByteFormatter.format(diff.older.requestBytes)) → \(ByteFormatter.format(diff.newer.requestBytes))",
                                tint: diff.requestBytesDelta > 0 ? .orange : .green
                            )
                            DeltaMetricCard(
                                title: "Response Size Δ",
                                systemImage: "arrow.down.left",
                                value: ByteFormatter.signedDelta(diff.responseBytesDelta),
                                subtitle: "\(ByteFormatter.format(diff.older.responseBytes)) → \(ByteFormatter.format(diff.newer.responseBytes))",
                                tint: .blue
                            )
                            DeltaMetricCard(
                                title: "Latency Δ",
                                systemImage: "clock",
                                value: "\(diff.durationDeltaMs >= 0 ? "+" : "")\(diff.durationDeltaMs) ms",
                                subtitle: "\(diff.older.duration) ms → \(diff.newer.duration) ms",
                                tint: .secondary
                            )
                            DeltaMetricCard(
                                title: "Field Changes",
                                systemImage: "doc.badge.gearshape",
                                value: "\(diff.totalFieldChanges)",
                                subtitle: diff.llmMessageGrowth.map { "\($0 >= 0 ? "+" : "")\($0) messages" } ?? "Headers, query & JSON",
                                tint: .purple
                            )
                        }

                        if diff.llmMessageGrowth != nil || !diff.addedTools.isEmpty || !diff.removedTools.isEmpty || diff.systemPromptChanged == true {
                            VStack(alignment: .leading, spacing: 8) {
                                Label("LLM Conversation & Tool Loop Delta", systemImage: "sparkles")
                                    .font(.subheadline.bold())
                                if let growth = diff.llmMessageGrowth {
                                    Text("Messages delta: \(growth >= 0 ? "+" : "")\(growth) · System prompt: \(diff.systemPromptChanged == true ? "Changed" : "Unchanged")")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                if !diff.addedTools.isEmpty {
                                    Text("Added tools: \(diff.addedTools.joined(separator: ", "))")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.green)
                                }
                                if !diff.removedTools.isEmpty {
                                    Text("Removed tools: \(diff.removedTools.joined(separator: ", "))")
                                        .font(.caption.monospaced())
                                        .foregroundStyle(.red)
                                }
                                ForEach(diff.newLLMMessages) { msg in
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("#\(msg.id) · \(msg.role)")
                                            .font(.caption2.bold().monospaced())
                                            .foregroundStyle(msg.role == "user" ? .blue : .green)
                                        Text(msg.preview)
                                            .font(.caption.monospaced())
                                            .textSelection(.enabled)
                                            .lineLimit(4)
                                    }
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 6))
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .torwaechterCard(tint: .accentColor, padding: 12)
                        }

                        TurnDiffSectionCard(title: "Added Fields", items: diff.addedHeaders + diff.addedQuery + diff.addedBodyFields, tint: .green)
                        TurnDiffSectionCard(title: "Changed Fields", items: diff.changedHeaders + diff.changedQuery + diff.changedBodyFields, tint: .orange)
                        TurnDiffSectionCard(title: "Removed Fields", items: diff.removedHeaders + diff.removedQuery + diff.removedBodyFields, tint: .red)
                    } else {
                        ContentUnavailableView {
                            Label("Compare Two Requests in This Session", systemImage: "doc.on.doc")
                        } description: {
                            Text("Record at least two inspected requests (for example consecutive POST /v1/messages turns) to inspect added messages, tool changes, and header or JSON diffs.")
                        }
                        .padding(.vertical, 32)
                    }
                }
                .padding(16)
            }
        }
    }

    private var sessionCompareBody: some View {
        VStack(spacing: 0) {
            // Pinned Session A ↔ Session B Picker Bar
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    Picker("Session A", selection: $sessionA) {
                        Text("Select Session A").tag("")
                        ForEach(model.sessions, id: \.self) { Text($0).tag($0) }
                    }
                    .frame(maxWidth: 230)
                    .help("Baseline session (before)")

                    Button {
                        swap(&sessionA, &sessionB)
                    } label: {
                        Image(systemName: "arrow.left.arrow.right")
                    }
                    .buttonStyle(.borderless)
                    .disabled(sessionA.isEmpty && sessionB.isEmpty)
                    .help("Swap Session A and Session B")

                    Picker("Session B", selection: $sessionB) {
                        Text("Select Session B").tag("")
                        ForEach(model.sessions, id: \.self) { Text($0).tag($0) }
                    }
                    .frame(maxWidth: 230)
                    .help("Comparison session (after)")

                    Button("Compare", systemImage: "arrow.left.arrow.right") {
                        runCompare()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canCompare)

                    if busy {
                        ProgressView().controlSize(.small)
                    }
                    Spacer()
                }

                if isSameSessionSelected {
                    Label("Select two different sessions to compare changes.", systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background(.bar)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if !compareError.isEmpty {
                        Text(compareError)
                            .font(.caption)
                            .foregroundStyle(.red)
                    }

                    if routes.isEmpty && statsA.records == 0 && statsB.records == 0 {
                        if model.sessions.count < 2 && !hasPreloadedData {
                            ContentUnavailableView {
                                Label("Need 2 Sessions to Compare", systemImage: "arrow.left.arrow.right")
                            } description: {
                                let count = model.sessions.count
                                Text("You have \(count) recorded session\(count == 1 ? "" : "s"). Record at least two sessions to compare directional traffic deltas, newly contacted hosts, and per-route field stability.")
                            } actions: {
                                if let onStartRecording {
                                    Button("Record New Session…", action: onStartRecording)
                                        .buttonStyle(.borderedProminent)
                                }
                            }
                            .padding(.vertical, 32)
                        } else {
                            ContentUnavailableView {
                                Label("Compare Two Sessions", systemImage: "arrow.left.arrow.right")
                            } description: {
                                Text("Choose Session A and Session B to compare directional traffic deltas, newly contacted hosts, and per-route field stability.")
                            } actions: {
                                Button("Compare Selected Sessions", systemImage: "arrow.left.arrow.right") {
                                    runCompare()
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(!canCompare)
                            }
                            .padding(.vertical, 32)
                        }
                    } else {
                        // Top Delta Summary Cards
                        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12), count: 4), spacing: 12) {
                            DeltaMetricCard(
                                title: "Outgoing Δ",
                                systemImage: "arrow.up.right",
                                value: ByteFormatter.signedDelta(summary.outboundDelta),
                                subtitle: "\(ByteFormatter.format(summary.outboundA)) → \(ByteFormatter.format(summary.outboundB))",
                                tint: summary.outboundDelta > 0 ? .orange : .green
                            )
                            .help("Change in outgoing bytes from Session A to Session B (B − A).")

                            DeltaMetricCard(
                                title: "Incoming Δ",
                                systemImage: "arrow.down.left",
                                value: ByteFormatter.signedDelta(summary.inboundDelta),
                                subtitle: "\(ByteFormatter.format(summary.inboundA)) → \(ByteFormatter.format(summary.inboundB))",
                                tint: .blue
                            )
                            .help("Change in incoming bytes from Session A to Session B (B − A).")

                            DeltaMetricCard(
                                title: "Newly Contacted Hosts",
                                systemImage: "sparkles",
                                value: "\(summary.newlyContactedHosts.count)",
                                subtitle: summary.newlyContactedHosts.isEmpty
                                    ? "No new hosts in Session B"
                                    : summary.newlyContactedHosts.prefix(2).joined(separator: ", "),
                                tint: summary.newlyContactedHosts.isEmpty ? .green : .purple
                            )
                            .help("Hosts seen in Session B that were never contacted during Session A.")

                            DeltaMetricCard(
                                title: "Findings Δ",
                                systemImage: "exclamationmark.shield.fill",
                                value: (summary.findingsDelta > 0 ? "+" : "") + "\(summary.findingsDelta)",
                                subtitle: "\(summary.findingsA) → \(summary.findingsB) matches",
                                tint: summary.findingsDelta > 0 ? .orange : .green
                            )
                            .help("Change in privacy rule matches from Session A to Session B.")
                        }

                        // Newly Contacted Hosts Banner
                        if !summary.newlyContactedHosts.isEmpty {
                            VStack(alignment: .leading, spacing: 8) {
                                Label("Newly Appearing Hosts in Session B", systemImage: "sparkles")
                                    .font(.caption.bold())
                                    .foregroundStyle(.purple)
                                FlowChipLayout(spacing: 6) {
                                    ForEach(summary.newlyContactedHosts, id: \.self) { host in
                                        let isActive = routeFilter.trimmingCharacters(in: .whitespacesAndNewlines)
                                            .caseInsensitiveCompare(host) == .orderedSame
                                        Button {
                                            routeFilter = isActive ? "" : host
                                        } label: {
                                            HStack(spacing: 4) {
                                                Text(host)
                                                    .font(.caption.bold().monospaced())
                                                if isActive {
                                                    Image(systemName: "xmark.circle.fill")
                                                        .font(.caption2)
                                                }
                                            }
                                            .padding(.horizontal, 8)
                                            .padding(.vertical, 4)
                                            .background(
                                                Color.purple.opacity(isActive ? 0.3 : 0.18),
                                                in: Capsule()
                                            )
                                            .foregroundStyle(.purple)
                                            .overlay(
                                                Capsule()
                                                    .strokeBorder(isActive ? Color.purple.opacity(0.75) : Color.clear, lineWidth: 1)
                                            )
                                        }
                                        .buttonStyle(.plain)
                                        .help("New in Session B. Click to filter routes below to \(host).")
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .torwaechterCard(tint: .purple, padding: 12)
                        }

                        // Side-by-Side Host Delta Chart
                        if !summary.hostDeltas.isEmpty {
                            VStack(alignment: .leading, spacing: 10) {
                                Text("Host Traffic Delta (Session A vs Session B)")
                                    .font(.headline)
                                Chart(chartPoints) { pt in
                                    BarMark(
                                        x: .value("Bytes", pt.bytes),
                                        y: .value("Host", pt.host)
                                    )
                                    .position(by: .value("Slot", pt.slot))
                                    .foregroundStyle(by: .value("Session", pt.sessionLabel))
                                    .cornerRadius(3)
                                }
                                .chartForegroundStyleScale([
                                    "Session A": Color.secondary.opacity(0.65),
                                    "Session B": Color.blue,
                                    "Session B (New Host)": Color.purple
                                ])
                                .chartXAxis {
                                    AxisMarks(values: .automatic(desiredCount: 4)) { value in
                                        AxisGridLine()
                                        AxisValueLabel {
                                            if let bytes = value.as(Int.self) {
                                                Text(ByteFormatter.format(bytes))
                                                    .font(.caption2.monospacedDigit())
                                            }
                                        }
                                    }
                                }
                                .chartYAxis {
                                    AxisMarks(preset: .aligned, position: .leading) { value in
                                        AxisValueLabel(centered: true) {
                                            if let host = value.as(String.self) {
                                                Text(host)
                                                    .font(.caption.monospaced())
                                                    .lineLimit(1)
                                            }
                                        }
                                    }
                                }
                                .chartLegend(position: .bottom, alignment: .leading)
                                .frame(height: CGFloat(max(160, summary.hostDeltas.count * 38 + 40)))
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .torwaechterCard()
                        }

                        // Route-Grouped Field Stability Table
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text("Route-Grouped Field Stability")
                                            .font(.headline)
                                        HelpPopoverButton(
                                            title: "Why 'Stable' Is Orange",
                                            message: "Compares fields sent to the same endpoint across Session A and Session B. Stable (orange) fields kept the exact same value across sessions—a common sign of persistent device, account, or tracking IDs. Changed (green) values varied between runs. Added (blue) appeared only in Session B; Removed (red) appeared only in Session A; Withheld (gray) were omitted by your capture profile."
                                        )
                                    }
                                    Text("Stable fields stay constant across sessions (potential persistent identifiers); changed values vary across runs.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                HStack(spacing: 6) {
                                    TextField("Search routes or fields", text: $routeFilter)
                                        .textFieldStyle(.roundedBorder)
                                        .frame(width: 210)
                                    if !routeFilter.isEmpty {
                                        Button {
                                            routeFilter = ""
                                        } label: {
                                            Image(systemName: "xmark.circle.fill")
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.plain)
                                        .help("Clear search")
                                    }
                                }
                            }

                            // Color Legend
                            HStack(spacing: 8) {
                                StabilityLegendChip(
                                    label: "stable",
                                    color: .orange,
                                    helpText: "Same value in both sessions (possible persistent ID)."
                                )
                                StabilityLegendChip(
                                    label: "changed",
                                    color: .green,
                                    helpText: "Value differed between sessions."
                                )
                                StabilityLegendChip(
                                    label: "added",
                                    color: .blue,
                                    helpText: "Only present in Session B."
                                )
                                StabilityLegendChip(
                                    label: "removed",
                                    color: .red,
                                    helpText: "Only present in Session A."
                                )
                                StabilityLegendChip(
                                    label: "withheld",
                                    color: .secondary,
                                    helpText: "Value omitted by capture profile; stability not compared."
                                )
                            }

                            if filteredRoutes.isEmpty {
                                HStack(spacing: 10) {
                                    Text("No routes match the current search.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    if !routeFilter.isEmpty {
                                        Button("Clear Search") {
                                            routeFilter = ""
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    }
                                }
                                .padding(.vertical, 8)
                            } else {
                                VStack(spacing: 8) {
                                    ForEach(filteredRoutes) { row in
                                        RouteStabilityCard(
                                            row: row,
                                            isExpanded: expandedRoutes.contains(row.id),
                                            onToggle: {
                                                if expandedRoutes.contains(row.id) {
                                                    expandedRoutes.remove(row.id)
                                                } else {
                                                    expandedRoutes.insert(row.id)
                                                }
                                            }
                                        )
                                    }
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .torwaechterCard()
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(Color(nsColor: .windowBackgroundColor))
        }
    }

    private func syncDefaultSessions() {
        if sessionA.isEmpty {
            sessionA = model.sessions.first ?? ""
        }
        if sessionB.isEmpty && model.sessions.count >= 2 {
            sessionB = model.sessions.first(where: { $0 != sessionA }) ?? ""
        }
    }

    private func runCompare() {
        let a = sessionA
        let b = sessionB
        guard !a.isEmpty, !b.isEmpty, a != b else { return }
        busy = true
        compareError = ""
        let allRows = model.rows
        Task {
            defer { busy = false }
            do {
                let (decodedRoutes, loadedA, loadedB) = try await Task.detached { () throws -> ([CompareRouteRow], StatsReport, StatsReport) in
                    let compareData = try Engine.read(["compare", a, b])
                    let routes = try CompareRouteRow.decode(compareData)

                    let reportA: StatsReport = (try? StatsReport.decode(Engine.read(["stats", "--session", a, "--bucket-ms", "5000"])))
                        ?? StatsReport.synthesized(from: allRows.filter { $0.session == a })
                    let reportB: StatsReport = (try? StatsReport.decode(Engine.read(["stats", "--session", b, "--bucket-ms", "5000"])))
                        ?? StatsReport.synthesized(from: allRows.filter { $0.session == b })
                    return (routes, reportA, reportB)
                }.value
                routes = decodedRoutes
                expandedRoutes = Set(decodedRoutes.filter { $0.totalFields <= 20 }.map(\.id))
                statsA = loadedA
                statsB = loadedB
            } catch {
                compareError = error.localizedDescription
            }
        }
    }
}

// MARK: - Supporting Compare Cards & Badges

private struct DeltaMetricCard: View {
    let title: String
    let systemImage: String
    let value: String
    let subtitle: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(tint)
                    .frame(width: 20, height: 20)
                    .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Text(value)
                .font(.title2.bold().monospacedDigit())
                .foregroundStyle(tint)
                .lineLimit(1)
            Text(subtitle)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(padding: 12)
    }
}

private struct StabilityLegendChip: View {
    let label: String
    let color: Color
    let helpText: String

    var body: some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(label).font(.caption2.bold())
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(color.opacity(0.14), in: Capsule())
        .foregroundStyle(color)
        .help(helpText)
    }
}

private struct RouteStabilityCard: View {
    let row: CompareRouteRow
    let isExpanded: Bool
    let onToggle: () -> Void

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        VStack(alignment: .leading, spacing: 8) {
            Button(action: onToggle) {
                HStack(spacing: 8) {
                    HTTPMethodBadge(method: row.method)
                    Text(row.hostAndPath)
                        .font(.caption.bold().monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                    Text("\(row.requestsA) → \(row.requestsB) req")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .help("Session A → Session B request count")
                    Text("\(ByteFormatter.format(row.bytesA)) → \(ByteFormatter.format(row.bytesB))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .help("Session A → Session B total bytes")
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if isExpanded {
                if row.totalFields == 0 {
                    Text("No query fields observed on this route.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                } else {
                    FlowChipLayout(spacing: 5) {
                        ForEach(row.stable, id: \.self) { field in
                            FieldStabilityBadge(field: field, kind: "stable", color: .orange)
                        }
                        ForEach(row.changed, id: \.self) { field in
                            FieldStabilityBadge(field: field, kind: "changed", color: .green)
                        }
                        ForEach(row.added, id: \.self) { field in
                            FieldStabilityBadge(field: field, kind: "added", color: .blue)
                        }
                        ForEach(row.removed, id: \.self) { field in
                            FieldStabilityBadge(field: field, kind: "removed", color: .red)
                        }
                        ForEach(row.withheld, id: \.self) { field in
                            FieldStabilityBadge(field: field, kind: "withheld", color: .secondary)
                        }
                    }
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.65), in: shape)
        .overlay(
            shape.strokeBorder(.separator.opacity(0.5), lineWidth: 0.75)
        )
    }
}

private struct FieldStabilityBadge: View {
    let field: String
    let kind: String
    let color: Color

    private var helpText: String {
        switch kind {
        case "stable":
            "\(field): identical value in Session A and Session B (possible persistent ID)."
        case "changed":
            "\(field): value differed between Session A and Session B."
        case "added":
            "\(field): only present in Session B."
        case "removed":
            "\(field): only present in Session A."
        case "withheld":
            "\(field): value omitted by capture profile; stability not compared."
        default:
            "\(field): \(kind)"
        }
    }

    var body: some View {
        HStack(spacing: 4) {
            Text(field)
                .font(.caption2.bold().monospaced())
            Text(kind)
                .font(.system(size: 9, weight: .medium))
                .opacity(0.85)
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(color.opacity(0.16), in: Capsule())
        .foregroundStyle(color)
        .help(helpText)
    }
}

private struct TurnDiffSectionCard: View {
    let title: String
    let items: [FieldDeltaItem]
    let tint: Color

    var body: some View {
        if !items.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(title)
                        .font(.subheadline.bold())
                        .foregroundStyle(tint)
                    Spacer()
                    Text("\(items.count)")
                        .font(.caption.bold().monospacedDigit())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(tint.opacity(0.14), in: Capsule())
                        .foregroundStyle(tint)
                }
                Divider()
                ForEach(items.prefix(80)) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.key)
                            .font(.caption.bold().monospaced())
                        if let oldVal = item.oldValue, let newVal = item.newValue {
                            Text("- \(oldVal)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.red)
                                .textSelection(.enabled)
                            Text("+ \(newVal)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.green)
                                .textSelection(.enabled)
                        } else if let newVal = item.newValue {
                            Text("+ \(newVal)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.green)
                                .textSelection(.enabled)
                        } else if let oldVal = item.oldValue {
                            Text("- \(oldVal)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.red)
                                .textSelection(.enabled)
                        }
                    }
                    if item.id != items.prefix(80).last?.id {
                        Divider().opacity(0.35)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .torwaechterCard(padding: 12)
        }
    }
}
