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

// MARK: - Compare View

struct CompareView: View {
    @ObservedObject var model: Recorder
    @State private var sessionA: String
    @State private var sessionB: String
    @State private var routes: [CompareRouteRow]
    @State private var statsA: StatsReport
    @State private var statsB: StatsReport
    @State private var busy = false
    @State private var compareError = ""
    @State private var routeFilter = ""
    @State private var expandedRouteID: String?

    init(
        model: Recorder,
        initialSessionA: String = "",
        initialSessionB: String = "",
        initialStatsA: StatsReport = .empty,
        initialStatsB: StatsReport = .empty,
        initialRoutes: [CompareRouteRow] = []
    ) {
        self.model = model
        self._sessionA = State(initialValue: initialSessionA)
        self._sessionB = State(initialValue: initialSessionB)
        self._statsA = State(initialValue: initialStatsA)
        self._statsB = State(initialValue: initialStatsB)
        self._routes = State(initialValue: initialRoutes)
    }

    private var summary: CompareSummary {
        CompareSummary.build(statsA: statsA, statsB: statsB, routes: routes)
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
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                // Session Picker Bar
                HStack(spacing: 10) {
                    Picker("Session A", selection: $sessionA) {
                        Text("Select Session A").tag("")
                        ForEach(model.sessions, id: \.self) { Text($0).tag($0) }
                    }
                    .frame(maxWidth: 230)

                    Image(systemName: "arrow.right")
                        .foregroundStyle(.secondary)

                    Picker("Session B", selection: $sessionB) {
                        Text("Select Session B").tag("")
                        ForEach(model.sessions, id: \.self) { Text($0).tag($0) }
                    }
                    .frame(maxWidth: 230)

                    Button("Compare", systemImage: "arrow.left.arrow.right") {
                        runCompare()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy || sessionA.isEmpty || sessionB.isEmpty)

                    if busy {
                        ProgressView().controlSize(.small)
                    }
                    Spacer()
                }
                .padding(10)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .strokeBorder(.separator.opacity(0.6), lineWidth: 0.75)
                )

                if !compareError.isEmpty {
                    Text(compareError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                if routes.isEmpty && statsA.records == 0 && statsB.records == 0 {
                    ContentUnavailableView(
                        "Compare Two Sessions",
                        systemImage: "arrow.left.arrow.right",
                        description: Text("Choose Session A and Session B to compare directional traffic deltas, newly contacted hosts, and per-route field stability.")
                    )
                    .padding(.vertical, 32)
                } else {
                    // Top Delta Summary Cards
                    LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4), spacing: 10) {
                        DeltaMetricCard(
                            title: "Outgoing Δ",
                            value: ByteFormatter.signedDelta(summary.outboundDelta),
                            subtitle: "\(ByteFormatter.format(summary.outboundA)) → \(ByteFormatter.format(summary.outboundB))",
                            tint: summary.outboundDelta > 0 ? .orange : .green
                        )
                        DeltaMetricCard(
                            title: "Incoming Δ",
                            value: ByteFormatter.signedDelta(summary.inboundDelta),
                            subtitle: "\(ByteFormatter.format(summary.inboundA)) → \(ByteFormatter.format(summary.inboundB))",
                            tint: .blue
                        )
                        DeltaMetricCard(
                            title: "Newly Contacted Hosts",
                            value: "\(summary.newlyContactedHosts.count)",
                            subtitle: summary.newlyContactedHosts.isEmpty
                                ? "No new hosts in Session B"
                                : summary.newlyContactedHosts.prefix(2).joined(separator: ", "),
                            tint: summary.newlyContactedHosts.isEmpty ? .green : .purple
                        )
                        DeltaMetricCard(
                            title: "Findings Δ",
                            value: (summary.findingsDelta > 0 ? "+" : "") + "\(summary.findingsDelta)",
                            subtitle: "\(summary.findingsA) → \(summary.findingsB) matches",
                            tint: summary.findingsDelta > 0 ? .orange : .green
                        )
                    }

                    // Newly Contacted Hosts Banner
                    if !summary.newlyContactedHosts.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Label("Newly Appearing Hosts in Session B", systemImage: "sparkles")
                                .font(.caption.bold())
                                .foregroundStyle(.purple)
                            FlowChipLayout(spacing: 6) {
                                ForEach(summary.newlyContactedHosts, id: \.self) { host in
                                    Text(host)
                                        .font(.caption.bold().monospaced())
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(Color.purple.opacity(0.18), in: Capsule())
                                        .foregroundStyle(.purple)
                                }
                            }
                        }
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .fill(Color.purple.opacity(0.10))
                                .allowsHitTesting(false)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .strokeBorder(Color.purple.opacity(0.4), lineWidth: 0.75)
                        )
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
                                    AxisValueLabel {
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
                        .padding(12)
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .strokeBorder(.separator.opacity(0.6), lineWidth: 0.75)
                        )
                    }

                    // Route-Grouped Field Stability Table
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Route-Grouped Field Stability")
                                    .font(.headline)
                                Text("Stable fields stay constant across sessions (potential persistent identifiers); changed values vary across runs.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            TextField("Search routes or fields", text: $routeFilter)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 210)
                        }

                        // Color Legend
                        HStack(spacing: 8) {
                            StabilityLegendChip(label: "stable", color: .orange)
                            StabilityLegendChip(label: "changed", color: .green)
                            StabilityLegendChip(label: "added", color: .blue)
                            StabilityLegendChip(label: "removed", color: .red)
                            StabilityLegendChip(label: "withheld", color: .secondary)
                        }

                        if filteredRoutes.isEmpty {
                            Text("No routes match the current search.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.vertical, 8)
                        } else {
                            VStack(spacing: 8) {
                                ForEach(filteredRoutes) { row in
                                    RouteStabilityCard(
                                        row: row,
                                        isExpanded: expandedRouteID == row.id || (expandedRouteID == nil && row.totalFields <= 20),
                                        onToggle: {
                                            expandedRouteID = (expandedRouteID == row.id) ? nil : row.id
                                        }
                                    )
                                }
                            }
                        }
                    }
                    .padding(12)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10)
                            .strokeBorder(.separator.opacity(0.6), lineWidth: 0.75)
                    )
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            if sessionA.isEmpty { sessionA = model.sessions.first ?? "" }
            if sessionB.isEmpty { sessionB = model.sessions.dropFirst().first ?? model.sessions.first ?? "" }
        }
    }

    private func runCompare() {
        let a = sessionA
        let b = sessionB
        guard !a.isEmpty, !b.isEmpty else { return }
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
    let value: String
    let subtitle: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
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
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(.separator.opacity(0.6), lineWidth: 0.75)
        )
    }
}

private struct StabilityLegendChip: View {
    let label: String
    let color: Color

    var body: some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(label).font(.caption2.bold())
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(color.opacity(0.14), in: Capsule())
        .foregroundStyle(color)
    }
}

private struct RouteStabilityCard: View {
    let row: CompareRouteRow
    let isExpanded: Bool
    let onToggle: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button(action: onToggle) {
                HStack(spacing: 8) {
                    Text(row.method)
                        .font(.caption2.bold().monospaced())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.15), in: RoundedRectangle(cornerRadius: 4))
                        .foregroundStyle(Color.accentColor)
                    Text(row.hostAndPath)
                        .font(.caption.bold().monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer()
                    Text("\(row.requestsA) → \(row.requestsB) req")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Text("\(ByteFormatter.format(row.bytesA)) → \(ByteFormatter.format(row.bytesB))")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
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
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.65), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(.separator.opacity(0.5), lineWidth: 0.75)
        )
    }
}

private struct FieldStabilityBadge: View {
    let field: String
    let kind: String
    let color: Color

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
    }
}
