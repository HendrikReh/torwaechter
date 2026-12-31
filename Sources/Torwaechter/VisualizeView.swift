import Charts
import SwiftUI

// MARK: - Chart Data Series Helpers

private struct HostFlowSegment: Identifiable {
    let id: String
    let host: String
    let series: String
    let signedBytes: Double
    let isOutbound: Bool
    let isInspected: Bool
}

private struct TimelineSegment: Identifiable {
    let id: String
    let date: Date
    let series: String
    let signedBytes: Double
}

// MARK: - Main Visualize View

struct VisualizeView: View {
    @ObservedObject var model: Recorder
    var onStartRecording: (() -> Void)?

    private var stats: StatsReport { model.effectiveStats }

    private var topHosts: [HostStat] {
        Array(stats.hosts.prefix(12))
    }

    private var hostFlowSegments: [HostFlowSegment] {
        var segments: [HostFlowSegment] = []
        for h in topHosts {
            if h.inspectedOutboundBytes > 0 {
                segments.append(HostFlowSegment(
                    id: "\(h.host)-out-insp",
                    host: h.host,
                    series: "Outgoing · Inspected",
                    signedBytes: Double(h.inspectedOutboundBytes),
                    isOutbound: true,
                    isInspected: true
                ))
            }
            if h.tunnelOutboundBytes > 0 {
                segments.append(HostFlowSegment(
                    id: "\(h.host)-out-tun",
                    host: h.host,
                    series: "Outgoing · Opaque Tunnel",
                    signedBytes: Double(h.tunnelOutboundBytes),
                    isOutbound: true,
                    isInspected: false
                ))
            }
            if h.inspectedInboundBytes > 0 {
                segments.append(HostFlowSegment(
                    id: "\(h.host)-in-insp",
                    host: h.host,
                    series: "Incoming · Inspected",
                    signedBytes: -Double(h.inspectedInboundBytes),
                    isOutbound: false,
                    isInspected: true
                ))
            }
            if h.tunnelInboundBytes > 0 {
                segments.append(HostFlowSegment(
                    id: "\(h.host)-in-tun",
                    host: h.host,
                    series: "Incoming · Opaque Tunnel",
                    signedBytes: -Double(h.tunnelInboundBytes),
                    isOutbound: false,
                    isInspected: false
                ))
            }
        }
        return segments
    }

    private var timelineSegments: [TimelineSegment] {
        var segments: [TimelineSegment] = []
        for b in stats.timeline {
            if b.inspectedOutboundBytes > 0 {
                segments.append(TimelineSegment(
                    id: "\(b.bucketMs)-out-insp",
                    date: b.date,
                    series: "Outgoing · Inspected",
                    signedBytes: Double(b.inspectedOutboundBytes)
                ))
            }
            if b.tunnelOutboundBytes > 0 {
                segments.append(TimelineSegment(
                    id: "\(b.bucketMs)-out-tun",
                    date: b.date,
                    series: "Outgoing · Opaque Tunnel",
                    signedBytes: Double(b.tunnelOutboundBytes)
                ))
            }
            if b.inspectedInboundBytes > 0 {
                segments.append(TimelineSegment(
                    id: "\(b.bucketMs)-in-insp",
                    date: b.date,
                    series: "Incoming · Inspected",
                    signedBytes: -Double(b.inspectedInboundBytes)
                ))
            }
            if b.tunnelInboundBytes > 0 {
                segments.append(TimelineSegment(
                    id: "\(b.bucketMs)-in-tun",
                    date: b.date,
                    series: "Incoming · Opaque Tunnel",
                    signedBytes: -Double(b.tunnelInboundBytes)
                ))
            }
        }
        return segments
    }

    var body: some View {
        if stats.records == 0 && model.inflight == nil && model.directSockets == nil {
            ContentUnavailableView {
                Label("No recorded traffic yet", systemImage: "chart.bar.xaxis")
            } description: {
                Text("Start a scoped recording session for Claude Code, Claude Desktop, or a custom app to visualize outgoing vs incoming data.")
            } actions: {
                if let onStartRecording {
                    Button("Record Local Session…", action: onStartRecording)
                        .buttonStyle(.borderedProminent)
                }
            }
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    // Top KPI Strip + Live In-Flight + Direct Bypass Banner
                    KPIStripView(
                        stats: stats,
                        inflight: model.inflight,
                        directSockets: model.directSockets
                    )

                    if let direct = model.directSockets {
                        DirectSocketBanner(summary: direct)
                    }

                    // Directional Host Flow Chart Card
                    HostFlowCard(
                        hosts: topHosts,
                        segments: hostFlowSegments,
                        activeFilter: model.filter,
                        onSelectHost: { host in
                            model.applyHostFilter(host)
                        }
                    )

                    // Bidirectional Timeline Chart Card
                    BidirectionalTimelineCard(
                        buckets: stats.timeline,
                        segments: timelineSegments,
                        onSelectBucket: { bucket, preferFindings, preferErrors in
                            model.selectExchange(
                                in: bucket,
                                preferringFindings: preferFindings,
                                preferringErrors: preferErrors
                            )
                        }
                    )
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
            }
            .background(Color(nsColor: .windowBackgroundColor))
        }
    }
}

// MARK: - Top KPI Strip

private struct KPIStripView: View {
    let stats: StatsReport
    let inflight: InFlightSnapshot?
    let directSockets: DirectSocketSummary?

    private var inspectedFraction: Double {
        let total = max(1, stats.inspectedTotalBytes + stats.tunnelTotalBytes)
        return Double(stats.inspectedTotalBytes) / Double(total)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4), spacing: 10) {
                KPICard(
                    title: "Outgoing",
                    symbol: "↑",
                    value: ByteFormatter.format(stats.outboundBytes),
                    subtitle: "Inspected \(ByteFormatter.format(stats.inspectedOutboundBytes)) · Tunnel \(ByteFormatter.format(stats.tunnelOutboundBytes))",
                    accent: .orange
                )
                KPICard(
                    title: "Incoming",
                    symbol: "↓",
                    value: ByteFormatter.format(stats.inboundBytes),
                    subtitle: "Inspected \(ByteFormatter.format(stats.inspectedInboundBytes)) · Tunnel \(ByteFormatter.format(stats.tunnelInboundBytes))",
                    accent: .blue
                )
                VisibilitySplitCard(
                    inspectedBytes: stats.inspectedTotalBytes,
                    tunnelBytes: stats.tunnelTotalBytes,
                    inspectedFraction: inspectedFraction,
                    records: stats.records
                )
                KPICard(
                    title: "Privacy Findings",
                    symbol: "!",
                    value: "\(stats.totalFindings)",
                    subtitle: stats.totalFindings == 0
                        ? "No rule matches in scope"
                        : "\(stats.hosts.filter { $0.findings > 0 }.count) host(s) with inferences",
                    accent: stats.totalFindings > 0 ? .orange : .green
                )
            }

            if let inflight, inflight.active > 0 {
                LiveInFlightPill(snapshot: inflight)
            }
        }
    }
}

private struct KPICard: View {
    let title: String
    let symbol: String
    let value: String
    let subtitle: String
    let accent: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Text(symbol)
                    .font(.caption.bold())
                    .foregroundStyle(accent)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            Text(value)
                .font(.title2.bold().monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text(subtitle)
                .font(.caption2)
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

private struct VisibilitySplitCard: View {
    let inspectedBytes: Int
    let tunnelBytes: Int
    let inspectedFraction: Double
    let records: Int

    var body: some View {
        let pct = Int((inspectedFraction * 100).rounded())
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Inspected vs Tunnel")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(pct)%")
                    .font(.caption.bold().monospacedDigit())
                    .foregroundStyle(.green)
            }

            GeometryReader { geo in
                let width = max(geo.size.width, 1)
                let inspWidth = (inspectedBytes + tunnelBytes == 0) ? 0 : max(4, width * inspectedFraction)
                HStack(spacing: 2) {
                    if inspWidth > 0 {
                        RoundedRectangle(cornerRadius: 4)
                            .fill(Color.green)
                            .frame(width: inspWidth)
                    }
                    RoundedRectangle(cornerRadius: 4)
                        .fill(Color.blue.opacity(0.45))
                }
            }
            .frame(height: 10)

            HStack {
                Text("Inspected \(ByteFormatter.format(inspectedBytes))")
                    .foregroundStyle(.green)
                Spacer()
                Text("\(records) reqs")
                    .foregroundStyle(.secondary)
            }
            .font(.caption2.monospacedDigit())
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

private struct LiveInFlightPill: View {
    let snapshot: InFlightSnapshot

    var body: some View {
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Circle()
                    .fill(Color.red)
                    .frame(width: 8, height: 8)
                Text("Live in-flight: \(snapshot.active) active")
                    .font(.caption.bold())
            }
            Text("↑ \(ByteFormatter.format(snapshot.outboundBytes))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.orange)
            Text("↓ \(ByteFormatter.format(snapshot.inboundBytes))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.blue)
            if let top = snapshot.hosts.first {
                Text("· \(top.host)\(top.tunnel ? " (tunnel)" : "")")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .fill(Color.red.opacity(0.12))
                .allowsHitTesting(false)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.red.opacity(0.4), lineWidth: 0.75)
        )
    }
}

struct DirectSocketBanner: View {
    let summary: DirectSocketSummary

    private var tint: Color {
        summary.totalExternal > 0 ? .orange : .green
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(systemName: summary.totalExternal > 0 ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 2) {
                Text(summary.badgeText)
                    .font(.caption.bold().monospacedDigit())
                Text("Watching \(summary.appName) (\(summary.matchedPIDCount) proc) · \(DirectSocketSummary.pollingDisclaimer)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .fill(tint.opacity(0.12))
                .allowsHitTesting(false)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(tint.opacity(0.4), lineWidth: 0.75)
        )
        .help(DirectSocketSummary.pollingDisclaimer)
    }
}

// MARK: - Directional Host Flow Chart Card

private struct HostFlowCard: View {
    let hosts: [HostStat]
    let segments: [HostFlowSegment]
    let activeFilter: String
    let onSelectHost: (String) -> Void

    private static let colorDomain = [
        "Outgoing · Inspected",
        "Outgoing · Opaque Tunnel",
        "Incoming · Inspected",
        "Incoming · Opaque Tunnel"
    ]

    private static let colorRange: [Color] = [
        .orange,
        .orange.opacity(0.42),
        .blue,
        .blue.opacity(0.42)
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Directional Host Flow")
                        .font(.headline)
                    Text("← Incoming (left) vs Outgoing (right) · solid = Inspected, tinted = Opaque Tunnel · click a host to filter")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            if hosts.isEmpty {
                Text("No destination hosts recorded in this view.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 16)
            } else {
                Chart {
                    RuleMark(x: .value("Zero", 0))
                        .foregroundStyle(.secondary.opacity(0.5))
                        .lineStyle(StrokeStyle(lineWidth: 1))

                    ForEach(segments) { seg in
                        BarMark(
                            x: .value("Bytes", seg.signedBytes),
                            y: .value("Host", seg.host)
                        )
                        .foregroundStyle(by: .value("Series", seg.series))
                        .cornerRadius(3)
                    }
                }
                .chartForegroundStyleScale(domain: Self.colorDomain, range: Self.colorRange)
                .chartXAxis {
                    AxisMarks(values: .automatic(desiredCount: 5)) { value in
                        AxisGridLine()
                        AxisValueLabel {
                            if let bytes = value.as(Double.self) {
                                let prefix = bytes > 0 ? "↑ " : (bytes < 0 ? "↓ " : "")
                                Text(prefix + ByteFormatter.format(Int(abs(bytes))))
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
                .chartOverlay { proxy in
                    GeometryReader { geo in
                        Rectangle()
                            .fill(.clear)
                            .contentShape(Rectangle())
                            .onTapGesture { location in
                                guard let plotFrame = proxy.plotFrame else { return }
                                let origin = geo[plotFrame].origin
                                let relativeY = location.y - origin.y
                                if let host: String = proxy.value(atY: relativeY) {
                                    onSelectHost(host)
                                }
                            }
                    }
                }
                .chartLegend(position: .bottom, alignment: .leading)
                .frame(height: CGFloat(max(150, hosts.count * 26 + 34)))

                Divider()

                // Clickable Host Legend & Category Badges
                VStack(spacing: 4) {
                    ForEach(hosts) { h in
                        let isSelected = activeFilter.trimmingCharacters(in: .whitespacesAndNewlines) == "host == \(h.host)"
                        Button {
                            onSelectHost(h.host)
                        } label: {
                            HStack(spacing: 8) {
                                CategoryBadge(category: h.category)
                                Text(h.host)
                                    .font(.caption.bold().monospaced())
                                    .lineLimit(1)
                                if h.findings > 0 {
                                    Text("\(h.findings) finding\(h.findings == 1 ? "" : "s")")
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.orange.opacity(0.18), in: Capsule())
                                        .foregroundStyle(.orange)
                                }
                                if h.errorRequests > 0 {
                                    Text("\(h.errorRequests) err")
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.red.opacity(0.18), in: Capsule())
                                        .foregroundStyle(.red)
                                }
                                Spacer()
                                Text("↑ \(ByteFormatter.format(h.outboundBytes))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.orange)
                                Text("↓ \(ByteFormatter.format(h.inboundBytes))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.blue)
                                Text("\(h.requests) req")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 48, alignment: .trailing)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(
                                isSelected ? Color.accentColor.opacity(0.14) : Color.clear,
                                in: RoundedRectangle(cornerRadius: 6)
                            )
                        }
                        .buttonStyle(.plain)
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

// MARK: - Bidirectional Timeline Chart Card

private struct BidirectionalTimelineCard: View {
    let buckets: [TimelineBucket]
    let segments: [TimelineSegment]
    let onSelectBucket: (TimelineBucket, Bool, Bool) -> Void

    private static let colorDomain = [
        "Outgoing · Inspected",
        "Outgoing · Opaque Tunnel",
        "Incoming · Inspected",
        "Incoming · Opaque Tunnel"
    ]

    private static let colorRange: [Color] = [
        .orange,
        .orange.opacity(0.42),
        .blue,
        .blue.opacity(0.42)
    ]

    private var annotatedBuckets: [TimelineBucket] {
        buckets.filter { $0.findings > 0 || $0.errors > 0 }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Bidirectional Traffic Timeline")
                        .font(.headline)
                    Text("Outgoing plotted above 0 (↑), Incoming plotted below 0 (↓) · markers flag privacy findings & TLS/tunnel errors")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            if buckets.isEmpty {
                Text("No timeline buckets recorded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 16)
            } else {
                Chart {
                    RuleMark(y: .value("Baseline", 0))
                        .foregroundStyle(.secondary.opacity(0.5))
                        .lineStyle(StrokeStyle(lineWidth: 1))

                    ForEach(segments) { seg in
                        BarMark(
                            x: .value("Time", seg.date),
                            y: .value("Bytes", seg.signedBytes),
                            width: .fixed(14)
                        )
                        .foregroundStyle(by: .value("Series", seg.series))
                        .cornerRadius(2)
                    }

                    ForEach(buckets.filter { $0.findings > 0 }) { bucket in
                        PointMark(
                            x: .value("Time", bucket.date),
                            y: .value("Finding", Double(bucket.outboundBytes))
                        )
                        .symbol(.diamond)
                        .symbolSize(70)
                        .foregroundStyle(.orange)
                        .annotation(position: .top, spacing: 4) {
                            Image(systemName: "exclamationmark.shield.fill")
                                .font(.caption2)
                                .foregroundStyle(.orange)
                        }
                    }

                    ForEach(buckets.filter { $0.errors > 0 }) { bucket in
                        PointMark(
                            x: .value("Time", bucket.date),
                            y: .value("Error", -Double(bucket.inboundBytes))
                        )
                        .symbol(.triangle)
                        .symbolSize(70)
                        .foregroundStyle(.red)
                        .annotation(position: .bottom, spacing: 4) {
                            Image(systemName: "xmark.octagon.fill")
                                .font(.caption2)
                                .foregroundStyle(.red)
                        }
                    }
                }
                .chartForegroundStyleScale(domain: Self.colorDomain, range: Self.colorRange)
                .chartYAxis {
                    AxisMarks(values: .automatic(desiredCount: 5)) { value in
                        AxisGridLine()
                        AxisValueLabel {
                            if let bytes = value.as(Double.self) {
                                let prefix = bytes > 0 ? "↑ " : (bytes < 0 ? "↓ " : "")
                                Text(prefix + ByteFormatter.format(Int(abs(bytes))))
                                    .font(.caption2.monospacedDigit())
                            }
                        }
                    }
                }
                .chartLegend(position: .bottom, alignment: .leading)
                .frame(height: 220)

                if !annotatedBuckets.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Jump to Timeline Event")
                            .font(.caption.bold())
                            .foregroundStyle(.secondary)
                        FlowChipLayout(spacing: 6) {
                            ForEach(annotatedBuckets) { bucket in
                                Button {
                                    onSelectBucket(bucket, bucket.findings > 0, bucket.errors > 0)
                                } label: {
                                    HStack(spacing: 5) {
                                        Text(bucket.date.formatted(date: .omitted, time: .standard))
                                            .font(.caption2.monospacedDigit())
                                        if bucket.findings > 0 {
                                            Label("\(bucket.findings)", systemImage: "exclamationmark.shield.fill")
                                                .font(.caption2.bold())
                                                .foregroundStyle(.orange)
                                        }
                                        if bucket.errors > 0 {
                                            Label("\(bucket.errors)", systemImage: "xmark.octagon.fill")
                                                .font(.caption2.bold())
                                                .foregroundStyle(.red)
                                        }
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(.quaternary.opacity(0.6), in: Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                        }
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
