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
    var onStartRecording: (() -> Void)? = nil

    init(model: Recorder, onStartRecording: (() -> Void)? = nil) {
        self.model = model
        self.onStartRecording = onStartRecording
    }

    private var stats: StatsReport { model.effectiveStats }

    private var hasActiveFilterOrScope: Bool {
        !model.filter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || model.selectedApp != nil
            || model.session != nil
    }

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
        if stats.records == 0 && model.inflight == nil {
            if hasActiveFilterOrScope {
                ContentUnavailableView {
                    Label("No matching traffic", systemImage: "line.3.horizontal.decrease.circle")
                } description: {
                    Text("No recorded exchanges match your active filter or sidebar scope.")
                } actions: {
                    Button("Clear Filter & Scope") {
                        model.filter = ""
                        model.selectedApp = nil
                        model.session = nil
                        Task { await model.reload(force: true) }
                    }
                    .buttonStyle(.borderedProminent)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(nsColor: .windowBackgroundColor))
            } else if model.running {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        WaitingForTrafficCard(
                            port: model.port,
                            launchCommand: model.scopedLaunchCommand,
                            onRunInTerminal: { model.runInScopedTerminal() }
                        )

                        if let direct = model.directSockets {
                            DirectSocketBanner(summary: direct)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 14)
                }
                .background(Color(nsColor: .windowBackgroundColor))
            } else {
                VStack(spacing: 18) {
                    Spacer(minLength: 0)
                    ContentUnavailableView {
                        Label("No recorded traffic yet", systemImage: "chart.bar.xaxis")
                    } description: {
                        Text("Start a scoped recording session for Claude for Mac, Claude Code, or a custom app to visualize outgoing vs incoming data.")
                    } actions: {
                        if let onStartRecording {
                            Button("Record Local Session…", action: onStartRecording)
                                .buttonStyle(.borderedProminent)
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    WorkflowStepStrip(activeStep: 1)
                        .frame(maxWidth: 560)
                        .torwaechterCard(padding: 12)
                    Spacer(minLength: 0)
                }
                .padding(24)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(nsColor: .windowBackgroundColor))
            }
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    // Top KPI Strip + Live In-Flight + Direct Bypass Banner
                    KPIStripView(
                        stats: stats,
                        inflight: model.inflight,
                        directSockets: model.directSockets,
                        onSelectFirstFinding: {
                            if let match = model.visibleRows.first(where: { !$0.findings.isEmpty }) {
                                model.selected = match.id
                            }
                        }
                    )

                    if let direct = model.directSockets {
                        DirectSocketBanner(summary: direct)
                    }

                    // Directional Host Flow Chart Card
                    HostFlowCard(
                        hosts: topHosts,
                        totalHostCount: stats.hosts.count,
                        segments: hostFlowSegments,
                        activeFilter: model.filter,
                        onSelectHost: { host in
                            model.applyHostFilter(host)
                        },
                        onClearHostFilter: {
                            model.filter = ""
                            Task { await model.reload(force: true) }
                        }
                    )

                    // Bidirectional Timeline Chart Card
                    BidirectionalTimelineCard(
                        buckets: stats.timeline,
                        segments: timelineSegments,
                        selectedTimestampMs: model.current?.time,
                        onSelectBucket: { bucket, preferFindings, preferErrors in
                            model.selectExchange(
                                in: bucket,
                                preferringFindings: preferFindings,
                                preferringErrors: preferErrors
                            )
                        }
                    )
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(Color(nsColor: .windowBackgroundColor))
        }
    }
}

// MARK: - Guided Workflow Strip & Live Waiting Card

private struct WorkflowStepStrip: View {
    let activeStep: Int

    var body: some View {
        HStack(spacing: 12) {
            stepItem(number: 1, title: "Start proxy", completed: activeStep > 1, active: activeStep == 1)
            Image(systemName: "chevron.right")
                .font(.caption2)
                .foregroundStyle(.tertiary)
            stepItem(number: 2, title: "Launch scoped app", completed: activeStep > 2, active: activeStep == 2)
            Image(systemName: "chevron.right")
                .font(.caption2)
                .foregroundStyle(.tertiary)
            stepItem(number: 3, title: "Inspect traffic & findings", completed: false, active: activeStep == 3)
        }
        .frame(maxWidth: .infinity)
    }

    private func stepItem(number: Int, title: String, completed: Bool, active: Bool) -> some View {
        HStack(spacing: 7) {
            TorwaechterStepBadge(
                number: number,
                accent: completed ? .green : (active ? .accentColor : .secondary)
            )
            Text(title)
                .font(.caption.weight(active ? .semibold : .medium))
                .foregroundStyle(active || completed ? .primary : .secondary)
                .lineLimit(1)
        }
    }
}

private struct WaitingForTrafficCard: View {
    let port: String
    let launchCommand: String
    let onRunInTerminal: () -> Void

    @State private var copied = false
    @State private var resetTask: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Circle()
                    .fill(Color.red)
                    .frame(width: 9, height: 9)
                Text("Listening on 127.0.0.1:\(port) — Waiting for traffic")
                    .font(.headline)
                    .monospacedDigit()
                Spacer()
            }

            WorkflowStepStrip(activeStep: 2)
                .padding(.vertical, 6)
                .padding(.horizontal, 10)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            Text("The local loopback proxy is active. Launch your target app with the scoped environment variables below to route its requests through Torwächter.")
                .font(.callout)
                .foregroundStyle(.secondary)

            Text(launchCommand)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .padding(9)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            HStack(spacing: 10) {
                Button("Run in Scoped Terminal", systemImage: "terminal", action: onRunInTerminal)
                    .buttonStyle(.borderedProminent)
                Button(copied ? "Copied!" : "Copy Launch Command", systemImage: copied ? "checkmark" : "doc.on.doc") {
                    ScopedLauncher.copyToPasteboard(launchCommand)
                    copied = true
                    resetTask?.cancel()
                    resetTask = Task {
                        try? await Task.sleep(for: .seconds(2))
                        if !Task.isCancelled { copied = false }
                    }
                }
                .buttonStyle(.bordered)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard()
        .onDisappear {
            resetTask?.cancel()
        }
    }
}

// MARK: - Top KPI Strip

private struct KPIStripView: View {
    let stats: StatsReport
    let inflight: InFlightSnapshot?
    let directSockets: DirectSocketSummary?
    var onSelectFirstFinding: (() -> Void)? = nil

    private var inspectedFraction: Double {
        let total = stats.inspectedTotalBytes + stats.tunnelTotalBytes
        guard total > 0 else { return 0 }
        return Double(stats.inspectedTotalBytes) / Double(total)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12), count: 4), spacing: 12) {
                KPICard(
                    title: "Outgoing",
                    systemImage: "arrow.up.right",
                    value: ByteFormatter.format(stats.outboundBytes),
                    subtitle: "Inspected \(ByteFormatter.format(stats.inspectedOutboundBytes)) · Tunnel \(ByteFormatter.format(stats.tunnelOutboundBytes))",
                    accent: .orange
                )
                .help("Total bytes sent from your Mac to remote hosts in the current scope.")

                KPICard(
                    title: "Incoming",
                    systemImage: "arrow.down.left",
                    value: ByteFormatter.format(stats.inboundBytes),
                    subtitle: "Inspected \(ByteFormatter.format(stats.inspectedInboundBytes)) · Tunnel \(ByteFormatter.format(stats.tunnelInboundBytes))",
                    accent: .blue
                )
                .help("Total bytes received from remote hosts in the current scope.")

                VisibilitySplitCard(
                    inspectedBytes: stats.inspectedTotalBytes,
                    tunnelBytes: stats.tunnelTotalBytes,
                    inspectedFraction: inspectedFraction,
                    records: stats.records
                )

                findingsCard
            }

            if let inflight, inflight.active > 0 {
                LiveInFlightPill(snapshot: inflight)
            }
        }
    }

    @ViewBuilder
    private var findingsCard: some View {
        let card = KPICard(
            title: "Privacy Findings",
            systemImage: stats.totalFindings > 0 ? "exclamationmark.shield.fill" : "checkmark.shield.fill",
            value: "\(stats.totalFindings)",
            subtitle: stats.totalFindings == 0
                ? "No rule matches in scope"
                : "\(stats.hosts.filter { $0.findings > 0 }.count) host(s) with inferences",
            accent: stats.totalFindings > 0 ? .orange : .green,
            showDisclosure: stats.totalFindings > 0 && onSelectFirstFinding != nil
        )
        .help("Rule-based privacy inferences detected across inspected requests (e.g. fingerprinting or telemetry).")

        if stats.totalFindings > 0, let onSelectFirstFinding {
            Button(action: onSelectFirstFinding) {
                card
            }
            .buttonStyle(.plain)
        } else {
            card
        }
    }
}

private struct KPICard: View {
    let title: String
    let systemImage: String
    let value: String
    let subtitle: String
    let accent: Color
    var showDisclosure: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(accent)
                    .frame(width: 20, height: 20)
                    .background(accent.opacity(0.14), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer(minLength: 2)
                if showDisclosure {
                    Image(systemName: "chevron.right")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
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
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(padding: 12)
    }
}

private struct VisibilitySplitCard: View {
    let inspectedBytes: Int
    let tunnelBytes: Int
    let inspectedFraction: Double
    let records: Int

    var body: some View {
        let totalBytes = inspectedBytes + tunnelBytes
        let pct = totalBytes == 0 ? 0 : Int((inspectedFraction * 100).rounded())
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 5) {
                Image(systemName: "eye.fill")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(.green)
                    .frame(width: 20, height: 20)
                    .background(Color.green.opacity(0.14), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                Text("Visibility")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                HelpPopoverButton(
                    title: "Inspected vs. Opaque Tunnel",
                    message: "Inspected traffic was explicitly opted in using your temporary session certificate, so Torwächter could read paths, headers, and allowed payload fields. Opaque Tunnel traffic passed through encrypted end-to-end—only the host, timing, and byte counts were recorded.",
                    tip: "Choose which hosts to inspect in Record Setup before starting a session."
                )
                Spacer(minLength: 4)
                Text("\(pct)% inspected")
                    .font(.caption.bold().monospacedDigit())
                    .foregroundStyle(inspectedBytes > 0 ? .green : .secondary)
                    .lineLimit(1)
            }

            Text("\(records) req\(records == 1 ? "" : "s") in scope")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)

            GeometryReader { geo in
                let width = max(geo.size.width, 1)
                if totalBytes == 0 {
                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                        .fill(.quaternary)
                } else if inspectedBytes > 0 && tunnelBytes > 0 {
                    let spacing: CGFloat = 2
                    let available = max(width - spacing, 1)
                    let minSeg = min(4.0, available / 2.0)
                    let inspWidth = min(available - minSeg, max(minSeg, available * inspectedFraction))
                    let tunWidth = max(minSeg, available - inspWidth)
                    HStack(spacing: spacing) {
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(Color.green)
                            .frame(width: inspWidth)
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(Color.secondary.opacity(0.45))
                            .frame(width: tunWidth)
                    }
                } else if inspectedBytes > 0 {
                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                        .fill(Color.green)
                } else {
                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                        .fill(Color.secondary.opacity(0.45))
                }
            }
            .frame(height: 10)

            HStack {
                Text("Inspected \(ByteFormatter.format(inspectedBytes))")
                    .foregroundStyle(.green)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Text("Tunnel \(ByteFormatter.format(tunnelBytes))")
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .font(.caption2.monospacedDigit())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(padding: 12)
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
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(tint: .red, cornerRadius: 10, padding: 10)
        .help("Active connections currently transferring data through the local proxy.")
    }
}

struct DirectSocketBanner: View {
    let summary: DirectSocketSummary

    private var tint: Color {
        summary.totalExternal > 0 ? .orange : .green
    }

    private var headline: String {
        if summary.totalExternal == 0 {
            return "No direct bypass connections detected"
        }
        return "Bypass alert: \(summary.totalExternal) direct connection\(summary.totalExternal == 1 ? "" : "s") outside proxy"
    }

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Image(systemName: summary.totalExternal > 0 ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 4) {
                Text(headline)
                    .font(.caption.bold().monospacedDigit())
                if summary.totalExternal > 0 {
                    HStack(spacing: 6) {
                        if summary.port443Count > 0 {
                            DirectPortChip(label: "HTTPS (443): \(summary.port443Count)", tint: .orange)
                        }
                        if summary.port53Count > 0 {
                            DirectPortChip(label: "DNS (53): \(summary.port53Count)", tint: .orange)
                        }
                        if summary.otherPortCount > 0 {
                            DirectPortChip(label: "Other: \(summary.otherPortCount)", tint: .orange)
                        }
                    }
                }
                Text("Watching \(summary.appName) (\(summary.matchedPIDCount) proc\(summary.matchedPIDCount == 1 ? "" : "s")) · Polled every 2s")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            HelpPopoverButton(
                title: "Direct (Unproxied) Connections",
                message: "These are live outbound network sockets opened by the watched app directly to the internet, bypassing Torwächter's local proxy (for example, certificate-pinned services or apps ignoring proxy env vars). Port 443 is HTTPS and port 53 is DNS.",
                tip: "Polled every 2 seconds via read-only macOS libproc. Very short-lived connections between polls may not appear."
            )
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(tint: tint, cornerRadius: 10, padding: 11)
    }
}

private struct DirectPortChip: View {
    let label: String
    let tint: Color

    var body: some View {
        Text(label)
            .font(.caption2.bold().monospacedDigit())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(tint.opacity(0.18), in: Capsule())
            .foregroundStyle(tint)
    }
}

// MARK: - Directional Host Flow Chart Card

private struct HostFlowCard: View {
    let hosts: [HostStat]
    let totalHostCount: Int
    let segments: [HostFlowSegment]
    let activeFilter: String
    let onSelectHost: (String) -> Void
    let onClearHostFilter: () -> Void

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

    private var filteredHost: String? {
        let trimmed = activeFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("host ==") else { return nil }
        let value = trimmed.dropFirst("host ==".count).trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? nil : value
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Directional Host Flow")
                            .font(.headline)
                        HelpPopoverButton(
                            title: "Reading Directional Host Flow",
                            message: "Bars extending right (orange) show data leaving your Mac; bars extending left (blue) show responses coming back. Solid segments were inspected; faded segments were opaque encrypted tunnels.",
                            tip: "Click any bar or host row below to filter the dashboard to that destination."
                        )
                    }
                    Text("↓ Incoming (left) vs ↑ Outgoing (right) · solid = Inspected, tinted = Opaque Tunnel · click a host to filter")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                HStack(spacing: 8) {
                    if totalHostCount > hosts.count {
                        Text("Top \(hosts.count) of \(totalHostCount) hosts")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if let filteredHost {
                        Button(action: onClearHostFilter) {
                            HStack(spacing: 4) {
                                Text("Filtered: \(filteredHost)")
                                    .font(.caption.bold().monospaced())
                                    .lineLimit(1)
                                Image(systemName: "xmark.circle.fill")
                                    .font(.caption2)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.accentColor.opacity(0.16), in: Capsule())
                            .foregroundStyle(Color.accentColor)
                        }
                        .buttonStyle(.plain)
                        .help("Clear host filter and show all destinations")
                    }
                }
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
                        AxisValueLabel(centered: true) {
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
                VStack(spacing: 3) {
                    ForEach(hosts) { h in
                        let isSelected = activeFilter.trimmingCharacters(in: .whitespacesAndNewlines) == "host == \(h.host)"
                        HostFlowRow(
                            host: h,
                            isSelected: isSelected,
                            onSelect: { onSelectHost(h.host) }
                        )
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard()
    }
}

private struct HostFlowRow: View {
    let host: HostStat
    let isSelected: Bool
    let onSelect: () -> Void

    @State private var isHovered = false

    var body: some View {
        let rowShape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        Button(action: onSelect) {
            HStack(spacing: 8) {
                CategoryBadge(category: host.category)
                Text(host.host)
                    .font(.caption.bold().monospaced())
                    .lineLimit(1)
                if host.findings > 0 {
                    Text("\(host.findings) finding\(host.findings == 1 ? "" : "s")")
                        .font(.caption2.bold())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.orange.opacity(0.18), in: Capsule())
                        .foregroundStyle(.orange)
                        .help("Number of privacy rule matches observed on requests to this host.")
                }
                if host.errorRequests > 0 {
                    Text("\(host.errorRequests) err")
                        .font(.caption2.bold())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.red.opacity(0.18), in: Capsule())
                        .foregroundStyle(.red)
                        .help("Count of TLS handshake failures, tunnel resets, or HTTP 4xx/5xx responses on this host.")
                }
                Spacer()
                Text("↑ \(ByteFormatter.format(host.outboundBytes))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.orange)
                Text("↓ \(ByteFormatter.format(host.inboundBytes))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.blue)
                Text("\(host.requests) req")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(width: 48, alignment: .trailing)
                Image(systemName: isSelected ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                    .font(.caption)
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                    .opacity(isSelected || isHovered ? 1 : 0.25)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .background(
                isSelected
                    ? Color.accentColor.opacity(0.14)
                    : (isHovered ? Color.primary.opacity(0.055) : Color.clear),
                in: rowShape
            )
            .overlay(
                rowShape.strokeBorder(
                    isSelected ? Color.accentColor.opacity(0.35) : Color.clear,
                    lineWidth: 0.75
                )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .help("Click to filter to \(host.host). Click again to clear.")
    }
}

// MARK: - Bidirectional Timeline Chart Card

private struct BidirectionalTimelineCard: View {
    let buckets: [TimelineBucket]
    let segments: [TimelineSegment]
    let selectedTimestampMs: Int?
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

    private func isBucketSelected(_ bucket: TimelineBucket) -> Bool {
        guard let ts = selectedTimestampMs else { return false }
        return ts >= bucket.bucketMs && ts < bucket.bucketMs + 5000
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Bidirectional Traffic Timeline")
                            .font(.headline)
                        HelpPopoverButton(
                            title: "Reading the Traffic Timeline",
                            message: "Traffic is grouped into 5-second buckets. Bars above 0 (orange) show outgoing bytes; bars below 0 (blue) show incoming bytes. Orange shield markers flag privacy findings; red octagon markers flag TLS or tunnel failures.",
                            tip: "Click any bar or marker pill below to jump to an exchange from that 5-second window in the Detail Inspector."
                        )
                    }
                    Text("5-second buckets · Outgoing plotted above 0 (↑), Incoming plotted below 0 (↓) · markers flag privacy findings & TLS/tunnel errors")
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
                        .opacity(0)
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
                        .opacity(0)
                        .annotation(position: .bottom, spacing: 4) {
                            Image(systemName: "xmark.octagon.fill")
                                .font(.caption2)
                                .foregroundStyle(.red)
                        }
                    }
                }
                .chartForegroundStyleScale(domain: Self.colorDomain, range: Self.colorRange)
                .chartXScale(range: .plotDimension(padding: 20))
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
                .chartOverlay { proxy in
                    GeometryReader { geo in
                        Rectangle()
                            .fill(.clear)
                            .contentShape(Rectangle())
                            .onTapGesture { location in
                                guard let plotFrame = proxy.plotFrame else { return }
                                let origin = geo[plotFrame].origin
                                let relativeX = location.x - origin.x
                                if let date: Date = proxy.value(atX: relativeX) {
                                    let targetMs = Int(date.timeIntervalSince1970 * 1000)
                                    if let nearest = buckets.min(by: { abs($0.bucketMs - targetMs) < abs($1.bucketMs - targetMs) }) {
                                        onSelectBucket(nearest, nearest.findings > 0, nearest.errors > 0)
                                    }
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
                                let selected = isBucketSelected(bucket)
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
                                        Image(systemName: "chevron.right")
                                            .font(.system(size: 8, weight: .semibold))
                                            .foregroundStyle(.secondary)
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(
                                        selected ? Color.accentColor.opacity(0.2) : Color.secondary.opacity(0.14),
                                        in: Capsule()
                                    )
                                    .overlay(
                                        Capsule()
                                            .strokeBorder(selected ? Color.accentColor.opacity(0.65) : Color.clear, lineWidth: 1)
                                    )
                                }
                                .buttonStyle(.plain)
                                .help("Jump to an exchange in this 5-second window in the Detail Inspector.")
                            }
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard()
    }
}
