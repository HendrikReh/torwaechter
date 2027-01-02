import Charts
import SwiftUI

// MARK: - Calibrated Light & Dark Chart Palette

private struct VisualizeChartPalette {
    let outboundInspected: Color
    let outboundTunnel: Color
    let inboundInspected: Color
    let inboundTunnel: Color
    let inspectedAccent: Color
    let tunnelNeutral: Color
    let findingsAccent: Color
    let errorAccent: Color
    let liveAccent: Color

    var colorDomain: [String] {
        [
            "Outgoing · Inspected",
            "Outgoing · Opaque Tunnel",
            "Incoming · Inspected",
            "Incoming · Opaque Tunnel"
        ]
    }

    var colorRange: [Color] {
        [
            outboundInspected,
            outboundTunnel,
            inboundInspected,
            inboundTunnel
        ]
    }

    static func forScheme(_ scheme: ColorScheme) -> VisualizeChartPalette {
        if scheme == .dark {
            let out = Color(red: 0.99, green: 0.62, blue: 0.24)
            let inc = Color(red: 0.36, green: 0.69, blue: 1.00)
            return VisualizeChartPalette(
                outboundInspected: out,
                outboundTunnel: out.opacity(0.36),
                inboundInspected: inc,
                inboundTunnel: inc.opacity(0.36),
                inspectedAccent: Color(red: 0.29, green: 0.85, blue: 0.54),
                tunnelNeutral: Color(red: 0.54, green: 0.59, blue: 0.68).opacity(0.50),
                findingsAccent: Color(red: 0.99, green: 0.68, blue: 0.26),
                errorAccent: Color(red: 0.99, green: 0.43, blue: 0.43),
                liveAccent: Color(red: 0.99, green: 0.38, blue: 0.42)
            )
        } else {
            let out = Color(red: 0.84, green: 0.40, blue: 0.03)
            let inc = Color(red: 0.09, green: 0.42, blue: 0.84)
            return VisualizeChartPalette(
                outboundInspected: out,
                outboundTunnel: out.opacity(0.34),
                inboundInspected: inc,
                inboundTunnel: inc.opacity(0.34),
                inspectedAccent: Color(red: 0.07, green: 0.52, blue: 0.28),
                tunnelNeutral: Color(red: 0.46, green: 0.51, blue: 0.59).opacity(0.42),
                findingsAccent: Color(red: 0.78, green: 0.37, blue: 0.02),
                errorAccent: Color(red: 0.80, green: 0.13, blue: 0.16),
                liveAccent: Color(red: 0.82, green: 0.14, blue: 0.18)
            )
        }
    }
}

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
    @Environment(\.colorScheme) private var colorScheme
    var onLaunchWizard: (() -> Void)? = nil
    var onStartRecording: (() -> Void)? = nil

    init(
        model: Recorder,
        onLaunchWizard: (() -> Void)? = nil,
        onStartRecording: (() -> Void)? = nil
    ) {
        self.model = model
        self.onLaunchWizard = onLaunchWizard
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
        let canvas = TorwaechterTheme.canvasBackground(for: colorScheme)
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
                .background(canvas)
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

                        ProxyScopeLimitsFooter()
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 14)
                }
                .background(canvas)
            } else {
                VStack(spacing: 18) {
                    Spacer(minLength: 0)
                    ContentUnavailableView {
                        Label("Idle · Nothing is being recorded yet", systemImage: "chart.bar.xaxis")
                    } description: {
                        Text("Choose a saved App Profile or set up any macOS app, CLI tool, or local proxy to visualize outgoing vs incoming traffic.")
                    } actions: {
                        if let onLaunchWizard {
                            Button("Set Up New App…", systemImage: "wand.and.stars", action: onLaunchWizard)
                                .buttonStyle(.borderedProminent)
                        }
                        if let onStartRecording {
                            if onLaunchWizard != nil {
                                Button("Record Local Session…", systemImage: "record.circle", action: onStartRecording)
                            } else {
                                Button("Record Local Session…", systemImage: "record.circle", action: onStartRecording)
                                    .buttonStyle(.borderedProminent)
                            }
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    ProCard(padding: 12) {
                        WorkflowStepStrip(activeStep: 1)
                    }
                    .frame(maxWidth: 560)
                    Spacer(minLength: 0)
                }
                .padding(24)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(canvas)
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
                        savedProfiles: model.savedProfiles,
                        activeProfile: model.activeProfile,
                        onSelectHost: { host in
                            model.applyHostFilter(host)
                        },
                        onClearHostFilter: {
                            model.filter = ""
                            Task { await model.reload(force: true) }
                        },
                        onAddHostToProfile: { host, profile in
                            guard let normalized = AppProfile.normalizeHost(host) else { return }
                            _ = model.addHost(normalized, toProfileID: profile.id)
                            if model.running {
                                model.message = "Added \(normalized) to “\(profile.name)” — restart recording for TLS inspection to take effect"
                            } else {
                                model.message = "Added \(normalized) to “\(profile.name)” — takes effect on next recording"
                            }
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

                    // Tasteful Scope Limits Honesty Footer
                    ProxyScopeLimitsFooter()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(canvas)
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
    @Environment(\.colorScheme) private var colorScheme
    let port: String
    let launchCommand: String
    let onRunInTerminal: () -> Void

    @State private var copied = false
    @State private var resetTask: Task<Void, Never>?

    var body: some View {
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        ProCard(padding: 14) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(palette.liveAccent)
                        .frame(width: 9, height: 9)
                    Text("Listening on 127.0.0.1:\(port) — Waiting for traffic")
                        .font(.headline)
                        .monospacedDigit()
                    Spacer()
                }

                WorkflowStepStrip(activeStep: 2)
                    .padding(.vertical, 7)
                    .padding(.horizontal, 10)
                    .background(
                        TorwaechterTheme.elevatedBackground(for: colorScheme),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                    )

                Text("The local loopback proxy is active. Launch your target app with the scoped environment variables below to route its requests through Torwächter.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                Text(launchCommand)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        TorwaechterTheme.consoleBackground(for: colorScheme),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                    )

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
        }
        .onDisappear {
            resetTask?.cancel()
        }
    }
}

// MARK: - Top KPI Strip

private struct KPIStripView: View {
    @Environment(\.colorScheme) private var colorScheme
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
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        VStack(alignment: .leading, spacing: 10) {
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12), count: 4), spacing: 12) {
                KPICard(
                    title: "Outgoing",
                    systemImage: "arrow.up.right",
                    value: ByteFormatter.format(stats.outboundBytes),
                    subtitle: "Inspected \(ByteFormatter.format(stats.inspectedOutboundBytes)) · Tunnel \(ByteFormatter.format(stats.tunnelOutboundBytes))",
                    accent: palette.outboundInspected
                )
                .help("Total bytes sent from your Mac to remote hosts in the current scope.")

                KPICard(
                    title: "Incoming",
                    systemImage: "arrow.down.left",
                    value: ByteFormatter.format(stats.inboundBytes),
                    subtitle: "Inspected \(ByteFormatter.format(stats.inspectedInboundBytes)) · Tunnel \(ByteFormatter.format(stats.tunnelInboundBytes))",
                    accent: palette.inboundInspected
                )
                .help("Total bytes received from remote hosts in the current scope.")

                VisibilitySplitCard(
                    inspectedBytes: stats.inspectedTotalBytes,
                    tunnelBytes: stats.tunnelTotalBytes,
                    inspectedFraction: inspectedFraction,
                    records: stats.records
                )

                findingsCard(palette: palette)
            }

            if let inflight, inflight.active > 0 {
                LiveInFlightPill(snapshot: inflight)
            }
        }
    }

    @ViewBuilder
    private func findingsCard(palette: VisualizeChartPalette) -> some View {
        let accent = stats.totalFindings > 0 ? palette.findingsAccent : palette.inspectedAccent
        let card = KPICard(
            title: "Privacy Findings",
            systemImage: stats.totalFindings > 0 ? "exclamationmark.shield.fill" : "checkmark.shield.fill",
            value: "\(stats.totalFindings)",
            subtitle: stats.totalFindings == 0
                ? "No rule matches in scope"
                : "\(stats.hosts.filter { $0.findings > 0 }.count) host(s) with inferences",
            accent: accent,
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
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    let systemImage: String
    let value: String
    let subtitle: String
    let accent: Color
    var showDisclosure: Bool = false

    var body: some View {
        ProCard(padding: 12) {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 6) {
                    Image(systemName: systemImage)
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(accent)
                        .frame(width: 20, height: 20)
                        .background(
                            TorwaechterTheme.badgeFill(accent, scheme: colorScheme),
                            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
                        )
                    Text(title.uppercased())
                        .font(.system(size: 10.5, weight: .semibold))
                        .tracking(0.45)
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
                    .font(.system(size: 21, weight: .bold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
                Text(subtitle)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct VisibilitySplitCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let inspectedBytes: Int
    let tunnelBytes: Int
    let inspectedFraction: Double
    let records: Int

    var body: some View {
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        let totalBytes = inspectedBytes + tunnelBytes
        let pct = totalBytes == 0 ? 0 : Int((inspectedFraction * 100).rounded())

        ProCard(padding: 12) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 5) {
                    Image(systemName: "eye.fill")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(palette.inspectedAccent)
                        .frame(width: 20, height: 20)
                        .background(
                            TorwaechterTheme.badgeFill(palette.inspectedAccent, scheme: colorScheme),
                            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .strokeBorder(TorwaechterTheme.badgeStroke(palette.inspectedAccent, scheme: colorScheme), lineWidth: 0.75)
                        )
                    Text("VISIBILITY")
                        .font(.system(size: 10.5, weight: .semibold))
                        .tracking(0.45)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    HelpPopoverButton(
                        title: "Inspected vs. Opaque Tunnel",
                        message: "Inspected traffic was explicitly opted in using your temporary session certificate, so Torwächter could read paths, headers, and allowed payload fields. Opaque Tunnel traffic passed through encrypted end-to-end—only the host, timing, and byte counts were recorded.",
                        tip: "Choose which hosts to inspect in Record Setup before starting a session."
                    )
                    Spacer(minLength: 4)
                    Text("\(pct)%")
                        .font(.system(size: 11, weight: .bold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(inspectedBytes > 0 ? palette.inspectedAccent : .secondary)
                        .lineLimit(1)
                }

                Text("\(records) req\(records == 1 ? "" : "s") in scope")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)

                GeometryReader { geo in
                    let width = max(geo.size.width, 1)
                    if totalBytes == 0 {
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(TorwaechterTheme.subtleTint(for: colorScheme))
                    } else if inspectedBytes > 0 && tunnelBytes > 0 {
                        let spacing: CGFloat = 2
                        let available = max(width - spacing, 1)
                        let minSeg = min(4.0, available / 2.0)
                        let inspWidth = min(available - minSeg, max(minSeg, available * inspectedFraction))
                        let tunWidth = max(minSeg, available - inspWidth)
                        HStack(spacing: spacing) {
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(palette.inspectedAccent)
                                .frame(width: inspWidth)
                            RoundedRectangle(cornerRadius: 4, style: .continuous)
                                .fill(palette.tunnelNeutral)
                                .frame(width: tunWidth)
                        }
                    } else if inspectedBytes > 0 {
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(palette.inspectedAccent)
                    } else {
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(palette.tunnelNeutral)
                    }
                }
                .frame(height: 8)

                HStack {
                    Text("Inspected \(ByteFormatter.format(inspectedBytes))")
                        .foregroundStyle(palette.inspectedAccent)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Text("Tunnel \(ByteFormatter.format(tunnelBytes))")
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .font(.caption2.monospacedDigit())
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct LiveInFlightPill: View {
    @Environment(\.colorScheme) private var colorScheme
    let snapshot: InFlightSnapshot

    var body: some View {
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        ProCard(tint: palette.liveAccent, cornerRadius: 9, padding: 10) {
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(palette.liveAccent)
                        .frame(width: 8, height: 8)
                    Text("LIVE IN-FLIGHT")
                        .font(.system(size: 10.5, weight: .bold))
                        .tracking(0.45)
                        .foregroundStyle(palette.liveAccent)
                    Text("\(snapshot.active) active")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                }

                Rectangle()
                    .fill(TorwaechterTheme.hairline(for: colorScheme))
                    .frame(width: 1, height: 12)

                Text("↑ \(ByteFormatter.format(snapshot.outboundBytes))")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.outboundInspected)
                Text("↓ \(ByteFormatter.format(snapshot.inboundBytes))")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.inboundInspected)

                if let top = snapshot.hosts.first {
                    Text(top.host + (top.tunnel ? " (tunnel)" : ""))
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                        .lineLimit(1)
                }
                Spacer()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .help("Active connections currently transferring data through the local proxy.")
    }
}

struct DirectSocketBanner: View {
    @Environment(\.colorScheme) private var colorScheme
    let summary: DirectSocketSummary

    private var tint: Color {
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        return summary.totalExternal > 0 ? palette.findingsAccent : palette.inspectedAccent
    }

    private var headline: String {
        if summary.totalExternal == 0 {
            return "No direct bypass connections detected"
        }
        return "Bypass alert: \(summary.totalExternal) direct connection\(summary.totalExternal == 1 ? "" : "s") outside proxy"
    }

    var body: some View {
        ProCard(tint: tint, cornerRadius: 9, padding: 11) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: summary.totalExternal > 0 ? "exclamationmark.triangle.fill" : "checkmark.shield.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(tint)
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(headline)
                            .font(.caption.bold().monospacedDigit())
                        if summary.totalExternal > 0 {
                            HStack(spacing: 5) {
                                if summary.port443Count > 0 {
                                    DirectPortChip(label: "HTTPS 443: \(summary.port443Count)", tint: tint)
                                }
                                if summary.port53Count > 0 {
                                    DirectPortChip(label: "DNS 53: \(summary.port53Count)", tint: tint)
                                }
                                if summary.otherPortCount > 0 {
                                    DirectPortChip(label: "Other: \(summary.otherPortCount)", tint: tint)
                                }
                            }
                        }
                    }
                    Text("Watching \(summary.appName) (\(summary.matchedPIDCount) proc\(summary.matchedPIDCount == 1 ? "" : "s")) · Polled every 2s via read-only libproc")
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
        }
    }
}

private struct DirectPortChip: View {
    @Environment(\.colorScheme) private var colorScheme
    let label: String
    let tint: Color

    var body: some View {
        Text(label)
            .font(.system(size: 10, weight: .bold, design: .monospaced))
            .monospacedDigit()
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(TorwaechterTheme.badgeFill(tint, scheme: colorScheme), in: Capsule())
            .overlay(
                Capsule().strokeBorder(TorwaechterTheme.badgeStroke(tint, scheme: colorScheme), lineWidth: 0.75)
            )
            .foregroundStyle(tint)
    }
}

private struct ProxyScopeLimitsFooter: View {
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "info.circle")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text("Scope Limits")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text("·")
                .font(.caption)
                .foregroundStyle(.tertiary)
            Text("Explicit proxy observes HTTP/HTTPS & socket metadata only; absence of captured traffic does not prove absence of collection.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
            Spacer(minLength: 4)
            HelpPopoverButton(
                title: "Proxy Visibility & Scope Limits",
                message: "Explicit proxies observe network-layer HTTP/HTTPS traffic and socket metadata only. They cannot decrypt application-layer encrypted payloads (e.g., native telemetry modules) or trace local OS syscalls, and proxy-aware modules may suppress traffic when HTTP_PROXY or --proxy-server is detected.",
                tip: "Absence of captured traffic does not prove absence of collection. Pair proxy audits with the Direct Socket bypass indicator and inspect high-entropy opaque payloads.",
                width: 340
            )
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 7)
        .background(
            TorwaechterTheme.subtleTint(for: colorScheme),
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 0.75)
        )
    }
}

// MARK: - Directional Host Flow Chart Card

private struct HostFlowCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let hosts: [HostStat]
    let totalHostCount: Int
    let segments: [HostFlowSegment]
    let activeFilter: String
    let savedProfiles: [AppProfile]
    let activeProfile: AppProfile?
    let onSelectHost: (String) -> Void
    let onClearHostFilter: () -> Void
    let onAddHostToProfile: (String, AppProfile) -> Void

    private var filteredHost: String? {
        let trimmed = activeFilter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("host ==") else { return nil }
        let value = trimmed.dropFirst("host ==".count).trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? nil : value
    }

    var body: some View {
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        ProCard(padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 8) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text("Directional Host Flow")
                                .font(.headline)
                            HelpPopoverButton(
                                title: "Reading Directional Host Flow",
                                message: "Bars extending right (amber) show data leaving your Mac; bars extending left (blue) show responses coming back. Solid segments were inspected; tinted segments were opaque encrypted tunnels.",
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
                                .font(.caption.monospacedDigit())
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
                                .background(TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme), in: Capsule())
                                .overlay(
                                    Capsule().strokeBorder(TorwaechterTheme.badgeStroke(.accentColor, scheme: colorScheme), lineWidth: 0.75)
                                )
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
                            .foregroundStyle(TorwaechterTheme.hairline(for: colorScheme).opacity(2.4))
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
                    .chartForegroundStyleScale(domain: palette.colorDomain, range: palette.colorRange)
                    .chartXAxis {
                        AxisMarks(values: .automatic(desiredCount: 5)) { value in
                            AxisGridLine(stroke: StrokeStyle(lineWidth: 0.75))
                                .foregroundStyle(TorwaechterTheme.hairline(for: colorScheme))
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

                    Rectangle()
                        .fill(TorwaechterTheme.hairline(for: colorScheme))
                        .frame(height: 1)

                    // Clickable Host Legend & Category Badges
                    VStack(spacing: 3) {
                        ForEach(hosts) { h in
                            let isSelected = activeFilter.trimmingCharacters(in: .whitespacesAndNewlines) == "host == \(h.host)"
                            HostFlowRow(
                                host: h,
                                isSelected: isSelected,
                                savedProfiles: savedProfiles,
                                activeProfile: activeProfile,
                                onSelect: { onSelectHost(h.host) },
                                onAddHostToProfile: { profile in
                                    onAddHostToProfile(h.host, profile)
                                }
                            )
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct HostFlowRow: View {
    @Environment(\.colorScheme) private var colorScheme
    let host: HostStat
    let isSelected: Bool
    let savedProfiles: [AppProfile]
    let activeProfile: AppProfile?
    let onSelect: () -> Void
    let onAddHostToProfile: (AppProfile) -> Void

    @State private var isHovered = false

    var body: some View {
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        let rowShape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        Button(action: onSelect) {
            HStack(spacing: 8) {
                CategoryBadge(category: host.category)
                Text(host.host)
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
                if host.findings > 0 {
                    Text("\(host.findings) finding\(host.findings == 1 ? "" : "s")")
                        .font(.system(size: 10, weight: .bold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.badgeFill(palette.findingsAccent, scheme: colorScheme), in: Capsule())
                        .foregroundStyle(palette.findingsAccent)
                        .help("Number of privacy rule matches observed on requests to this host.")
                }
                if host.errorRequests > 0 {
                    Text("\(host.errorRequests) err")
                        .font(.system(size: 10, weight: .bold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.badgeFill(palette.errorAccent, scheme: colorScheme), in: Capsule())
                        .foregroundStyle(palette.errorAccent)
                        .help("Count of TLS handshake failures, tunnel resets, or HTTP 4xx/5xx responses on this host.")
                }
                Spacer()
                Text("↑ \(ByteFormatter.format(host.outboundBytes))")
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.outboundInspected)
                Text("↓ \(ByteFormatter.format(host.inboundBytes))")
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.inboundInspected)
                Text("\(host.requests) req")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(width: 48, alignment: .trailing)
                Image(systemName: isSelected ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
                    .font(.caption)
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                    .opacity(isSelected || isHovered ? 1 : 0.28)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .background(
                isSelected
                    ? Color.accentColor.opacity(colorScheme == .dark ? 0.18 : 0.12)
                    : (isHovered ? TorwaechterTheme.subtleTint(for: colorScheme) : Color.clear),
                in: rowShape
            )
            .overlay(
                rowShape.strokeBorder(
                    isSelected ? Color.accentColor.opacity(0.40) : Color.clear,
                    lineWidth: 0.75
                )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .help("Click to filter to \(host.host). Click again to clear; right-click to add to a saved profile.")
        .contextMenu {
            Button(
                isSelected ? "Clear Host Filter" : "Filter by \(host.host)",
                systemImage: "line.3.horizontal.decrease.circle"
            ) {
                onSelect()
            }
            if !savedProfiles.isEmpty {
                Divider()
                if let active = activeProfile {
                    Button("Inspect \(host.host) in “\(active.name)”", systemImage: "plus.circle") {
                        onAddHostToProfile(active)
                    }
                    if savedProfiles.count > 1 {
                        Menu("Add Host to Profile", systemImage: "folder.badge.plus") {
                            ForEach(savedProfiles) { profile in
                                Button {
                                    onAddHostToProfile(profile)
                                } label: {
                                    Label(profile.name, systemImage: profile.targetKind.systemImage)
                                }
                            }
                        }
                    }
                } else {
                    Menu("Add Host to Profile", systemImage: "folder.badge.plus") {
                        ForEach(savedProfiles) { profile in
                            Button {
                                onAddHostToProfile(profile)
                            } label: {
                                Label(profile.name, systemImage: profile.targetKind.systemImage)
                            }
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Bidirectional Timeline Chart Card

private struct BidirectionalTimelineCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let buckets: [TimelineBucket]
    let segments: [TimelineSegment]
    let selectedTimestampMs: Int?
    let onSelectBucket: (TimelineBucket, Bool, Bool) -> Void

    private var annotatedBuckets: [TimelineBucket] {
        buckets.filter { $0.findings > 0 || $0.errors > 0 }
    }

    private func isBucketSelected(_ bucket: TimelineBucket) -> Bool {
        guard let ts = selectedTimestampMs else { return false }
        return ts >= bucket.bucketMs && ts < bucket.bucketMs + 5000
    }

    var body: some View {
        let palette = VisualizeChartPalette.forScheme(colorScheme)
        ProCard(padding: 14) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text("Bidirectional Traffic Timeline")
                                .font(.headline)
                            HelpPopoverButton(
                                title: "Reading the Traffic Timeline",
                                message: "Traffic is grouped into 5-second buckets. Bars above 0 (amber) show outgoing bytes; bars below 0 (blue) show incoming bytes. Amber shield markers flag privacy findings; red octagon markers flag TLS or tunnel failures.",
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
                            .foregroundStyle(TorwaechterTheme.hairline(for: colorScheme).opacity(2.4))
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
                                    .foregroundStyle(palette.findingsAccent)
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
                                    .foregroundStyle(palette.errorAccent)
                            }
                        }
                    }
                    .chartForegroundStyleScale(domain: palette.colorDomain, range: palette.colorRange)
                    .chartXScale(range: .plotDimension(padding: 20))
                    .chartYAxis {
                        AxisMarks(values: .automatic(desiredCount: 5)) { value in
                            AxisGridLine(stroke: StrokeStyle(lineWidth: 0.75))
                                .foregroundStyle(TorwaechterTheme.hairline(for: colorScheme))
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
                        Rectangle()
                            .fill(TorwaechterTheme.hairline(for: colorScheme))
                            .frame(height: 1)

                        VStack(alignment: .leading, spacing: 6) {
                            ProSectionHeader(
                                title: "Jump to Timeline Event",
                                systemImage: "scope",
                                count: annotatedBuckets.count
                            )
                            FlowChipLayout(spacing: 6) {
                                ForEach(annotatedBuckets) { bucket in
                                    let selected = isBucketSelected(bucket)
                                    Button {
                                        onSelectBucket(bucket, bucket.findings > 0, bucket.errors > 0)
                                    } label: {
                                        HStack(spacing: 5) {
                                            Text(bucket.date.formatted(date: .omitted, time: .standard))
                                                .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                                .monospacedDigit()
                                            if bucket.findings > 0 {
                                                Label("\(bucket.findings)", systemImage: "exclamationmark.shield.fill")
                                                    .font(.caption2.bold())
                                                    .foregroundStyle(palette.findingsAccent)
                                            }
                                            if bucket.errors > 0 {
                                                Label("\(bucket.errors)", systemImage: "xmark.octagon.fill")
                                                    .font(.caption2.bold())
                                                    .foregroundStyle(palette.errorAccent)
                                            }
                                            Image(systemName: "chevron.right")
                                                .font(.system(size: 8, weight: .semibold))
                                                .foregroundStyle(.secondary)
                                        }
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(
                                            selected
                                                ? TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme)
                                                : TorwaechterTheme.subtleTint(for: colorScheme),
                                            in: Capsule()
                                        )
                                        .overlay(
                                            Capsule()
                                                .strokeBorder(
                                                    selected
                                                        ? Color.accentColor.opacity(0.65)
                                                        : TorwaechterTheme.hairline(for: colorScheme),
                                                    lineWidth: 0.75
                                                )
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
        }
    }
}
