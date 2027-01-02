import AppKit
import SwiftUI

// MARK: - Traffic Log Filter

enum TrafficLogFilter: String, CaseIterable, Identifiable, Sendable {
    case all
    case findings
    case errors
    case api
    case telemetry

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: "All"
        case .findings: "Findings"
        case .errors: "Errors"
        case .api: "API"
        case .telemetry: "Telemetry"
        }
    }

    var systemImage: String {
        switch self {
        case .all: "line.3.horizontal"
        case .findings: "exclamationmark.shield"
        case .errors: "xmark.octagon"
        case .api: "network"
        case .telemetry: "chart.line.uptrend.xyaxis"
        }
    }

    func matches(_ row: Row) -> Bool {
        switch self {
        case .all:
            return true
        case .findings:
            return !row.findings.isEmpty
        case .errors:
            return row.visibilityTier == .tlsFailed
                || row.visibilityTier == .tunnelError
                || row.status >= 400
        case .api:
            if row.primaryCategory == "api" || row.findings.contains(where: { $0.category == "api" }) {
                return true
            }
            if row.findings.isEmpty {
                return row.host.lowercased().hasPrefix("api.") || row.path.hasPrefix("/v1/")
            }
            return false
        case .telemetry:
            if row.primaryCategory == "telemetry" || row.findings.contains(where: { $0.category == "telemetry" }) {
                return true
            }
            if row.findings.isEmpty {
                let lowerHost = row.host.lowercased()
                return lowerHost.contains("telemetry") || lowerHost.contains("statsig")
            }
            return false
        }
    }
}

// MARK: - Live Color-Coded Traffic Log Stream

struct LiveTrafficLogView: View {
    @ObservedObject var model: Recorder
    var compact: Bool = true
    var onStartRecording: (() -> Void)? = nil

    @Environment(\.colorScheme) private var colorScheme
    @State private var activeFilter: TrafficLogFilter
    @State private var searchText: String
    @State private var autoScroll: Bool = true
    @State private var copiedLog: Bool = false
    @State private var copyResetTask: Task<Void, Never>?

    init(
        model: Recorder,
        compact: Bool = true,
        initialFilter: TrafficLogFilter = .all,
        initialSearch: String = "",
        onStartRecording: (() -> Void)? = nil
    ) {
        self.model = model
        self.compact = compact
        self.onStartRecording = onStartRecording
        self._activeFilter = State(initialValue: initialFilter)
        self._searchText = State(initialValue: initialSearch)
    }

    /// Chronological order (oldest top, newest bottom — `tail -f` style).
    private var chronologicalRows: [Row] {
        model.visibleRows.sorted { lhs, rhs in
            if lhs.time != rhs.time { return lhs.time < rhs.time }
            return lhs.id < rhs.id
        }
    }

    private var trimmedSearch: String {
        searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var filteredRows: [Row] {
        chronologicalRows.filter { row in
            guard activeFilter.matches(row) else { return false }
            guard !trimmedSearch.isEmpty else { return true }
            return matchesSearch(row, query: trimmedSearch)
        }
    }

    private func count(for filter: TrafficLogFilter) -> Int {
        chronologicalRows.reduce(0) { partial, row in
            partial + (filter.matches(row) ? 1 : 0)
        }
    }

    private func matchesSearch(_ row: Row, query: String) -> Bool {
        if row.host.localizedCaseInsensitiveContains(query) { return true }
        if row.path.localizedCaseInsensitiveContains(query) { return true }
        if row.method.localizedCaseInsensitiveContains(query) { return true }
        if String(row.status).contains(query) { return true }
        if row.primaryCategory.localizedCaseInsensitiveContains(query) { return true }
        if let app = row.client?.app, app.localizedCaseInsensitiveContains(query) { return true }
        if let tls = row.tlsFailure, tls.localizedCaseInsensitiveContains(query) { return true }
        if let tf = row.tunnelFailure, tf.summary.localizedCaseInsensitiveContains(query) { return true }
        if row.findings.contains(where: { $0.inference.localizedCaseInsensitiveContains(query) || $0.category.localizedCaseInsensitiveContains(query) }) {
            return true
        }
        return false
    }

    private func accent(for filter: TrafficLogFilter) -> Color {
        switch filter {
        case .all: return .accentColor
        case .findings: return TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
        case .errors: return TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
        case .api: return TorwaechterTheme.categoryColor("api", scheme: colorScheme)
        case .telemetry: return TorwaechterTheme.categoryColor("telemetry", scheme: colorScheme)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Filter Pills + Search + Tail Controls Toolbar
            HStack(spacing: 6) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 5) {
                        ForEach(TrafficLogFilter.allCases) { filter in
                            filterPill(filter)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                // Inline Search Box
                HStack(spacing: 5) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                    TextField("Filter log…", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minWidth: 96, maxWidth: compact ? 150 : 200)
                    if !trimmedSearch.isEmpty {
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help("Clear log search")
                    }
                }
                .padding(.horizontal, 7)
                .padding(.vertical, 3.5)
                .background(
                    TorwaechterTheme.elevatedBackground(for: colorScheme),
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                )

                // Auto-scroll (tail -f) toggle
                Button {
                    autoScroll.toggle()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: autoScroll ? "arrow.down.to.line.compact" : "pause.circle")
                            .font(.system(size: 10.5))
                        Text(compact ? "Tail" : "Auto-Scroll")
                            .font(.caption.weight(.medium))
                    }
                    .foregroundStyle(autoScroll ? Color.accentColor : Color.secondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(
                        autoScroll
                            ? TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme)
                            : TorwaechterTheme.subtleTint(for: colorScheme),
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(
                                autoScroll
                                    ? TorwaechterTheme.badgeStroke(.accentColor, scheme: colorScheme)
                                    : TorwaechterTheme.hairline(for: colorScheme),
                                lineWidth: 0.75
                            )
                    )
                }
                .buttonStyle(.plain)
                .help(autoScroll ? "Following newest traffic automatically (click to pause)" : "Auto-scroll paused (click to follow newest traffic)")

                // Copy Log button
                Button(copiedLog ? "Copied" : (compact ? "Copy" : "Copy Log"), systemImage: copiedLog ? "checkmark" : "doc.on.doc") {
                    copyFilteredLog()
                }
                .controlSize(.small)
                .disabled(filteredRows.isEmpty)
                .help("Copy visible traffic log lines to clipboard")
            }
            .padding(.horizontal, compact ? 12 : 14)
            .padding(.vertical, compact ? 6 : 8)
            .background(TorwaechterTheme.elevatedBackground(for: colorScheme))

            Divider()

            // Color-Coded Stream Body
            GeometryReader { geo in
                ScrollViewReader { proxy in
                    ScrollView([.vertical, .horizontal]) {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            if chronologicalRows.isEmpty {
                                emptyStreamView
                            } else if filteredRows.isEmpty {
                                noMatchesView
                            } else {
                                ForEach(Array(filteredRows.enumerated()), id: \.element.id) { index, row in
                                    TrafficLogLineView(
                                        row: row,
                                        isSelected: model.selected == row.id,
                                        isAlternate: index.isMultiple(of: 2),
                                        searchQuery: trimmedSearch,
                                        maxPathLength: compact ? 44 : 64
                                    ) {
                                        model.selected = row.id
                                    }
                                }
                                Color.clear
                                    .frame(height: 2)
                                    .id("traffic-log-bottom")
                            }
                        }
                        .frame(minWidth: max(geo.size.width - 2, 640), alignment: .leading)
                        .padding(.vertical, 4)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(
                        TorwaechterTheme.consoleBackground(for: colorScheme),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                    )
                    .onChange(of: filteredRows.last?.id) { _, _ in
                        guard autoScroll else { return }
                        proxy.scrollTo("traffic-log-bottom", anchor: .bottom)
                    }
                }
            }
            .padding(.horizontal, compact ? 12 : 14)
            .padding(.vertical, compact ? 8 : 10)
        }
        .background(TorwaechterTheme.canvasBackground(for: colorScheme))
    }

    @ViewBuilder
    private func filterPill(_ filter: TrafficLogFilter) -> some View {
        let isActive = (activeFilter == filter)
        let total = count(for: filter)
        let pillAccent = accent(for: filter)

        Button {
            activeFilter = filter
        } label: {
            HStack(spacing: 4) {
                Image(systemName: filter.systemImage)
                    .font(.system(size: 10, weight: .semibold))
                Text(filter.title)
                    .font(.system(size: 11, weight: isActive ? .semibold : .medium))
                Text("\(total)")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .padding(.horizontal, 4)
                    .padding(.vertical, 0.5)
                    .background(
                        isActive ? pillAccent.opacity(colorScheme == .dark ? 0.30 : 0.20) : TorwaechterTheme.subtleTint(for: colorScheme),
                        in: Capsule()
                    )
            }
            .foregroundStyle(isActive ? pillAccent : Color.secondary)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(
                isActive ? TorwaechterTheme.badgeFill(pillAccent, scheme: colorScheme) : Color.clear,
                in: Capsule()
            )
            .overlay(
                Capsule()
                    .strokeBorder(
                        isActive ? TorwaechterTheme.badgeStroke(pillAccent, scheme: colorScheme) : TorwaechterTheme.hairline(for: colorScheme),
                        lineWidth: 0.75
                    )
            )
        }
        .buttonStyle(.plain)
        .fixedSize()
    }

    @ViewBuilder
    private var emptyStreamView: some View {
        let palette = SyntaxPalette.forScheme(colorScheme)
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: model.running ? "antenna.radiowaves.left.and.right" : "waveform.path.ecg")
                    .foregroundStyle(model.running ? palette.logInfo : palette.consoleDimFg)
                Text(model.running ? "Waiting for proxied traffic on 127.0.0.1:\(model.port)…" : "Live Traffic Log is idle")
                    .font(.system(.caption, design: .monospaced).weight(.semibold))
                    .foregroundStyle(palette.consoleDefaultFg)
            }
            Text(
                model.running
                    ? "Launch a scoped command or target app through the loopback proxy. Every captured exchange streams here in real time."
                    : "Start a local recording session to stream color-coded HTTP requests, responses, latencies, and privacy findings here."
            )
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(palette.consoleDimFg)

            if !model.running, let onStartRecording {
                Button("Start Recording…", systemImage: "record.circle") {
                    onStartRecording()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
        }
        .padding(14)
    }

    @ViewBuilder
    private var noMatchesView: some View {
        let palette = SyntaxPalette.forScheme(colorScheme)
        HStack(spacing: 10) {
            Image(systemName: "line.3.horizontal.decrease.circle")
                .foregroundStyle(palette.consoleDimFg)
            Text("No traffic lines match \(activeFilter.title)\(trimmedSearch.isEmpty ? "" : " + \"\(trimmedSearch)\"").")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(palette.consoleDimFg)
            Button("Reset") {
                activeFilter = .all
                searchText = ""
            }
            .controlSize(.small)
        }
        .padding(14)
    }

    private func copyFilteredLog() {
        let lines = filteredRows.map { TrafficLogFormatter.plainText($0) }.joined(separator: "\n")
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(lines, forType: .string)
        copiedLog = true
        copyResetTask?.cancel()
        copyResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            copiedLog = false
        }
    }
}

// MARK: - Individual Clickable Traffic Log Line

private struct TrafficLogLineView: View {
    let row: Row
    let isSelected: Bool
    let isAlternate: Bool
    let searchQuery: String
    let maxPathLength: Int
    let onSelect: () -> Void

    @Environment(\.colorScheme) private var colorScheme
    @State private var isHovered = false

    private var formattedLine: AttributedString {
        var attributed = TrafficLogFormatter.format(row, scheme: colorScheme, maxPathLength: maxPathLength)
        if !searchQuery.isEmpty {
            let bg = SyntaxPalette.forScheme(colorScheme).searchMatchBg
            ANSIRenderer.applySearchHighlight(to: &attributed, query: searchQuery, background: bg)
        }
        return attributed
    }

    private var rowBackground: Color {
        if isSelected {
            return Color.accentColor.opacity(colorScheme == .dark ? 0.22 : 0.14)
        }
        if isHovered {
            return TorwaechterTheme.subtleTint(for: colorScheme)
        }
        if isAlternate {
            return colorScheme == .dark ? Color.white.opacity(0.018) : Color.black.opacity(0.015)
        }
        return .clear
    }

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 0) {
                Rectangle()
                    .fill(isSelected ? Color.accentColor : Color.clear)
                    .frame(width: 3)

                Text(formattedLine)
                    .font(.system(size: 11.5, design: .monospaced))
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 3.5)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(rowBackground)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
    }
}
