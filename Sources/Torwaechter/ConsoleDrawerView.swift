import SwiftUI

// MARK: - Dual-Mode Console Drawer Tab

enum ConsoleDrawerTab: String, CaseIterable, Identifiable, Sendable {
    case terminal = "Scoped Terminal"
    case trafficLog = "Live Traffic Log"

    var id: String { rawValue }

    var systemImage: String {
        switch self {
        case .terminal: "terminal"
        case .trafficLog: "waveform.path.ecg"
        }
    }
}

// MARK: - Unified Dual-Mode Colored Console Drawer

struct ConsoleDrawerView: View {
    @ObservedObject var model: Recorder
    @ObservedObject var terminal: ScopedTerminalSession
    var compact: Bool = true
    var onExpandToTab: (() -> Void)? = nil
    var onClose: (() -> Void)? = nil
    var onStartRecording: (() -> Void)? = nil

    @Environment(\.colorScheme) private var colorScheme
    @State private var activeTab: ConsoleDrawerTab

    init(
        model: Recorder,
        terminal: ScopedTerminalSession? = nil,
        initialTab: ConsoleDrawerTab = .terminal,
        compact: Bool = true,
        onExpandToTab: (() -> Void)? = nil,
        onClose: (() -> Void)? = nil,
        onStartRecording: (() -> Void)? = nil
    ) {
        self.model = model
        self.terminal = terminal ?? model.terminal
        self.compact = compact
        self.onExpandToTab = onExpandToTab
        self.onClose = onClose
        self.onStartRecording = onStartRecording
        self._activeTab = State(initialValue: initialTab)
    }

    private var errorRowCount: Int {
        model.visibleRows.reduce(0) { partial, row in
            let isErr = row.visibilityTier == .tlsFailed || row.visibilityTier == .tunnelError || row.status >= 400
            return partial + (isErr ? 1 : 0)
        }
    }

    private var findingRowCount: Int {
        model.visibleRows.reduce(0) { $0 + ($1.findings.isEmpty ? 0 : 1) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            drawerHeaderBar
            Divider()

            switch activeTab {
            case .terminal:
                ScopedTerminalView(
                    model: model,
                    terminal: terminal,
                    compact: compact,
                    onExpandToTab: nil,
                    onClose: nil,
                    onStartRecording: onStartRecording,
                    embeddedInDrawer: true
                )
            case .trafficLog:
                LiveTrafficLogView(
                    model: model,
                    compact: compact,
                    onStartRecording: onStartRecording
                )
            }
        }
        .background(TorwaechterTheme.canvasBackground(for: colorScheme))
    }

    private var drawerHeaderBar: some View {
        HStack(spacing: 10) {
            // Segmented Drawer Mode Switcher
            HStack(spacing: 3) {
                ForEach(ConsoleDrawerTab.allCases) { tab in
                    drawerTabButton(tab)
                }
            }
            .padding(2.5)
            .background(
                TorwaechterTheme.subtleTint(for: colorScheme),
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 0.75)
            )

            // Live status telemetry strip
            if model.running {
                HStack(spacing: 5) {
                    Circle()
                        .fill(TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme))
                        .frame(width: 6, height: 6)
                    Text("127.0.0.1:\(model.port)")
                        .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 7)
                .padding(.vertical, 2.5)
                .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
            }

            if activeTab == .trafficLog && (findingRowCount > 0 || errorRowCount > 0) {
                HStack(spacing: 6) {
                    if findingRowCount > 0 {
                        let accent = TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
                        Text("\(findingRowCount) findings")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(accent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
                    }
                    if errorRowCount > 0 {
                        let accent = TorwaechterTheme.statusColor(500, tier: .tlsFailed, scheme: colorScheme)
                        Text("\(errorRowCount) errors")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(accent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
                    }
                }
            }

            Spacer(minLength: 8)

            if let onExpandToTab {
                Button {
                    onExpandToTab()
                } label: {
                    Image(systemName: "arrow.up.left.and.arrow.down.right")
                        .font(.system(size: 11, weight: .medium))
                }
                .buttonStyle(.borderless)
                .controlSize(.small)
                .help("Expand to full Console view")
                .accessibilityLabel("Expand to full Console view")
            }

            if let onClose {
                Button {
                    onClose()
                } label: {
                    HStack(spacing: 3) {
                        Text("⌘J")
                            .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(.secondary)
                        Image(systemName: "xmark")
                            .font(.system(size: 10.5, weight: .semibold))
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2.5)
                    .background(TorwaechterTheme.subtleTint(for: colorScheme), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                }
                .buttonStyle(.plain)
                .help("Hide console drawer (⌘J)")
                .accessibilityLabel("Hide console drawer")
            }
        }
        .padding(.horizontal, compact ? 12 : 14)
        .padding(.vertical, 7)
        .background(.bar)
    }

    @ViewBuilder
    private func drawerTabButton(_ tab: ConsoleDrawerTab) -> some View {
        let isSelected = (activeTab == tab)
        Button {
            activeTab = tab
        } label: {
            HStack(spacing: 5) {
                Image(systemName: tab.systemImage)
                    .font(.system(size: 10.5, weight: .semibold))
                Text(tab.rawValue)
                    .font(.system(size: 11.5, weight: isSelected ? .semibold : .medium))

                switch tab {
                case .terminal:
                    if terminal.isRunning {
                        let green = TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
                        HStack(spacing: 3) {
                            Circle()
                                .fill(green)
                                .frame(width: 6, height: 6)
                            if let pid = terminal.childPID {
                                Text("PID \(String(pid))")
                                    .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                            }
                        }
                        .foregroundStyle(green)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(TorwaechterTheme.badgeFill(green, scheme: colorScheme), in: Capsule())
                    } else if let code = terminal.exitCode {
                        let tone = code == 0
                            ? Color.secondary
                            : TorwaechterTheme.statusColor(400, tier: .inspected, scheme: colorScheme)
                        Text("exit \(code)")
                            .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(tone)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(TorwaechterTheme.badgeFill(tone, scheme: colorScheme), in: Capsule())
                    }
                case .trafficLog:
                    let count = model.visibleRows.count
                    Text("\(count)")
                        .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(
                            isSelected
                                ? TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme)
                                : TorwaechterTheme.subtleTint(for: colorScheme),
                            in: Capsule()
                        )
                }
            }
            .foregroundStyle(isSelected ? Color.primary : Color.secondary)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(
                isSelected ? TorwaechterTheme.cardBackground(for: colorScheme) : Color.clear,
                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(
                        isSelected ? TorwaechterTheme.hairline(for: colorScheme) : Color.clear,
                        lineWidth: 0.75
                    )
            )
            .shadow(
                color: isSelected && colorScheme == .light ? Color.black.opacity(0.06) : .clear,
                radius: 1.5,
                x: 0,
                y: 0.5
            )
        }
        .buttonStyle(.plain)
    }
}
