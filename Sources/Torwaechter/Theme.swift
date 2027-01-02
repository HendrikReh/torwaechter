import AppKit
import SwiftUI

// MARK: - Xcode-Inspired High-Contrast Syntax & Console Palette

struct SyntaxPalette: Sendable {
    let key: Color
    let string: Color
    let number: Color
    let boolean: Color
    let null: Color
    let punctuation: Color
    let redactedBg: Color
    let redactedFg: Color
    let withheldBg: Color
    let withheldFg: Color
    let lineNumber: Color
    let searchMatchBg: Color
    let logTimestamp: Color
    let logURL: Color
    let logInfo: Color
    let logWarn: Color
    let logError: Color
    let logDebug: Color
    let consoleDefaultFg: Color
    let consoleDimFg: Color

    static func forScheme(_ scheme: ColorScheme) -> SyntaxPalette {
        switch scheme {
        case .dark:
            return SyntaxPalette(
                key: Color(red: 0.42, green: 0.83, blue: 0.95),
                string: Color(red: 0.99, green: 0.45, blue: 0.40),
                number: Color(red: 0.84, green: 0.77, blue: 0.44),
                boolean: Color(red: 0.98, green: 0.42, blue: 0.67),
                null: Color(red: 0.62, green: 0.66, blue: 0.74),
                punctuation: Color(red: 0.54, green: 0.59, blue: 0.68),
                redactedBg: Color(red: 0.60, green: 0.14, blue: 0.36, opacity: 0.38),
                redactedFg: Color(red: 0.99, green: 0.68, blue: 0.84),
                withheldBg: Color(red: 0.35, green: 0.41, blue: 0.50, opacity: 0.36),
                withheldFg: Color(red: 0.80, green: 0.84, blue: 0.90),
                lineNumber: Color(red: 0.40, green: 0.45, blue: 0.54),
                searchMatchBg: Color(red: 0.96, green: 0.78, blue: 0.18, opacity: 0.38),
                logTimestamp: Color(red: 0.52, green: 0.57, blue: 0.66),
                logURL: Color(red: 0.38, green: 0.68, blue: 1.00),
                logInfo: Color(red: 0.25, green: 0.76, blue: 0.98),
                logWarn: Color(red: 0.98, green: 0.75, blue: 0.22),
                logError: Color(red: 0.98, green: 0.44, blue: 0.44),
                logDebug: Color(red: 0.56, green: 0.60, blue: 0.68),
                consoleDefaultFg: Color(red: 0.90, green: 0.92, blue: 0.96),
                consoleDimFg: Color(red: 0.56, green: 0.61, blue: 0.70)
            )
        default:
            return SyntaxPalette(
                key: Color(red: 0.05, green: 0.36, blue: 0.67),
                string: Color(red: 0.75, green: 0.11, blue: 0.11),
                number: Color(red: 0.11, green: 0.06, blue: 0.74),
                boolean: Color(red: 0.61, green: 0.13, blue: 0.57),
                null: Color(red: 0.39, green: 0.45, blue: 0.53),
                punctuation: Color(red: 0.43, green: 0.47, blue: 0.54),
                redactedBg: Color(red: 0.97, green: 0.86, blue: 0.92),
                redactedFg: Color(red: 0.62, green: 0.09, blue: 0.32),
                withheldBg: Color(red: 0.89, green: 0.91, blue: 0.95),
                withheldFg: Color(red: 0.28, green: 0.33, blue: 0.41),
                lineNumber: Color(red: 0.55, green: 0.60, blue: 0.68),
                searchMatchBg: Color(red: 0.99, green: 0.86, blue: 0.28, opacity: 0.55),
                logTimestamp: Color(red: 0.41, green: 0.46, blue: 0.55),
                logURL: Color(red: 0.02, green: 0.41, blue: 0.64),
                logInfo: Color(red: 0.02, green: 0.48, blue: 0.72),
                logWarn: Color(red: 0.70, green: 0.36, blue: 0.02),
                logError: Color(red: 0.80, green: 0.13, blue: 0.15),
                logDebug: Color(red: 0.42, green: 0.47, blue: 0.55),
                consoleDefaultFg: Color(red: 0.11, green: 0.13, blue: 0.17),
                consoleDimFg: Color(red: 0.42, green: 0.47, blue: 0.55)
            )
        }
    }
}

// MARK: - Native macOS Pro Instrument Design System

enum TorwaechterTheme {
    typealias SyntaxPalette = Torwaechter.SyntaxPalette

    // MARK: Surface & Hairline Tokens

    static func canvasBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.09, green: 0.10, blue: 0.12)
            : Color(red: 0.95, green: 0.96, blue: 0.98)
    }

    static func cardBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.12, green: 0.13, blue: 0.16)
            : Color(red: 1.00, green: 1.00, blue: 1.00)
    }

    static func elevatedBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.15, green: 0.17, blue: 0.21)
            : Color(red: 0.97, green: 0.98, blue: 0.99)
    }

    static func consoleBackground(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color(red: 0.07, green: 0.08, blue: 0.10)
            : Color(red: 0.98, green: 0.985, blue: 0.995)
    }

    static func hairline(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.white.opacity(0.11)
            : Color.black.opacity(0.09)
    }

    static func subtleTint(for scheme: ColorScheme) -> Color {
        scheme == .dark
            ? Color.white.opacity(0.05)
            : Color.black.opacity(0.035)
    }

    // MARK: Semantic HTTP Method Colors

    static func methodColor(_ method: String, scheme: ColorScheme) -> Color {
        let isDark = (scheme == .dark)
        switch method.uppercased() {
        case "GET":
            return isDark
                ? Color(red: 0.38, green: 0.68, blue: 1.00)
                : Color(red: 0.08, green: 0.38, blue: 0.80)
        case "POST":
            return isDark
                ? Color(red: 0.28, green: 0.86, blue: 0.56)
                : Color(red: 0.07, green: 0.52, blue: 0.29)
        case "PUT", "PATCH":
            return isDark
                ? Color(red: 0.99, green: 0.72, blue: 0.26)
                : Color(red: 0.76, green: 0.41, blue: 0.02)
        case "DELETE":
            return isDark
                ? Color(red: 0.99, green: 0.44, blue: 0.44)
                : Color(red: 0.80, green: 0.14, blue: 0.16)
        case "CONNECT":
            return isDark
                ? Color(red: 0.45, green: 0.82, blue: 0.88)
                : Color(red: 0.12, green: 0.46, blue: 0.56)
        case "HEAD", "OPTIONS":
            return isDark
                ? Color(red: 0.64, green: 0.69, blue: 0.78)
                : Color(red: 0.38, green: 0.43, blue: 0.51)
        default:
            return isDark
                ? Color(red: 0.68, green: 0.72, blue: 0.80)
                : Color(red: 0.40, green: 0.45, blue: 0.52)
        }
    }

    // MARK: Status Code Family Colors

    static func statusColor(_ status: Int, tier: VisibilityTier = .inspected, scheme: ColorScheme) -> Color {
        let isDark = (scheme == .dark)
        if tier == .tlsFailed || tier == .tunnelError {
            return isDark
                ? Color(red: 0.99, green: 0.43, blue: 0.43)
                : Color(red: 0.80, green: 0.13, blue: 0.16)
        }
        switch status {
        case 200..<300:
            return isDark
                ? Color(red: 0.29, green: 0.85, blue: 0.54)
                : Color(red: 0.08, green: 0.52, blue: 0.28)
        case 300..<400:
            return isDark
                ? Color(red: 0.38, green: 0.68, blue: 1.00)
                : Color(red: 0.09, green: 0.40, blue: 0.82)
        case 400..<500:
            return isDark
                ? Color(red: 0.99, green: 0.71, blue: 0.24)
                : Color(red: 0.78, green: 0.40, blue: 0.02)
        case 500...:
            return isDark
                ? Color(red: 0.99, green: 0.43, blue: 0.43)
                : Color(red: 0.80, green: 0.13, blue: 0.16)
        default:
            return isDark
                ? Color(red: 0.58, green: 0.63, blue: 0.72)
                : Color(red: 0.42, green: 0.47, blue: 0.54)
        }
    }

    // MARK: Latency Grading Colors

    static func latencyColor(ms: Int, scheme: ColorScheme) -> Color {
        let isDark = (scheme == .dark)
        if ms < 150 {
            return isDark
                ? Color(red: 0.29, green: 0.85, blue: 0.54)
                : Color(red: 0.08, green: 0.52, blue: 0.28)
        } else if ms < 500 {
            return isDark
                ? Color(red: 0.99, green: 0.72, blue: 0.25)
                : Color(red: 0.76, green: 0.41, blue: 0.02)
        } else {
            return isDark
                ? Color(red: 0.99, green: 0.44, blue: 0.44)
                : Color(red: 0.80, green: 0.14, blue: 0.16)
        }
    }

    // MARK: Privacy Severity, Category & Badge Styles

    static func categoryColor(_ category: String, scheme: ColorScheme) -> Color {
        let isDark = (scheme == .dark)
        switch category {
        case "fingerprinting":
            return isDark
                ? Color(red: 0.99, green: 0.65, blue: 0.26)
                : Color(red: 0.78, green: 0.36, blue: 0.02)
        case "opaque-payload":
            return isDark
                ? Color(red: 0.99, green: 0.48, blue: 0.68)
                : Color(red: 0.78, green: 0.14, blue: 0.44)
        case "telemetry":
            return isDark
                ? Color(red: 0.77, green: 0.56, blue: 0.99)
                : Color(red: 0.49, green: 0.18, blue: 0.76)
        case "error-reporting":
            return isDark
                ? Color(red: 0.99, green: 0.44, blue: 0.44)
                : Color(red: 0.79, green: 0.14, blue: 0.16)
        case "sdk":
            return isDark
                ? Color(red: 0.55, green: 0.62, blue: 0.99)
                : Color(red: 0.25, green: 0.32, blue: 0.78)
        case "configuration":
            return isDark
                ? Color(red: 0.28, green: 0.82, blue: 0.78)
                : Color(red: 0.05, green: 0.49, blue: 0.48)
        case "api":
            return isDark
                ? Color(red: 0.38, green: 0.68, blue: 1.00)
                : Color(red: 0.08, green: 0.38, blue: 0.80)
        default:
            return isDark
                ? Color(red: 0.60, green: 0.65, blue: 0.73)
                : Color(red: 0.42, green: 0.47, blue: 0.54)
        }
    }

    static func privacySeverityColor(_ severity: String, scheme: ColorScheme) -> Color {
        let isDark = (scheme == .dark)
        switch severity.lowercased() {
        case "high", "critical":
            return isDark
                ? Color(red: 0.99, green: 0.44, blue: 0.44)
                : Color(red: 0.80, green: 0.14, blue: 0.16)
        case "medium", "moderate", "warn":
            return isDark
                ? Color(red: 0.99, green: 0.72, blue: 0.25)
                : Color(red: 0.76, green: 0.41, blue: 0.02)
        case "low", "route-only", "info":
            return isDark
                ? Color(red: 0.42, green: 0.70, blue: 0.99)
                : Color(red: 0.09, green: 0.42, blue: 0.80)
        default:
            return isDark
                ? Color(red: 0.60, green: 0.65, blue: 0.73)
                : Color(red: 0.42, green: 0.47, blue: 0.54)
        }
    }

    static func badgeFill(_ accent: Color, scheme: ColorScheme) -> Color {
        accent.opacity(scheme == .dark ? 0.18 : 0.12)
    }

    static func badgeStroke(_ accent: Color, scheme: ColorScheme) -> Color {
        accent.opacity(scheme == .dark ? 0.38 : 0.28)
    }

    // MARK: Calibrated Standard 16-Color ANSI Palette

    /// Returns a contrast-calibrated color for standard ANSI indices `0...15`
    /// so yellow, cyan, and white remain crisp on both Light and Dark consoles.
    static func ansi16Color(index: Int, scheme: ColorScheme) -> Color {
        let isDark = (scheme == .dark)
        switch index {
        case 0: // Black
            return isDark ? Color(red: 0.28, green: 0.31, blue: 0.38) : Color(red: 0.11, green: 0.13, blue: 0.17)
        case 1: // Red
            return isDark ? Color(red: 0.95, green: 0.39, blue: 0.41) : Color(red: 0.78, green: 0.12, blue: 0.15)
        case 2: // Green
            return isDark ? Color(red: 0.30, green: 0.83, blue: 0.51) : Color(red: 0.08, green: 0.51, blue: 0.25)
        case 3: // Yellow
            return isDark ? Color(red: 0.96, green: 0.77, blue: 0.26) : Color(red: 0.64, green: 0.42, blue: 0.00)
        case 4: // Blue
            return isDark ? Color(red: 0.38, green: 0.66, blue: 0.99) : Color(red: 0.09, green: 0.35, blue: 0.78)
        case 5: // Magenta
            return isDark ? Color(red: 0.80, green: 0.52, blue: 0.98) : Color(red: 0.55, green: 0.15, blue: 0.70)
        case 6: // Cyan
            return isDark ? Color(red: 0.27, green: 0.84, blue: 0.88) : Color(red: 0.04, green: 0.47, blue: 0.56)
        case 7: // White (foreground neutral)
            return isDark ? Color(red: 0.88, green: 0.91, blue: 0.95) : Color(red: 0.30, green: 0.35, blue: 0.43)
        case 8: // Bright Black (Gray)
            return isDark ? Color(red: 0.54, green: 0.59, blue: 0.68) : Color(red: 0.45, green: 0.50, blue: 0.58)
        case 9: // Bright Red
            return isDark ? Color(red: 1.00, green: 0.52, blue: 0.52) : Color(red: 0.88, green: 0.18, blue: 0.20)
        case 10: // Bright Green
            return isDark ? Color(red: 0.42, green: 0.92, blue: 0.62) : Color(red: 0.10, green: 0.60, blue: 0.30)
        case 11: // Bright Yellow
            return isDark ? Color(red: 0.99, green: 0.86, blue: 0.40) : Color(red: 0.73, green: 0.48, blue: 0.00)
        case 12: // Bright Blue
            return isDark ? Color(red: 0.52, green: 0.76, blue: 1.00) : Color(red: 0.15, green: 0.44, blue: 0.88)
        case 13: // Bright Magenta
            return isDark ? Color(red: 0.89, green: 0.66, blue: 1.00) : Color(red: 0.67, green: 0.20, blue: 0.80)
        case 14: // Bright Cyan
            return isDark ? Color(red: 0.45, green: 0.92, blue: 0.96) : Color(red: 0.05, green: 0.55, blue: 0.66)
        default: // 15: Bright White
            return isDark ? Color(red: 0.97, green: 0.98, blue: 1.00) : Color(red: 0.18, green: 0.21, blue: 0.27)
        }
    }
}

// MARK: - Reusable SwiftUI Pro Instrument Components

struct ProCard<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    var tint: Color?
    var cornerRadius: CGFloat
    var padding: CGFloat
    @ViewBuilder var content: () -> Content

    init(
        tint: Color? = nil,
        cornerRadius: CGFloat = 10,
        padding: CGFloat = 12,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.tint = tint
        self.cornerRadius = cornerRadius
        self.padding = padding
        self.content = content
    }

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content()
            .padding(padding)
            .background(TorwaechterTheme.cardBackground(for: colorScheme), in: shape)
            .overlay {
                if let tint {
                    shape
                        .fill(tint.opacity(colorScheme == .dark ? 0.10 : 0.05))
                        .allowsHitTesting(false)
                }
            }
            .overlay {
                shape
                    .strokeBorder(
                        tint?.opacity(colorScheme == .dark ? 0.36 : 0.28)
                            ?? TorwaechterTheme.hairline(for: colorScheme),
                        lineWidth: 1
                    )
                    .allowsHitTesting(false)
            }
            .shadow(
                color: colorScheme == .light ? Color.black.opacity(0.04) : .clear,
                radius: 3,
                x: 0,
                y: 1
            )
    }
}

struct ProSectionHeader: View {
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    var systemImage: String? = nil
    var badge: String? = nil
    var count: Int? = nil
    var tint: Color? = nil

    private var trailingLabel: String? {
        if let badge, !badge.isEmpty { return badge }
        if let count { return "\(count)" }
        return nil
    }

    var body: some View {
        HStack(spacing: 6) {
            if let systemImage, !systemImage.isEmpty {
                Image(systemName: systemImage)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(tint ?? .secondary)
            }
            Text(title.uppercased())
                .font(.system(size: 11, weight: .semibold))
                .tracking(0.55)
                .foregroundStyle(.secondary)

            Spacer(minLength: 4)

            if let label = trailingLabel {
                let accent = tint ?? Color.secondary
                Text(label)
                    .font(.system(.caption2, design: .monospaced).weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(accent)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
                    .overlay(
                        Capsule()
                            .strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
                    )
            }
        }
    }
}

struct ProMethodPill: View {
    @Environment(\.colorScheme) private var colorScheme
    let method: String

    var body: some View {
        let normalized = method.uppercased()
        let accent = TorwaechterTheme.methodColor(normalized, scheme: colorScheme)
        Text(normalized)
            .font(.system(size: 10.5, weight: .bold, design: .monospaced))
            .foregroundStyle(accent)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(
                TorwaechterTheme.badgeFill(accent, scheme: colorScheme),
                in: RoundedRectangle(cornerRadius: 4, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
            )
            .fixedSize()
    }
}

struct ProStatusBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let status: Int
    var tier: VisibilityTier = .inspected

    private var displayText: String {
        if tier == .tlsFailed { return "TLS" }
        if tier == .tunnelError { return "ERR" }
        if status <= 0 { return "TUN" }
        return String(status)
    }

    var body: some View {
        let accent = TorwaechterTheme.statusColor(status, tier: tier, scheme: colorScheme)
        Text(displayText)
            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
            .monospacedDigit()
            .foregroundStyle(accent)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(
                TorwaechterTheme.badgeFill(accent, scheme: colorScheme),
                in: Capsule()
            )
            .overlay(
                Capsule()
                    .strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
            )
            .fixedSize()
    }
}

struct ProLatencyBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let milliseconds: Int

    init(milliseconds: Int) {
        self.milliseconds = milliseconds
    }

    init(ms: Int) {
        self.milliseconds = ms
    }

    var body: some View {
        let accent = TorwaechterTheme.latencyColor(ms: milliseconds, scheme: colorScheme)
        Text("\(String(milliseconds)) ms")
            .font(.system(size: 10.5, weight: .medium, design: .monospaced))
            .monospacedDigit()
            .foregroundStyle(accent)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(
                TorwaechterTheme.badgeFill(accent, scheme: colorScheme),
                in: RoundedRectangle(cornerRadius: 4, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
            )
            .fixedSize()
    }
}

struct ProSentinelPill: View {
    enum Kind: String, Sendable {
        case redacted
        case withheld

        var label: String {
            switch self {
            case .redacted: "[redacted]"
            case .withheld: "[withheld]"
            }
        }

        var icon: String {
            switch self {
            case .redacted: "lock.shield.fill"
            case .withheld: "eye.slash.fill"
            }
        }
    }

    @Environment(\.colorScheme) private var colorScheme
    let kind: Kind

    init(_ kind: Kind) {
        self.kind = kind
    }

    init(kind: Kind) {
        self.kind = kind
    }

    init?(sentinel: String) {
        switch sentinel {
        case "[redacted]": self.kind = .redacted
        case "[withheld]": self.kind = .withheld
        default: return nil
        }
    }

    var body: some View {
        let palette = SyntaxPalette.forScheme(colorScheme)
        let fg = (kind == .redacted) ? palette.redactedFg : palette.withheldFg
        let bg = (kind == .redacted) ? palette.redactedBg : palette.withheldBg

        HStack(spacing: 3) {
            Image(systemName: kind.icon)
                .font(.system(size: 9, weight: .semibold))
            Text(kind.label)
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
        }
        .foregroundStyle(fg)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(bg, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 4, style: .continuous)
                .strokeBorder(fg.opacity(colorScheme == .dark ? 0.35 : 0.25), lineWidth: 0.75)
        )
        .fixedSize()
    }
}
