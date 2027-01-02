import SwiftUI

// MARK: - Unified macOS Surface & Visual Tokens

struct TorwaechterCardModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    var tint: Color?
    var cornerRadius: CGFloat
    var padding: CGFloat

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content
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

extension View {
    func torwaechterCard(
        tint: Color? = nil,
        cornerRadius: CGFloat = 12,
        padding: CGFloat = 14
    ) -> some View {
        modifier(TorwaechterCardModifier(tint: tint, cornerRadius: cornerRadius, padding: padding))
    }
}

/// Numbered circular step badge for guided multi-step workflows (Monitor, Reports, Onboarding).
struct TorwaechterStepBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let number: Int
    var accent: Color = .accentColor

    var body: some View {
        Text("\(number)")
            .font(.caption.bold().monospacedDigit())
            .foregroundStyle(accent)
            .frame(width: 22, height: 22)
            .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Circle())
            .overlay(Circle().strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 1))
    }
}

/// Semantic HTTP method pill used consistently across Exchanges, Detail Inspector, and Compare views.
struct HTTPMethodBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let method: String

    var body: some View {
        let normalized = method.uppercased()
        let accent = TorwaechterTheme.methodColor(normalized, scheme: colorScheme)
        Text(normalized)
            .font(.system(.caption2, design: .monospaced).weight(.semibold))
            .foregroundStyle(accent)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(
                TorwaechterTheme.badgeFill(accent, scheme: colorScheme),
                in: RoundedRectangle(cornerRadius: 5, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
            )
            .fixedSize()
    }
}

/// Compact brand header for the sidebar showing the Torwächter emblem and live recording state.
struct TorwaechterSidebarHeader: View {
    @Environment(\.colorScheme) private var colorScheme
    let running: Bool

    var body: some View {
        HStack(spacing: 10) {
            TorwaechterLogoMark(size: 28)
            VStack(alignment: .leading, spacing: 1.5) {
                Text("Torwächter")
                    .font(.subheadline.weight(.semibold))
                HStack(spacing: 5) {
                    Circle()
                        .fill(running ? Color.red : Color.secondary.opacity(0.55))
                        .frame(width: 6, height: 6)
                    Text(running ? "Recording · Loopback" : "Ready · Loopback")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(running ? Color.red : Color.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }
}

// MARK: - Contextual `?` Help Popover

/// Compact `?` help button that opens a clean, native popover explaining a concept, metric, or setting.
struct HelpPopoverButton: View {
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    let message: String
    var tip: String? = nil
    var width: CGFloat = 310

    @State private var isPresented = false
    @State private var isHovered = false

    var body: some View {
        Button {
            isPresented.toggle()
        } label: {
            Image(systemName: isHovered || isPresented ? "questionmark.circle.fill" : "questionmark.circle")
                .font(.caption)
                .foregroundStyle(isHovered || isPresented ? Color.accentColor : Color.secondary)
                .frame(width: 18, height: 18)
                .background(
                    Circle()
                        .fill(isHovered || isPresented ? TorwaechterTheme.badgeFill(.accentColor, scheme: colorScheme) : .clear)
                )
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
        .help("Learn about \(title)")
        .accessibilityLabel("Help: \(title)")
        .popover(isPresented: $isPresented, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 7) {
                    Image(systemName: "questionmark.circle.fill")
                        .foregroundStyle(Color.accentColor)
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                }
                Divider()
                Text(message)
                    .font(.callout)
                    .foregroundStyle(.primary)
                    .lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)
                if let tip, !tip.isEmpty {
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "lightbulb.fill")
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .padding(.top, 1)
                        Text(tip)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineSpacing(1.5)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(9)
                    .frame(maxWidth: .infinity, alignment: .leading)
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
            .padding(14)
            .frame(width: width, alignment: .leading)
        }
    }
}
