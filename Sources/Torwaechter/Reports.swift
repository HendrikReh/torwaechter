import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct Reports: View {
    @ObservedObject var model: Recorder
    @Environment(\.colorScheme) private var colorScheme
    @State private var first = ""
    @State private var second = ""
    @State private var format = "html"
    @State private var includeUnredacted = false
    @State private var result = "Select a session to inspect its evidence."
    @State private var busy = false
    @State private var preview = ""
    @State private var copiedOutput = false
    @State private var copyResetTask: Task<Void, Never>?

    private var sessions: [String] { model.sessions }
    private var policy: String { first + "/" + format + "/" + (includeUnredacted ? "unredacted" : "sanitized") }
    private var isSameSessionSelected: Bool { !first.isEmpty && first == second }
    private var canCompare: Bool { !first.isEmpty && !second.isEmpty && first != second }
    private var isPreviewValid: Bool { !first.isEmpty && preview == policy }

    private func exportArgs(outPath: String? = nil) -> [String] {
        var args = ["export", "--session", first, "--format", format]
        if includeUnredacted { args.append("--unredacted") }
        if let outPath { args += ["--out", outPath] }
        return args
    }

    private func run(_ args: [String], validating: String = "") {
        busy = true
        preview = ""
        copiedOutput = false
        Task {
            defer { busy = false }
            do {
                let data = try await Task.detached { try Engine.read(args) }.value
                result = data.isEmpty ? "Export complete." : String(decoding: data, as: UTF8.self)
                preview = validating
            } catch { result = error.localizedDescription }
        }
    }

    private func pick(_ title: String, selection: Binding<String>) -> some View {
        Picker(title, selection: selection) {
            Text("Select session").tag("")
            ForEach(sessions, id: \.self) {
                Text(model.pickerLabel(forSession: $0)).tag($0)
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Workspace Header
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text("Audit & Export")
                            .font(.title2.bold())
                        let policyAccent = includeUnredacted
                            ? TorwaechterTheme.privacySeverityColor("medium", scheme: colorScheme)
                            : TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
                        Text(includeUnredacted ? "Unredacted Opt-In" : "Sanitized Default")
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(policyAccent)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(TorwaechterTheme.badgeFill(policyAccent, scheme: colorScheme), in: Capsule())
                            .overlay(
                                Capsule()
                                    .strokeBorder(TorwaechterTheme.badgeStroke(policyAccent, scheme: colorScheme), lineWidth: 0.75)
                            )
                    }
                    Text("Generate session evidence reports, compare destination diffs, and export sanitized artifacts safely.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Label(
                        "Scope boundary: Exported audits cover proxy-observed traffic only and cannot rule out proxy-evading or app-layer encrypted collection.",
                        systemImage: "info.circle"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
                if !sessions.isEmpty {
                    Text("\(sessions.count) \(sessions.count == 1 ? "session" : "sessions")")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                }
            }

            // Section 1: Audit & Compare
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    TorwaechterStepBadge(number: 1)
                    ProSectionHeader(
                        title: "Audit & Compare",
                        systemImage: "doc.text.magnifyingglass",
                        badge: first.isEmpty ? nil : model.displayName(forSession: first),
                        tint: .accentColor
                    )
                }
                HStack(spacing: 8) {
                    pick("Session", selection: $first)
                    Button("Audit") { run(["audit", "--session", first]) }
                        .disabled(first.isEmpty)
                        .help("Generate a summary of hosts, coverage, and privacy findings for the selected session")
                    pick("Compare with", selection: $second)
                    Button("Compare") { run(["compare", first, second]) }
                        .disabled(!canCompare)
                        .help(isSameSessionSelected
                              ? "Choose two different sessions to compare"
                              : "Diff destinations, byte volumes, and findings between the two selected sessions")
                }
                if isSameSessionSelected {
                    Label("Select two different sessions to compare.", systemImage: "info.circle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .torwaechterCard(cornerRadius: 12, padding: 13)

            // Section 2: Export
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    TorwaechterStepBadge(
                        number: 2,
                        accent: includeUnredacted
                            ? TorwaechterTheme.privacySeverityColor("medium", scheme: colorScheme)
                            : .accentColor
                    )
                    ProSectionHeader(
                        title: includeUnredacted ? "Unredacted Export" : "Sanitized Export",
                        systemImage: includeUnredacted ? "exclamationmark.shield" : "lock.shield",
                        badge: format.uppercased(),
                        tint: includeUnredacted
                            ? TorwaechterTheme.privacySeverityColor("medium", scheme: colorScheme)
                            : TorwaechterTheme.statusColor(200, tier: .inspected, scheme: colorScheme)
                    )
                    HelpPopoverButton(
                        title: "Exports & Preview Requirement",
                        message: "Exports are sanitized by default so secrets, headers, bodies, and routes stay excluded when sharing. Enable \"Include unredacted local data\" only when you explicitly want full local records written to disk.",
                        tip: "Changing the selected session, format, or unredacted toggle invalidates the preview until you click Preview again."
                    )
                }
                HStack(spacing: 8) {
                    Picker("Format", selection: $format) {
                        ForEach(["html", "json", "jsonl", "har", "csv"], id: \.self) {
                            Text($0.uppercased()).tag($0)
                        }
                    }
                    .frame(width: 170)

                    Button(includeUnredacted ? "1. Preview Unredacted" : "1. Preview Sanitized") {
                        run(exportArgs(), validating: policy)
                    }
                    .disabled(first.isEmpty)
                    .help(includeUnredacted
                          ? "Preview export summary before writing unredacted local data to disk"
                          : "Render the sanitized export summary below to verify redactions before saving")

                    Button("2. Save Export…") {
                        let panel = NSSavePanel()
                        panel.nameFieldStringValue = "audit." + format
                        if panel.runModal() == .OK, let url = panel.url {
                            run(exportArgs(outPath: url.path))
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!isPreviewValid)
                    .help(isPreviewValid
                          ? "Write the verified export to a file"
                          : "Click Preview first before saving")

                    if busy { ProgressView().controlSize(.small) }
                }
                Toggle("Include unredacted local data (--unredacted)", isOn: $includeUnredacted)
                    .font(.caption)
                    .help("Off by default. Enable to write full unredacted headers, query values, bodies, routes, and client info to the exported file.")
                if includeUnredacted {
                    Label("Warning: export will include unredacted headers, query values, bodies, and routes. Review carefully before sharing.", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                } else if !isPreviewValid {
                    Label("Preview required before saving so you can verify export policy", systemImage: "eye")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .torwaechterCard(
                tint: includeUnredacted ? TorwaechterTheme.privacySeverityColor("medium", scheme: colorScheme) : nil,
                cornerRadius: 12,
                padding: 13
            )

            // Output Header & Viewer
            HStack(spacing: 8) {
                ProSectionHeader(title: "Report Output", systemImage: "terminal")
                Button(copiedOutput ? "Copied" : "Copy Output", systemImage: copiedOutput ? "checkmark" : "doc.on.doc") {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(result, forType: .string)
                    copiedOutput = true
                    copyResetTask?.cancel()
                    copyResetTask = Task { @MainActor in
                        try? await Task.sleep(for: .seconds(2))
                        guard !Task.isCancelled else { return }
                        copiedOutput = false
                    }
                }
                .controlSize(.small)
                .disabled(result.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .help("Copy the generated report or sanitized export output to the clipboard")
            }

            ScrollView([.vertical, .horizontal]) {
                Text(result)
                    .textSelection(.enabled)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(SyntaxPalette.forScheme(colorScheme).consoleDefaultFg)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(
                TorwaechterTheme.consoleBackground(for: colorScheme),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
            )
        }
        .padding(18)
        .disabled(busy)
        .frame(minWidth: 520, minHeight: 460)
        .background(TorwaechterTheme.canvasBackground(for: colorScheme))
        .onAppear {
            first = model.session ?? model.current?.session ?? sessions.first ?? ""
            if second.isEmpty || second == first {
                second = sessions.first(where: { $0 != first }) ?? ""
            }
        }
        .onDisappear {
            copyResetTask?.cancel()
        }
    }
}
