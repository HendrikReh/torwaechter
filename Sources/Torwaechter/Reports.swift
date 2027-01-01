import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct Reports: View {
    @ObservedObject var model: Recorder
    @State private var first = ""
    @State private var second = ""
    @State private var format = "html"
    @State private var result = "Select a session to inspect its evidence."
    @State private var busy = false
    @State private var preview = ""
    @State private var copiedOutput = false
    @State private var copyResetTask: Task<Void, Never>?

    private var sessions: [String] { model.sessions }
    private var policy: String { first + "/" + format }
    private var isSameSessionSelected: Bool { !first.isEmpty && first == second }
    private var canCompare: Bool { !first.isEmpty && !second.isEmpty && first != second }
    private var isPreviewValid: Bool { !first.isEmpty && preview == policy }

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
            ForEach(sessions, id: \.self) { Text($0).tag($0) }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Section 1: Audit & Compare
            VStack(alignment: .leading, spacing: 9) {
                HStack(spacing: 8) {
                    TorwaechterStepBadge(number: 1)
                    Text("Audit & Compare")
                        .font(.subheadline.weight(.semibold))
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
            .torwaechterCard(cornerRadius: 12, padding: 12)

            // Section 2: Sanitized Export
            VStack(alignment: .leading, spacing: 9) {
                HStack(spacing: 8) {
                    TorwaechterStepBadge(number: 2)
                    Text("Sanitized Export")
                        .font(.subheadline.weight(.semibold))
                    HelpPopoverButton(
                        title: "Sanitized Exports & Preview Requirement",
                        message: "Exports always apply Torwächter's redaction policy so secrets and tokens stay excluded. Previewing first renders the exact sanitized output below so you can verify redactions before writing a file to disk.",
                        tip: "Changing the selected session or format invalidates the preview until you click \"1. Preview Sanitized\" again."
                    )
                }
                HStack(spacing: 8) {
                    Picker("Format", selection: $format) {
                        ForEach(["html", "json", "jsonl", "har", "csv"], id: \.self) {
                            Text($0.uppercased()).tag($0)
                        }
                    }
                    .frame(width: 170)

                    Button("1. Preview Sanitized") {
                        run(["export", "--session", first, "--format", format], validating: policy)
                    }
                    .disabled(first.isEmpty)
                    .help("Render the sanitized export output below to verify redactions before saving")

                    Button("2. Save Export…") {
                        let panel = NSSavePanel()
                        panel.nameFieldStringValue = "audit." + format
                        if panel.runModal() == .OK, let url = panel.url {
                            run(["export", "--session", first, "--format", format, "--out", url.path])
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!isPreviewValid)
                    .help(isPreviewValid
                          ? "Write the verified sanitized export to a file"
                          : "Click Preview first to verify sanitized output before saving")

                    if busy { ProgressView().controlSize(.small) }
                }
                if !isPreviewValid {
                    Label("Preview required before saving so you can verify redactions", systemImage: "eye")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .torwaechterCard(cornerRadius: 12, padding: 12)

            // Output Header & Viewer
            HStack {
                Text("Output")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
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
                    .font(.system(.body, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.10), lineWidth: 1)
            )
        }
        .padding()
        .disabled(busy)
        .frame(minWidth: 760, minHeight: 460)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            first = model.session ?? model.current?.session ?? sessions.first ?? ""
            if second.isEmpty || second == first {
                second = sessions.first(where: { $0 != first }) ?? ""
            }
        }
    }
}
