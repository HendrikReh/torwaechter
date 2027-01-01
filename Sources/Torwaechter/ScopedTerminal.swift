import AppKit
import Darwin
import Foundation
import SwiftUI

// MARK: - PTY-Backed In-App Scoped Terminal Session

@MainActor final class ScopedTerminalSession: ObservableObject {
    @Published var output: String = ""
    @Published var isRunning: Bool = false
    @Published var exitCode: Int32?
    @Published var lastCommand: String = ""
    @Published var childPID: Int32?
    @Published var launchError: String = ""

    private var process: Process?
    private var masterFD: Int32 = -1
    private var readSource: DispatchSourceRead?
    private static let maxBufferBytes = 256 * 1024

    /// Strips ANSI CSI/OSC escape sequences and normalizes CRLF for crisp readable output.
    nonisolated static func stripANSI(_ raw: String) -> String {
        var text = raw.replacingOccurrences(of: "\r\n", with: "\n")
        // Remove OSC sequences: ESC ] ... (BEL or ESC \)
        text = text.replacingOccurrences(
            of: #"\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)"#,
            with: "",
            options: .regularExpression
        )
        // Remove CSI sequences: ESC [ ... final byte
        text = text.replacingOccurrences(
            of: #"\x1B\[[0-9;?]*[ -/]*[@-~]"#,
            with: "",
            options: .regularExpression
        )
        // Remove remaining 2-byte ESC sequences
        text = text.replacingOccurrences(
            of: #"\x1B[@-Z\\-_]"#,
            with: "",
            options: .regularExpression
        )
        // Normalize any standalone carriage returns into newlines
        text = text.replacingOccurrences(of: "\r", with: "\n")
        return text
    }

    /// Creates a nonisolated DispatchSourceRead for a PTY master descriptor (safe under Swift 6 strict concurrency).
    private nonisolated static func makePTYReadSource(
        masterFD: Int32,
        onChunk: @escaping @Sendable (String) -> Void
    ) -> DispatchSourceRead {
        let source = DispatchSource.makeReadSource(
            fileDescriptor: masterFD,
            queue: .global(qos: .userInitiated)
        )
        source.setEventHandler {
            var buffer = [UInt8](repeating: 0, count: 8192)
            var chunks = Data()
            while true {
                let n = Darwin.read(masterFD, &buffer, buffer.count)
                if n > 0 {
                    chunks.append(buffer, count: n)
                } else if n == 0 {
                    source.cancel()
                    break
                } else {
                    let err = errno
                    if err == EAGAIN || err == EWOULDBLOCK {
                        break
                    }
                    // EIO is normal on macOS PTY master once the slave side closes
                    source.cancel()
                    break
                }
            }
            if !chunks.isEmpty {
                let cleaned = ScopedTerminalSession.stripANSI(String(decoding: chunks, as: UTF8.self))
                onChunk(cleaned)
            }
        }
        source.setCancelHandler {
            Darwin.close(masterFD)
        }
        return source
    }

    /// Attaches a nonisolated Process terminationHandler (safe under Swift 6 strict concurrency).
    private nonisolated static func attachTerminationHandler(
        to proc: Process,
        onExit: @escaping @Sendable (Int32) -> Void
    ) {
        proc.terminationHandler = { finished in
            onExit(finished.terminationStatus)
        }
    }

    func run(command: String) {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }

        stop()
        launchError = ""
        exitCode = nil
        lastCommand = trimmed

        if !output.isEmpty && !output.hasSuffix("\n") {
            output.append("\n")
        }
        output.append("$ \(trimmed)\n")

        var master: Int32 = -1
        var slave: Int32 = -1
        var ws = winsize(ws_row: 40, ws_col: 120, ws_xpixel: 0, ws_ypixel: 0)
        guard Darwin.openpty(&master, &slave, nil, nil, &ws) == 0 else {
            launchError = "Failed to allocate pseudo-terminal (errno \(errno))."
            return
        }

        let flags = fcntl(master, F_GETFL)
        if flags >= 0 {
            _ = fcntl(master, F_SETFL, flags | O_NONBLOCK)
        }

        let slaveHandle = FileHandle(fileDescriptor: slave, closeOnDealloc: false)
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/zsh")
        proc.arguments = ["-l", "-c", trimmed]
        proc.standardInput = slaveHandle
        proc.standardOutput = slaveHandle
        proc.standardError = slaveHandle

        var env = ProcessInfo.processInfo.environment
        env["TERM"] = "xterm-256color"
        proc.environment = env

        let source = Self.makePTYReadSource(masterFD: master) { [weak self] cleaned in
            Task { @MainActor [weak self] in
                self?.appendOutput(cleaned)
            }
        }

        Self.attachTerminationHandler(to: proc) { [weak self] status in
            Task { @MainActor [weak self] in
                self?.handleExit(status: status)
            }
        }

        do {
            try proc.run()
            Darwin.close(slave)
            self.process = proc
            self.masterFD = master
            self.readSource = source
            self.childPID = proc.processIdentifier
            self.isRunning = true
            source.resume()
        } catch {
            Darwin.close(slave)
            source.resume()
            source.cancel()
            launchError = error.localizedDescription
            appendOutput("[Failed to launch: \(error.localizedDescription)]\n")
        }
    }

    private func handleExit(status: Int32) {
        guard isRunning || process != nil else { return }
        isRunning = false
        exitCode = status
        childPID = nil
        process = nil
        masterFD = -1
        if let src = readSource, !src.isCancelled {
            src.cancel()
        }
        readSource = nil
        appendOutput("\n[Process exited with status \(status)]\n")
    }

    func sendLine(_ text: String) {
        sendRaw(text + "\n")
    }

    func sendInterrupt() {
        sendRaw("\u{03}")
    }

    func sendRaw(_ text: String) {
        guard isRunning, masterFD >= 0 else { return }
        let bytes = Array(text.utf8)
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = Darwin.write(masterFD, base, raw.count)
        }
    }

    func stop() {
        if let proc = process, proc.isRunning {
            proc.terminate()
        }
        if let src = readSource, !src.isCancelled {
            src.cancel()
        }
        readSource = nil
        masterFD = -1
        process = nil
        childPID = nil
        isRunning = false
    }

    func clear() {
        output = ""
        launchError = ""
    }

    func copyOutput() {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(output, forType: .string)
    }

    private func appendOutput(_ text: String) {
        guard !text.isEmpty else { return }
        output.append(text)
        if output.utf8.count > Self.maxBufferBytes {
            let suffix = String(output.suffix(Self.maxBufferBytes / 2))
            output = "… [earlier output truncated]\n" + suffix
        }
    }
}

// MARK: - In-App Scoped Terminal View

struct ScopedTerminalView: View {
    @ObservedObject var model: Recorder
    @ObservedObject var terminal: ScopedTerminalSession
    var compact: Bool = false
    var onExpandToTab: (() -> Void)? = nil
    var onClose: (() -> Void)? = nil
    var onStartRecording: (() -> Void)? = nil
    @State private var inputLine = ""
    @State private var copiedOutput = false
    @State private var copyResetTask: Task<Void, Never>?

    private var activeCommand: String {
        if terminal.isRunning && !terminal.lastCommand.isEmpty {
            return terminal.lastCommand
        }
        return model.scopedLaunchCommand
    }

    private var statusAccent: Color {
        if terminal.isRunning { return .green }
        if let code = terminal.exitCode, code != 0 { return .orange }
        return .secondary
    }

    private var statusLabel: String {
        if terminal.isRunning, let pid = terminal.childPID {
            return compact ? "Scoped Terminal · PID \(pid)" : "Running · PID \(pid)"
        }
        if let code = terminal.exitCode {
            return compact ? "Scoped Terminal · Exited (\(code))" : "Exited (\(code))"
        }
        return "Scoped Terminal"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Controls Header (.bar surface + refined status pill)
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(statusAccent)
                        .frame(width: 7, height: 7)
                    Text(statusLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(terminal.isRunning || (terminal.exitCode != nil && terminal.exitCode != 0) ? statusAccent : Color.secondary)
                        .monospacedDigit()
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(statusAccent.opacity(0.12), in: Capsule())
                .overlay(Capsule().strokeBorder(statusAccent.opacity(0.24), lineWidth: 0.75))

                HelpPopoverButton(
                    title: "Scoped Console vs. Terminal.app",
                    message: "The built-in Scoped Console streams stdout/stderr logs and supports line-by-line standard input side-by-side with live traffic charts. ANSI escape codes are stripped for readability.",
                    tip: "For full-screen interactive TUIs (such as Claude Code), use External Terminal to launch the exact same scoped command in macOS Terminal.app."
                )

                Spacer()

                if terminal.isRunning {
                    Button("Ctrl-C", systemImage: "bolt.slash") {
                        terminal.sendInterrupt()
                    }
                    .controlSize(.small)
                    .help("Send interrupt signal (SIGINT) to the running scoped process")

                    Button("Stop Process", systemImage: "stop.fill") {
                        terminal.stop()
                    }
                    .controlSize(.small)
                    .help("Terminate the scoped child process (keeps the recording proxy running)")
                } else {
                    Button(compact ? "Run" : "Run Scoped Command", systemImage: "play.fill") {
                        model.runInScopedTerminal()
                    }
                    .controlSize(.small)
                    .buttonStyle(.borderedProminent)
                    .disabled(!model.running)
                    .help(model.running ? "Launch the scoped target inside this terminal." : "Start recording first to launch a scoped session.")
                }

                Button(copiedOutput ? "Copied" : (compact ? "Copy" : "Copy Output"), systemImage: copiedOutput ? "checkmark" : "doc.on.doc") {
                    terminal.copyOutput()
                    copiedOutput = true
                    copyResetTask?.cancel()
                    copyResetTask = Task { @MainActor in
                        try? await Task.sleep(for: .seconds(2))
                        guard !Task.isCancelled else { return }
                        copiedOutput = false
                    }
                }
                .controlSize(.small)
                .disabled(terminal.output.isEmpty)
                .help("Copy all captured console output to the clipboard")

                Button("Clear", systemImage: "trash") {
                    terminal.clear()
                    copiedOutput = false
                    copyResetTask?.cancel()
                }
                .controlSize(.small)
                .disabled(terminal.output.isEmpty)
                .help("Clear the console buffer (does not affect recorded traffic)")

                if compact {
                    Button {
                        openInExternalTerminal()
                    } label: {
                        Image(systemName: "arrow.up.forward.app")
                    }
                    .controlSize(.small)
                    .disabled(!model.running)
                    .help("Open in macOS Terminal.app (best for full-screen interactive TUIs)")
                    .accessibilityLabel("Open in External Terminal")
                } else {
                    Button("External Terminal", systemImage: "arrow.up.forward.app") {
                        openInExternalTerminal()
                    }
                    .controlSize(.small)
                    .disabled(!model.running)
                    .help("Open in macOS Terminal.app (best for full-screen interactive TUIs)")
                }

                if let onExpandToTab {
                    Button {
                        onExpandToTab()
                    } label: {
                        Image(systemName: "arrow.up.left.and.arrow.down.right")
                    }
                    .buttonStyle(.borderless)
                    .controlSize(.small)
                    .help("Open full Terminal tab")
                    .accessibilityLabel("Expand to Terminal tab")
                }

                if let onClose {
                    Button {
                        onClose()
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .buttonStyle(.borderless)
                    .controlSize(.small)
                    .help("Hide terminal drawer")
                    .accessibilityLabel("Hide terminal drawer")
                }
            }
            .padding(.horizontal, compact ? 12 : 14)
            .padding(.vertical, compact ? 7 : 9)
            .background(.bar)

            Divider()

            VStack(alignment: .leading, spacing: compact ? 6 : 10) {
                // Command preview strip (full tab only, keeps drawer compact)
                if !compact {
                    Text(activeCommand)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .textSelection(.enabled)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            Color(nsColor: .controlBackgroundColor),
                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(Color.primary.opacity(0.09), lineWidth: 1)
                        )
                }

                if !terminal.launchError.isEmpty {
                    Text(terminal.launchError)
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                // Live Scrollable Console Output
                ScrollViewReader { proxy in
                    ScrollView([.vertical, .horizontal]) {
                        VStack(alignment: .leading, spacing: 0) {
                            if terminal.output.isEmpty {
                                VStack(alignment: .leading, spacing: 10) {
                                    Text(model.running
                                         ? (compact
                                            ? "Click \"Run\" above to launch the configured target and stream its stdout/stderr here."
                                            : "Click \"Run Scoped Command\" above to launch the configured target and stream its stdout/stderr here.")
                                         : "Start recording first, then launch a scoped process here to inspect its live output alongside traffic charts.")
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                    if !model.running, let onStartRecording {
                                        Button("Start Recording…", systemImage: "record.circle") {
                                            onStartRecording()
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.small)
                                        .help("Configure and start a local recording session")
                                    }
                                }
                                .padding(12)
                            } else {
                                Text(terminal.output)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(12)
                            }
                            Color.clear
                                .frame(height: 1)
                                .id("terminal-bottom")
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(
                        Color(nsColor: .textBackgroundColor),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.11), lineWidth: 1)
                    )
                    .onChange(of: terminal.output.count) { _, _ in
                        proxy.scrollTo("terminal-bottom", anchor: .bottom)
                    }
                }

                // Interactive stdin input bar
                HStack(spacing: 8) {
                    TextField("Send input to scoped process…", text: $inputLine)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                        .disabled(!terminal.isRunning)
                        .onSubmit { submitInput() }
                        .help("Send a line of text to the running process's standard input")
                    Button("Send") { submitInput() }
                        .controlSize(.small)
                        .disabled(!terminal.isRunning)
                        .help("Send a line of text to the running process's standard input")
                }
            }
            .padding(.horizontal, compact ? 12 : 14)
            .padding(.vertical, compact ? 8 : 10)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func openInExternalTerminal() {
        let command = model.scopedLaunchCommand
        Task {
            if let err = await ScopedLauncher.openScopedTerminal(command: command) {
                terminal.launchError = err
            }
        }
    }

    private func submitInput() {
        guard terminal.isRunning else { return }
        terminal.sendLine(inputLine)
        inputLine = ""
    }
}
