import AppKit
import SwiftUI

// MARK: - Wizard Steps & Preferences

enum WizardStep: Int, CaseIterable, Identifiable, Sendable {
    case target = 0
    case preflight = 1
    case capture = 2
    case consent = 3
    case launch = 4

    var id: Int { rawValue }
    var stepNumber: Int { rawValue + 1 }

    var title: String {
        switch self {
        case .target: "Target & Mode"
        case .preflight: "Environment Preflight"
        case .capture: "What to Capture"
        case .consent: "Consent & Scope Review"
        case .launch: "Launch & Live Check"
        }
    }

    var shortTitle: String {
        switch self {
        case .target: "Target"
        case .preflight: "Preflight"
        case .capture: "Capture"
        case .consent: "Consent"
        case .launch: "Launch"
        }
    }

    var systemImage: String {
        switch self {
        case .target: "target"
        case .preflight: "checkmark.shield"
        case .capture: "slider.horizontal.3"
        case .consent: "hand.raised"
        case .launch: "paperplane"
        }
    }

    var previous: WizardStep? {
        WizardStep(rawValue: rawValue - 1)
    }

    var next: WizardStep? {
        WizardStep(rawValue: rawValue + 1)
    }
}

enum WizardPreferences: Sendable {
    static let hasCompletedKey = "hasCompletedClaudeWizard"
    static let suppressAutoOpenKey = "suppressClaudeWizardAutoOpen"

    static var hasCompleted: Bool {
        get { UserDefaults.standard.bool(forKey: hasCompletedKey) }
        set { UserDefaults.standard.set(newValue, forKey: hasCompletedKey) }
    }

    static var suppressAutoOpen: Bool {
        get { UserDefaults.standard.bool(forKey: suppressAutoOpenKey) }
        set { UserDefaults.standard.set(newValue, forKey: suppressAutoOpenKey) }
    }

    static func shouldAutoOpen(hasExistingRows: Bool, isRecording: Bool) -> Bool {
        !hasCompleted && !suppressAutoOpen && !hasExistingRows && !isRecording
    }

    static func markCompleted() {
        hasCompleted = true
    }
}

// MARK: - Wizard Target Modes & Capture Presets

enum WizardTargetMode: String, CaseIterable, Identifiable, Sendable {
    case claudeCodeAudit
    case claudeCodeQuickAPI
    case claudeDesktop

    var id: String { rawValue }

    var title: String {
        switch self {
        case .claudeCodeAudit: "Claude Code CLI — Complete Privacy Audit"
        case .claudeCodeQuickAPI: "Claude Code CLI — Quick API Mode"
        case .claudeDesktop: "Claude for Mac (Electron)"
        }
    }

    var shortTitle: String {
        switch self {
        case .claudeCodeAudit: "Claude Code (Complete Audit)"
        case .claudeCodeQuickAPI: "Claude Code (Quick API)"
        case .claudeDesktop: "Claude for Mac (Electron)"
        }
    }

    var subtitle: String {
        switch self {
        case .claudeCodeAudit:
            "Captures prompts, tool calls, telemetry, Statsig feature flags, Sentry error reports, and external MCP or web calls."
        case .claudeCodeQuickAPI:
            "Instant setup with zero TLS certificates — inspects Anthropic Messages API turns and SSE responses cleanly via ANTHROPIC_BASE_URL."
        case .claudeDesktop:
            "Inspects HTTPS beacons and API traffic from a scoped Electron instance while relaying unattributed pinned sockets as byte-count tunnels."
        }
    }

    var systemImage: String {
        switch self {
        case .claudeCodeAudit: "terminal.fill"
        case .claudeCodeQuickAPI: "bolt.horizontal.fill"
        case .claudeDesktop: "desktopcomputer"
        }
    }

    var isRecommended: Bool {
        self == .claudeCodeAudit
    }

    var comparisonTags: [String] {
        switch self {
        case .claudeCodeAudit:
            ["Forward Proxy", "24h Ephemeral Cert", "Telemetry & MCP"]
        case .claudeCodeQuickAPI:
            ["Reverse Proxy", "Zero Certs", "Messages API & SSE"]
        case .claudeDesktop:
            ["Electron", "Direct Leaf Cert", "Tunnels + Beacons"]
        }
    }

    var accentColor: Color {
        switch self {
        case .claudeCodeAudit: .accentColor
        case .claudeCodeQuickAPI: .green
        case .claudeDesktop: .orange
        }
    }

    var launchPreset: LaunchPresetKind {
        switch self {
        case .claudeCodeAudit, .claudeCodeQuickAPI: .claudeCode
        case .claudeDesktop: .claudeDesktop
        }
    }

    var proxyMode: ProxyMode {
        switch self {
        case .claudeCodeAudit, .claudeDesktop: .forward
        case .claudeCodeQuickAPI: .reverse
        }
    }

    var certMode: CertMode {
        switch self {
        case .claudeCodeAudit, .claudeCodeQuickAPI: .ca
        case .claudeDesktop: .leaf
        }
    }

    var reverseUpstream: String {
        "https://api.anthropic.com"
    }

    var defaultHosts: String {
        switch self {
        case .claudeCodeAudit:
            "api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com,statsig.anthropic.com,o1158394.ingest.sentry.io"
        case .claudeCodeQuickAPI:
            ""
        case .claudeDesktop:
            "api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com"
        }
    }

    var tunnelWithoutUA: String {
        switch self {
        case .claudeCodeAudit, .claudeCodeQuickAPI: ""
        case .claudeDesktop: "api.anthropic.com"
        }
    }

    var appLabel: String {
        switch self {
        case .claudeCodeAudit, .claudeCodeQuickAPI: "Claude Code"
        case .claudeDesktop: "Claude"
        }
    }
}

enum WizardCapturePreset: String, CaseIterable, Identifiable, Sendable {
    case privacyAudit
    case fullLLMDebug
    case metadataOnly

    var id: String { rawValue }

    var title: String {
        switch self {
        case .privacyAudit: "Privacy Audit"
        case .fullLLMDebug: "Full LLM Debugging"
        case .metadataOnly: "Metadata Only"
        }
    }

    var subtitle: String {
        switch self {
        case .privacyAudit:
            "Captures hosts, paths, headers, and privacy/fingerprinting findings while redacting credentials, tokens, and Audit JSON leaf values."
        case .fullLLMDebug:
            "Stores full prompts, system instructions, tool calls, and SSE responses locally in the encrypted SQLCipher database."
        case .metadataOnly:
            "Zero payload body capture — records hosts, HTTP methods, status codes, timings, and byte counts only."
        }
    }

    var systemImage: String {
        switch self {
        case .privacyAudit: "shield.lefthalf.filled"
        case .fullLLMDebug: "doc.text.magnifyingglass"
        case .metadataOnly: "chart.bar.doc.horizontal"
        }
    }

    var isRecommended: Bool {
        self == .privacyAudit
    }

    var profile: String {
        switch self {
        case .privacyAudit: "audit"
        case .fullLLMDebug: "developer"
        case .metadataOnly: "metadata"
        }
    }

    var redactionEnabled: Bool {
        switch self {
        case .privacyAudit: true
        case .fullLLMDebug: false
        case .metadataOnly: true
        }
    }

    var tags: [String] {
        switch self {
        case .privacyAudit: ["profile: audit", "redaction: on"]
        case .fullLLMDebug: ["profile: developer", "redaction: off (local DB)"]
        case .metadataOnly: ["profile: metadata", "no bodies"]
        }
    }

    var accentColor: Color {
        switch self {
        case .privacyAudit: .accentColor
        case .fullLLMDebug: .purple
        case .metadataOnly: .teal
        }
    }
}

// MARK: - Pure Testable Wizard Configuration

struct WizardConfiguration: Sendable, Equatable {
    var targetMode: WizardTargetMode = .claudeCodeAudit
    var capturePreset: WizardCapturePreset = .privacyAudit
    var port: String = String(WizardPreflightChecker.defaultPort)
    var inspectedHosts: String

    init(
        targetMode: WizardTargetMode = .claudeCodeAudit,
        capturePreset: WizardCapturePreset = .privacyAudit,
        port: String = String(WizardPreflightChecker.defaultPort),
        inspectedHosts: String? = nil
    ) {
        self.targetMode = targetMode
        self.capturePreset = capturePreset
        self.port = port
        self.inspectedHosts = inspectedHosts ?? targetMode.defaultHosts
    }

    var normalizedPort: String {
        let trimmed = port.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let parsed = UInt16(trimmed),
              parsed > 0 else {
            return String(WizardPreflightChecker.defaultPort)
        }
        return String(parsed)
    }

    var portNumber: UInt16 {
        UInt16(normalizedPort) ?? WizardPreflightChecker.defaultPort
    }

    var effectiveHosts: String {
        if targetMode.proxyMode == .reverse {
            return ""
        }
        return inspectedHosts.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var inspectedHostCount: Int {
        effectiveHosts
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .count
    }

    /// Applies this wizard configuration to a `Recorder` without spawning any subprocesses.
    @MainActor
    func applyConfiguration(to model: Recorder) {
        model.selectedPreset = targetMode.launchPreset
        model.proxyMode = targetMode.proxyMode
        model.reverseUpstream = targetMode.reverseUpstream
        model.profile = capturePreset.profile
        model.redactionEnabled = capturePreset.redactionEnabled
        model.hosts = effectiveHosts
        model.certMode = targetMode.certMode
        model.tunnelWithoutUA = targetMode.tunnelWithoutUA
        model.appLabel = targetMode.appLabel
        model.port = normalizedPort
    }
}

/// Applies the selected wizard target mode, capture preset, port, and host list to a `Recorder`.
@MainActor
func applyConfiguration(
    to model: Recorder,
    targetMode: WizardTargetMode,
    capturePreset: WizardCapturePreset,
    port: String = String(WizardPreflightChecker.defaultPort),
    inspectedHosts: String? = nil
) {
    let config = WizardConfiguration(
        targetMode: targetMode,
        capturePreset: capturePreset,
        port: port,
        inspectedHosts: inspectedHosts
    )
    config.applyConfiguration(to: model)
}

// MARK: - 5-Step Interactive Claude Code Monitoring Wizard Sheet

struct ClaudeCodeWizardSheet: View {
    @ObservedObject var model: Recorder
    @Binding var isPresented: Bool
    var onOpenConnectionMonitor: (() -> Void)?
    var onRunInConsole: (() -> Void)?

    @State private var step: WizardStep
    @State private var targetMode: WizardTargetMode
    @State private var capturePreset: WizardCapturePreset
    @State private var portInput: String
    @State private var hostsInput: String
    @State private var preflightReport: WizardPreflightReport?
    @State private var isCheckingPreflight = false
    @State private var baselineRowCount: Int?
    @State private var copiedCommand = false
    @State private var copyResetTask: Task<Void, Never>?
    @State private var launchError: String?
    @State private var launchNotice: String?
    @State private var isLaunchingExternal = false
    @State private var pulseWaiting = false

    private let autoStartOnStep5: Bool

    init(
        model: Recorder,
        isPresented: Binding<Bool>,
        initialStep: WizardStep = .target,
        initialTargetMode: WizardTargetMode = .claudeCodeAudit,
        initialCapturePreset: WizardCapturePreset = .privacyAudit,
        initialPreflightReport: WizardPreflightReport? = nil,
        initialBaselineRowCount: Int? = nil,
        autoStartOnStep5: Bool = true,
        onOpenConnectionMonitor: (() -> Void)? = nil,
        onRunInConsole: (() -> Void)? = nil
    ) {
        self.model = model
        self._isPresented = isPresented
        self.onOpenConnectionMonitor = onOpenConnectionMonitor
        self.onRunInConsole = onRunInConsole
        self.autoStartOnStep5 = autoStartOnStep5

        let startingPort = model.port.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? String(WizardPreflightChecker.defaultPort)
            : model.port
        self._step = State(initialValue: initialStep)
        self._targetMode = State(initialValue: initialTargetMode)
        self._capturePreset = State(initialValue: initialCapturePreset)
        self._portInput = State(initialValue: startingPort)
        self._hostsInput = State(initialValue: initialTargetMode.defaultHosts)
        self._preflightReport = State(initialValue: initialPreflightReport)
        self._baselineRowCount = State(initialValue: initialBaselineRowCount)
    }

    private var currentConfiguration: WizardConfiguration {
        WizardConfiguration(
            targetMode: targetMode,
            capturePreset: capturePreset,
            port: portInput,
            inspectedHosts: hostsInput
        )
    }

    private var previewCertPath: String? {
        guard targetMode.proxyMode == .forward, !currentConfiguration.effectiveHosts.isEmpty else {
            return nil
        }
        return model.rootURL?.path ?? Engine.directory.appending(path: "<session-cert>.pem").path
    }

    private var previewLaunchCommand: String {
        ScopedLauncher.launchCommand(
            port: currentConfiguration.normalizedPort,
            certPath: previewCertPath,
            certMode: targetMode.certMode,
            preset: targetMode.launchPreset,
            customTarget: "",
            proxyMode: targetMode.proxyMode
        )
    }

    private var liveLaunchCommand: String {
        if model.running {
            return model.scopedLaunchCommand
        }
        return previewLaunchCommand
    }

    private var hasResolvedCertForLaunch: Bool {
        targetMode.proxyMode == .reverse
            || currentConfiguration.effectiveHosts.isEmpty
            || model.rootURL != nil
    }

    private var newExchangeCount: Int {
        let base = baselineRowCount ?? model.rows.count
        return max(0, model.rows.count - base)
    }

    private var isITermAvailable: Bool {
        preflightReport?.isITermInstalled ?? ScopedLauncher.isITermInstalled()
    }

    var body: some View {
        VStack(spacing: 0) {
            wizardHeader
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch step {
                    case .target:
                        step1TargetView
                    case .preflight:
                        step2PreflightView
                    case .capture:
                        step3CaptureView
                    case .consent:
                        step4ConsentView
                    case .launch:
                        step5LaunchView
                    }
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(Color(nsColor: .windowBackgroundColor))

            Divider()
            wizardFooter
        }
        .frame(minWidth: 740, idealWidth: 780, minHeight: 580, idealHeight: 600)
        .preferredColorScheme(model.appearance.colorScheme)
        .onAppear {
            if preflightReport == nil && (step == .preflight || step == .launch) {
                runPreflightCheck()
            }
            if step == .launch {
                prepareLaunchStep()
            }
        }
        .onChange(of: step) { _, newStep in
            if newStep == .preflight || (newStep == .launch && preflightReport == nil) {
                runPreflightCheck()
            }
            if newStep == .launch {
                prepareLaunchStep()
            }
        }
        .task(id: step == .launch && model.running) {
            guard step == .launch && model.running else { return }
            while !Task.isCancelled {
                await model.reload()
                try? await Task.sleep(for: .milliseconds(1200))
            }
        }
        .onDisappear {
            copyResetTask?.cancel()
        }
    }

    // MARK: - Pinned Header & Progress Stepper

    private var wizardHeader: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 12) {
                TorwaechterLogoMark(size: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Claude Monitoring Setup")
                        .font(.title3.weight(.semibold))
                    Text("Step \(step.stepNumber) of \(WizardStep.allCases.count) · \(step.title)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("127.0.0.1 Loopback Only")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(.quaternary.opacity(0.6), in: Capsule())
            }

            stepProgressBar
        }
        .padding(.horizontal, 24)
        .padding(.top, 16)
        .padding(.bottom, 14)
        .background(.bar)
    }

    private var stepProgressBar: some View {
        HStack(spacing: 0) {
            ForEach(WizardStep.allCases) { item in
                let isCurrent = item == step
                let isCompleted = item.rawValue < step.rawValue

                Button {
                    if item.rawValue <= step.rawValue {
                        step = item
                    }
                } label: {
                    HStack(spacing: 6) {
                        ZStack {
                            Circle()
                                .fill(
                                    isCurrent ? Color.accentColor
                                        : isCompleted ? Color.green.opacity(0.18)
                                        : Color.secondary.opacity(0.14)
                                )
                                .frame(width: 22, height: 22)

                            if isCompleted {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 10, weight: .bold))
                                    .foregroundStyle(.green)
                            } else {
                                Text("\(item.stepNumber)")
                                    .font(.caption2.bold().monospacedDigit())
                                    .foregroundStyle(isCurrent ? .white : .secondary)
                            }
                        }

                        Text(item.shortTitle)
                            .font(.caption.weight(isCurrent ? .semibold : .medium))
                            .foregroundStyle(isCurrent ? Color.primary : (isCompleted ? Color.primary.opacity(0.8) : Color.secondary))
                            .lineLimit(1)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(item.rawValue > step.rawValue)

                if item != WizardStep.allCases.last {
                    Rectangle()
                        .fill(isCompleted ? Color.green.opacity(0.45) : Color.secondary.opacity(0.22))
                        .frame(height: 1.5)
                        .frame(maxWidth: .infinity)
                        .padding(.horizontal, 8)
                }
            }
        }
    }

    // MARK: - Pinned Footer

    private var wizardFooter: some View {
        HStack(spacing: 12) {
            if step == .target {
                Button("Skip Setup") {
                    WizardPreferences.markCompleted()
                    isPresented = false
                }
                .keyboardShortcut(.cancelAction)
            } else {
                Button("Back") {
                    if let prev = step.previous {
                        step = prev
                    }
                }
                if step != .launch {
                    Button("Skip") {
                        WizardPreferences.markCompleted()
                        isPresented = false
                    }
                    .foregroundStyle(.secondary)
                }
            }

            Spacer()

            switch step {
            case .target, .preflight, .capture:
                Button("Continue") {
                    if let next = step.next {
                        step = next
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)

            case .consent:
                Button("Start Proxy & Continue", systemImage: "play.fill") {
                    baselineRowCount = model.rows.count
                    currentConfiguration.applyConfiguration(to: model)
                    if autoStartOnStep5 && !model.running {
                        model.start()
                    }
                    step = .launch
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)

            case .launch:
                Button("Enter Workspace", systemImage: "arrow.right.circle.fill") {
                    WizardPreferences.markCompleted()
                    isPresented = false
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 13)
        .background(.bar)
    }

    // MARK: - Step 1: Target & Mode

    private var step1TargetView: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Choose how you want to monitor Claude")
                    .font(.headline)
                Text("Torwächter only inspects the single process you launch with scoped environment variables — never system-wide traffic.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            VStack(spacing: 10) {
                ForEach(WizardTargetMode.allCases) { mode in
                    targetModeCard(mode)
                }
            }

            if targetMode == .claudeDesktop {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(.orange)
                        .padding(.top, 1)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Byte-Count Tunnels vs. Full HTTPS Beacon Inspection")
                            .font(.subheadline.weight(.semibold))
                        Text("Electron/Chromium apps open both normal HTTPS beacons (fully inspected with Direct Leaf trust) and background sockets without a User-Agent (automatically relayed as encrypted byte-count tunnels so TLS stays healthy). You can also inspect connections passively via Connection Monitor without restarting Claude.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .torwaechterCard(tint: .orange, cornerRadius: 10, padding: 12)
            }
        }
    }

    private func targetModeCard(_ mode: WizardTargetMode) -> some View {
        let isSelected = targetMode == mode
        return Button {
            selectTargetMode(mode)
        } label: {
            HStack(alignment: .top, spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(mode.accentColor.opacity(isSelected ? 0.20 : 0.12))
                        .frame(width: 40, height: 40)
                    Image(systemName: mode.systemImage)
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(mode.accentColor)
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(mode.title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                        if mode.isRecommended {
                            Text("Recommended")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.accentColor, in: Capsule())
                        }
                    }

                    Text(mode.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 6) {
                        ForEach(mode.comparisonTags, id: \.self) { tag in
                            Text(tag)
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(isSelected ? mode.accentColor : .secondary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2.5)
                                .background(
                                    (isSelected ? mode.accentColor.opacity(0.14) : Color.secondary.opacity(0.12)),
                                    in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                                )
                        }
                    }
                    .padding(.top, 2)
                }

                Spacer(minLength: 8)

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? mode.accentColor : .secondary.opacity(0.45))
                    .padding(.top, 2)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .torwaechterCard(tint: isSelected ? mode.accentColor : nil, cornerRadius: 12, padding: 14)
    }

    private func selectTargetMode(_ mode: WizardTargetMode) {
        targetMode = mode
        hostsInput = mode.defaultHosts
    }

    // MARK: - Step 2: Live Environment Preflight

    private var step2PreflightView: some View {
        let report = preflightReport

        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Live Environment Preflight")
                        .font(.headline)
                    Text("Read-only check of your local tools, loopback port, and available terminals.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    runPreflightCheck()
                } label: {
                    Label(isCheckingPreflight ? "Checking…" : "Re-check", systemImage: "arrow.clockwise")
                }
                .disabled(isCheckingPreflight)
            }

            VStack(spacing: 0) {
                targetBinaryPreflightRow(report: report)
                Divider().padding(.leading, 44)
                portPreflightRow(report: report)
                Divider().padding(.leading, 44)
                terminalsPreflightRow(report: report)
                Divider().padding(.leading, 44)
                networkExtensionPreflightRow(report: report)
            }
            .torwaechterCard(cornerRadius: 12, padding: 0)

            if targetMode == .claudeDesktop && (report?.isClaudeAppRunning ?? false) {
                electronSingleInstanceAdvisory
            }
        }
    }

    private func targetBinaryPreflightRow(report: WizardPreflightReport?) -> some View {
        let isCLI = targetMode != .claudeDesktop
        let foundPath = isCLI ? report?.claudeCLIPath : report?.claudeAppPath
        let found = foundPath != nil

        return preflightRow(
            icon: found ? "checkmark.circle.fill" : "exclamationmark.triangle.fill",
            iconColor: found ? .green : .orange,
            title: isCLI ? "Claude Code CLI (claude)" : "Claude for Mac (Claude.app)",
            badgeText: found ? "Detected" : "Not Found",
            badgeColor: found ? .green : .orange
        ) {
            if let foundPath {
                Text(foundPath)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            } else if isCLI {
                Text("Checked PATH, ~/.local/bin, /opt/homebrew/bin, /usr/local/bin, ~/.npm-global/bin, and ~/.volta/bin. You can still configure the proxy and copy the launch command.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Checked /Applications/Claude.app and ~/Applications/Claude.app. Install Claude for Mac or switch to Claude Code CLI.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func portPreflightRow(report: WizardPreflightReport?) -> some View {
        let checkedPort = report?.checkedPort ?? currentConfiguration.portNumber
        let isFree = report?.isPortAvailable ?? true
        let nextPort = report?.suggestedPort ?? checkedPort

        return preflightRow(
            icon: isFree ? "checkmark.circle.fill" : "exclamationmark.octagon.fill",
            iconColor: isFree ? .green : .orange,
            title: "Local Loopback Port (127.0.0.1)",
            badgeText: isFree ? "Port \(checkedPort) Free" : "Port \(checkedPort) In Use",
            badgeColor: isFree ? .green : .orange
        ) {
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Text("Port:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    TextField("8877", text: $portInput)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                        .frame(width: 78)
                        .onSubmit {
                            runPreflightCheck()
                        }
                        .onChange(of: portInput) { _, newValue in
                            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
                            if let parsed = UInt16(trimmed), parsed > 0 {
                                runPreflightCheck(portOverride: parsed)
                            }
                        }
                }

                if !isFree && nextPort != checkedPort {
                    Button("Use Next Free Port (\(nextPort))") {
                        portInput = String(nextPort)
                        runPreflightCheck(portOverride: nextPort)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                } else if isFree {
                    Text("Bound locally to IPv4 loopback only")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Enter another local port above and re-check.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func terminalsPreflightRow(report: WizardPreflightReport?) -> some View {
        let hasITerm = report?.isITermInstalled ?? false
        let hasTerminal = report?.isTerminalAppInstalled ?? true

        return preflightRow(
            icon: "terminal.fill",
            iconColor: hasITerm ? .green : .accentColor,
            title: "Launch Terminals",
            badgeText: hasITerm ? "iTerm2 Detected" : (hasTerminal ? "Terminal.app Ready" : "Console Only"),
            badgeColor: hasITerm ? .green : .accentColor
        ) {
            HStack(spacing: 8) {
                terminalStatusPill(name: "iTerm2", available: hasITerm, note: hasITerm ? "Great for TUI" : "Not installed")
                terminalStatusPill(name: "Terminal.app", available: hasTerminal, note: hasTerminal ? "Built-in" : "Not found")
                terminalStatusPill(name: "Torwächter Console", available: true, note: "Built-in")
            }
        }
    }

    private func terminalStatusPill(name: String, available: Bool, note: String) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(available ? Color.green : Color.secondary.opacity(0.4))
                .frame(width: 6, height: 6)
            Text(name)
                .font(.caption.weight(.medium))
            Text("· \(note)")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3.5)
        .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }

    private func networkExtensionPreflightRow(report: WizardPreflightReport?) -> some View {
        let hasExt = report?.hasEmbeddedNetworkExtension ?? false

        return preflightRow(
            icon: hasExt ? "checkmark.circle.fill" : "info.circle.fill",
            iconColor: hasExt ? .green : .secondary,
            title: "Optional Network Extension",
            badgeText: hasExt ? "Embedded" : "Optional · Not Required",
            badgeColor: hasExt ? .green : .secondary
        ) {
            Text(
                hasExt
                    ? "Embedded passive connection monitor helper is available in this app bundle."
                    : "Not bundled in this build — never required for loopback proxy recording."
            )
            .font(.caption)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var electronSingleInstanceAdvisory: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.title3)
                .foregroundStyle(.orange)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 6) {
                Text("Claude for Mac is currently running")
                    .font(.subheadline.weight(.semibold))
                Text("Electron uses a single-instance lock, so launching a new scoped Claude command while Claude is open may focus the existing unproxied window instead of starting a proxied session. Quit Claude manually when convenient before launching a scoped copy — Torwächter never terminates running apps.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 10) {
                    if let onOpenConnectionMonitor {
                        Button("Open Passive Connection Monitor", systemImage: "antenna.radiowaves.left.and.right") {
                            isPresented = false
                            onOpenConnectionMonitor()
                        }
                        .controlSize(.small)
                    } else {
                        Label("Tip: Use Connection Monitor from the Window menu to observe active sockets passively.", systemImage: "antenna.radiowaves.left.and.right")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 2)
            }
        }
        .torwaechterCard(tint: .orange, cornerRadius: 12, padding: 14)
    }

    private func preflightRow<Content: View>(
        icon: String,
        iconColor: Color,
        title: String,
        badgeText: String,
        badgeColor: Color,
        @ViewBuilder detail: () -> Content
    ) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.system(size: 16))
                .foregroundStyle(iconColor)
                .frame(width: 22, alignment: .center)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 8) {
                    Text(title)
                        .font(.subheadline.weight(.medium))
                    Spacer(minLength: 8)
                    Text(badgeText)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(badgeColor)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2.5)
                        .background(badgeColor.opacity(0.14), in: Capsule())
                }
                detail()
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    // MARK: - Step 3: What to Capture

    private var step3CaptureView: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Choose your capture depth")
                    .font(.headline)
                Text("Pick how much request and response detail Torwächter keeps in your local encrypted SQLCipher database.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            VStack(spacing: 10) {
                ForEach(WizardCapturePreset.allCases) { preset in
                    capturePresetCard(preset)
                }
            }

            if targetMode.proxyMode == .forward {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Inspected HTTPS Hosts")
                            .font(.subheadline.weight(.semibold))
                        Text("\(currentConfiguration.inspectedHostCount) \(currentConfiguration.inspectedHostCount == 1 ? "host" : "hosts")")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(.quaternary.opacity(0.6), in: Capsule())
                        Spacer()
                        if hostsInput.trimmingCharacters(in: .whitespacesAndNewlines) != targetMode.defaultHosts {
                            Button("Reset Defaults") {
                                hostsInput = targetMode.defaultHosts
                            }
                            .controlSize(.small)
                        }
                    }

                    TextField("Comma-separated hostnames", text: $hostsInput, prompt: Text(targetMode.defaultHosts))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))

                    Text("Only listed hostnames are decrypted with the ephemeral session certificate. All other HTTPS traffic stays encrypted as opaque CONNECT tunnels.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .torwaechterCard(cornerRadius: 12, padding: 14)
            }

            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "lock.shield.fill")
                    .foregroundStyle(.green)
                    .padding(.top, 1)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Encrypted local storage · Sanitized public exports")
                        .font(.caption.weight(.semibold))
                    Text("All sessions are stored locally in an encrypted SQLCipher database on your Mac. Even in Full LLM Debugging mode, exported reports remain sanitized by default unless you explicitly opt out.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .torwaechterCard(tint: .green, cornerRadius: 10, padding: 12)
        }
    }

    private func capturePresetCard(_ preset: WizardCapturePreset) -> some View {
        let isSelected = capturePreset == preset
        return Button {
            capturePreset = preset
        } label: {
            HStack(alignment: .top, spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(preset.accentColor.opacity(isSelected ? 0.20 : 0.12))
                        .frame(width: 38, height: 38)
                    Image(systemName: preset.systemImage)
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(preset.accentColor)
                }

                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 8) {
                        Text(preset.title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                        if preset.isRecommended {
                            Text("Recommended")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color.accentColor, in: Capsule())
                        }
                    }

                    Text(preset.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 6) {
                        ForEach(preset.tags, id: \.self) { tag in
                            Text(tag)
                                .font(.system(.caption2, design: .monospaced).weight(.medium))
                                .foregroundStyle(isSelected ? preset.accentColor : .secondary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(
                                    (isSelected ? preset.accentColor.opacity(0.14) : Color.secondary.opacity(0.12)),
                                    in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                                )
                        }
                    }
                    .padding(.top, 1)
                }

                Spacer(minLength: 8)

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.title3)
                    .foregroundStyle(isSelected ? preset.accentColor : .secondary.opacity(0.45))
                    .padding(.top, 2)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .torwaechterCard(tint: isSelected ? preset.accentColor : nil, cornerRadius: 12, padding: 13)
    }

    // MARK: - Step 4: Explicit Consent & Scope Review

    private var step4ConsentView: some View {
        let config = currentConfiguration

        return VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Explicit Consent & Scope Review")
                    .font(.headline)
                Text("Review exactly what Torwächter will and will not do before starting the local loopback proxy.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 10) {
                consentChecklistRow(
                    icon: "network",
                    title: "IPv4 loopback only (127.0.0.1:\(config.normalizedPort))",
                    detail: "Never listens on Wi-Fi, Ethernet, or any non-loopback interface."
                )
                Divider().padding(.leading, 30)
                consentChecklistRow(
                    icon: targetMode.proxyMode == .reverse ? "bolt.shield.fill" : "key.horizontal.fill",
                    title: targetMode.proxyMode == .reverse
                        ? "Zero-certificate reverse proxy mode"
                        : "Ephemeral 24-hour memory-signed \(targetMode.certMode.title) cert",
                    detail: targetMode.proxyMode == .reverse
                        ? "Connects over plain loopback HTTP locally and verified upstream TLS to \(targetMode.reverseUpstream). Zero certificates generated."
                        : "Private signing key stays in RAM only. Public PEM is written transiently to Application Support and removed on stop."
                )
                Divider().padding(.leading, 30)
                consentChecklistRow(
                    icon: "hand.raised.fill",
                    title: "Zero macOS Keychain or system proxy changes",
                    detail: "Torwächter never installs root certificates in Keychain, never alters System Settings proxies, and never disturbs other apps."
                )
                Divider().padding(.leading, 30)
                consentChecklistRow(
                    icon: "terminal",
                    title: "Per-process scoped environment variables only",
                    detail: targetMode.proxyMode == .reverse
                        ? "Only the command you launch with ANTHROPIC_BASE_URL routes through Torwächter."
                        : "Only the process you launch with HTTP_PROXY, HTTPS_PROXY, and the session cert routes through Torwächter."
                )
            }
            .torwaechterCard(cornerRadius: 12, padding: 14)

            HStack(spacing: 12) {
                summaryChip(label: "Target", value: targetMode.shortTitle)
                summaryChip(label: "Capture", value: "\(capturePreset.title) (\(capturePreset.profile))")
                summaryChip(
                    label: targetMode.proxyMode == .reverse ? "Upstream" : "Scope",
                    value: targetMode.proxyMode == .reverse
                        ? "api.anthropic.com"
                        : "\(config.inspectedHostCount) inspected \(config.inspectedHostCount == 1 ? "host" : "hosts")"
                )
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Scoped Launch Command Preview")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Button(copiedCommand ? "Copied!" : "Copy Command", systemImage: copiedCommand ? "checkmark" : "doc.on.doc") {
                        copyCommand(previewLaunchCommand)
                    }
                    .controlSize(.small)
                }

                Text(previewLaunchCommand)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.10), lineWidth: 1)
                    )

                if targetMode.proxyMode == .forward && model.rootURL == nil {
                    Text("The final ephemeral session certificate path fills in automatically when the proxy starts on the next step.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .torwaechterCard(cornerRadius: 12, padding: 14)
        }
    }

    private func consentChecklistRow(icon: String, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(.green)
                .frame(width: 20, alignment: .center)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func summaryChip(label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label.uppercased())
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(cornerRadius: 9, padding: 10)
    }

    // MARK: - Step 5: Launch & Live Connection Check

    private var step5LaunchView: some View {
        let port = model.running ? model.port : currentConfiguration.normalizedPort

        return VStack(alignment: .leading, spacing: 11) {
            // Proxy listening status card
            HStack(alignment: .center, spacing: 12) {
                Circle()
                    .fill(model.running ? Color.green : (!model.error.isEmpty ? Color.red : Color.orange))
                    .frame(width: 10, height: 10)

                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        model.running
                            ? "Listening on 127.0.0.1:\(port)"
                            : (!model.error.isEmpty ? "Proxy failed to start" : "Starting local proxy on 127.0.0.1:\(port)…")
                    )
                    .font(.subheadline.weight(.semibold))

                    Text(
                        !model.error.isEmpty
                            ? model.error
                            : (model.running ? model.message : "Preparing local loopback listener and session policy.")
                    )
                    .font(.caption)
                    .foregroundStyle(!model.error.isEmpty ? .red : .secondary)
                    .lineLimit(2)
                }

                Spacer()

                if !model.running {
                    Button("Start Proxy", systemImage: "play.fill") {
                        currentConfiguration.applyConfiguration(to: model)
                        model.start()
                    }
                    .controlSize(.small)
                    .buttonStyle(.borderedProminent)
                } else {
                    Text(targetMode.proxyMode == .reverse ? "Reverse · No Cert" : "Forward · 24h Cert")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.green)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.green.opacity(0.14), in: Capsule())
                }
            }
            .torwaechterCard(tint: model.running ? .green : (!model.error.isEmpty ? .red : nil), cornerRadius: 11, padding: 11)

            // Live connection check banner
            liveConnectionBanner(port: port)

            // 2x2 Launch Action Cards
            VStack(alignment: .leading, spacing: 7) {
                Text("Launch your scoped Claude session")
                    .font(.subheadline.weight(.semibold))

                LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 9) {
                    launchActionCard(
                        title: "Open in iTerm2",
                        subtitle: isITermAvailable
                            ? "Opens a fresh iTerm2 window — ideal for Claude Code's full-screen TUI."
                            : "iTerm2 is not installed on this Mac.",
                        systemImage: "macwindow.badge.plus",
                        badge: isITermAvailable ? "Featured for TUI" : nil,
                        accent: .accentColor,
                        featured: isITermAvailable,
                        disabled: !isITermAvailable || !hasResolvedCertForLaunch || isLaunchingExternal
                    ) {
                        launchInITerm()
                    }

                    launchActionCard(
                        title: "Run in Torwächter Console",
                        subtitle: "Runs directly inside Torwächter's built-in ANSI-colored bottom console drawer.",
                        systemImage: "apple.terminal.on.rectangle",
                        badge: "Built-in",
                        accent: .purple,
                        featured: !isITermAvailable,
                        disabled: !hasResolvedCertForLaunch
                    ) {
                        launchInConsole()
                    }

                    launchActionCard(
                        title: "Open in Terminal.app",
                        subtitle: "Opens a new macOS Terminal window preloaded with the scoped command.",
                        systemImage: "terminal",
                        badge: nil,
                        accent: .blue,
                        featured: false,
                        disabled: !hasResolvedCertForLaunch || isLaunchingExternal
                    ) {
                        launchInTerminalApp()
                    }

                    launchActionCard(
                        title: copiedCommand ? "Command Copied!" : "Copy Command",
                        subtitle: "Paste into your preferred terminal, tmux pane, or shell session.",
                        systemImage: copiedCommand ? "checkmark.circle.fill" : "doc.on.doc",
                        badge: nil,
                        accent: copiedCommand ? .green : .teal,
                        featured: false,
                        disabled: !hasResolvedCertForLaunch
                    ) {
                        copyCommand(liveLaunchCommand)
                    }
                }
            }

            if let launchError, !launchError.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(launchError)
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .torwaechterCard(tint: .orange, cornerRadius: 9, padding: 9)
            } else if let launchNotice, !launchNotice.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(launchNotice)
                        .font(.caption)
                        .foregroundStyle(.primary)
                }
                .torwaechterCard(tint: .green, cornerRadius: 9, padding: 9)
            }

            // Live command preview
            VStack(alignment: .leading, spacing: 4) {
                Text("Active Scoped Command")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(liveLaunchCommand)
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.10), lineWidth: 1)
                    )
            }
        }
    }

    private func liveConnectionBanner(port: String) -> some View {
        let receiving = newExchangeCount > 0

        return HStack(spacing: 12) {
            if receiving {
                Image(systemName: "checkmark.circle.fill")
                    .font(.title2)
                    .foregroundStyle(.green)
            } else {
                ZStack {
                    Circle()
                        .fill(Color.accentColor.opacity(pulseWaiting ? 0.12 : 0.28))
                        .frame(width: 24, height: 24)
                    Circle()
                        .fill(Color.accentColor)
                        .frame(width: 10, height: 10)
                }
                .onAppear {
                    withAnimation(.easeInOut(duration: 1.2).repeatForever(autoreverses: true)) {
                        pulseWaiting = true
                    }
                }
            }

            VStack(alignment: .leading, spacing: 2) {
                if receiving {
                    let noun = newExchangeCount == 1 ? "exchange" : "exchanges"
                    Text("Receiving traffic! (\(newExchangeCount) new \(noun) captured)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text("Torwächter is actively recording your scoped Claude session. Enter the workspace to inspect live traffic.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Waiting for first request on 127.0.0.1:\(port)…")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text("Launch Claude using one of the options below, or enter the workspace immediately at any time.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer(minLength: 0)
        }
        .torwaechterCard(tint: receiving ? .green : .accentColor, cornerRadius: 11, padding: 11)
    }

    private func launchActionCard(
        title: String,
        subtitle: String,
        systemImage: String,
        badge: String?,
        accent: Color,
        featured: Bool,
        disabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 7) {
                    Image(systemName: systemImage)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(disabled ? .secondary : accent)
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(disabled ? .secondary : .primary)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if let badge {
                        Text(badge)
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(featured ? .white : accent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(featured ? accent : accent.opacity(0.14), in: Capsule())
                    }
                }
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, minHeight: 54, alignment: .topLeading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.55 : 1.0)
        .torwaechterCard(tint: (featured && !disabled) ? accent : nil, cornerRadius: 11, padding: 10)
    }

    // MARK: - Actions

    private func runPreflightCheck(portOverride: UInt16? = nil) {
        let portToCheck = portOverride ?? currentConfiguration.portNumber
        isCheckingPreflight = true
        Task.detached(priority: .userInitiated) {
            let report = WizardPreflightChecker.run(port: portToCheck)
            await MainActor.run {
                self.preflightReport = report
                self.isCheckingPreflight = false
            }
        }
    }

    private func prepareLaunchStep() {
        if baselineRowCount == nil {
            baselineRowCount = model.rows.count
        }
        if autoStartOnStep5 && !model.running {
            currentConfiguration.applyConfiguration(to: model)
            model.start()
        }
    }

    private func copyCommand(_ command: String) {
        ScopedLauncher.copyToPasteboard(command)
        copiedCommand = true
        launchError = nil
        launchNotice = "Scoped command copied to clipboard."
        copyResetTask?.cancel()
        copyResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            copiedCommand = false
        }
    }

    private func launchInITerm() {
        launchError = nil
        launchNotice = nil
        isLaunchingExternal = true
        let command = liveLaunchCommand
        Task {
            let error = await ScopedLauncher.openScopedITerm(command: command)
            await MainActor.run {
                isLaunchingExternal = false
                if let error {
                    launchError = error
                } else {
                    launchNotice = "Launched scoped session in iTerm2."
                }
            }
        }
    }

    private func launchInTerminalApp() {
        launchError = nil
        launchNotice = nil
        isLaunchingExternal = true
        let command = liveLaunchCommand
        Task {
            let error = await ScopedLauncher.openScopedTerminal(command: command)
            await MainActor.run {
                isLaunchingExternal = false
                if let error {
                    launchError = error
                } else {
                    launchNotice = "Launched scoped session in Terminal.app."
                }
            }
        }
    }

    private func launchInConsole() {
        launchError = nil
        WizardPreferences.markCompleted()
        if let onRunInConsole {
            isPresented = false
            onRunInConsole()
        } else {
            isPresented = false
            model.runInScopedTerminal()
        }
    }
}
