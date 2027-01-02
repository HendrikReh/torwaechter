import AppKit
import SwiftUI
import UniformTypeIdentifiers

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
        case .target: "Choose What to Monitor"
        case .preflight: "Environment Preflight"
        case .capture: "Capture Policy & Hosts"
        case .consent: "Consent, Profile & Save"
        case .launch: "Launch & Live Check"
        }
    }

    var shortTitle: String {
        switch self {
        case .target: "Target"
        case .preflight: "Preflight"
        case .capture: "Capture"
        case .consent: "Consent & Save"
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

// MARK: - Universal Target Selection & Capture Presets

enum WizardTargetSelection: Equatable, Hashable, Sendable {
    case general(AppTargetKind)
    case starterTemplate(StarterTemplate)

    var targetKind: AppTargetKind {
        switch self {
        case .general(let kind):
            return kind
        case .starterTemplate(let template):
            return template.makeProfile().targetKind
        }
    }

    var starterTemplate: StarterTemplate? {
        if case .starterTemplate(let template) = self {
            return template
        }
        return nil
    }

    var isStarterTemplate: Bool {
        starterTemplate != nil
    }

    var displayTitle: String {
        switch self {
        case .general(let kind): kind.title
        case .starterTemplate(let template): template.title
        }
    }

    var shortTitle: String {
        switch self {
        case .general(let kind): kind.shortTitle
        case .starterTemplate(let template):
            switch template {
            case .claudeCodeAudit: "Claude Code CLI"
            case .claudeCodeQuickAPI: "Claude Code (Quick API)"
            case .claudeDesktop: "Claude for Mac"
            }
        }
    }
}

enum WizardCapturePreset: String, CaseIterable, Identifiable, Sendable {
    case safeDiscovery
    case privacyAudit
    case fullDebugging

    var id: String { rawValue }

    var title: String {
        switch self {
        case .safeDiscovery: "Safe Discovery (Metadata / Tunnels)"
        case .privacyAudit: "Privacy Audit"
        case .fullDebugging: "Full Debugging"
        }
    }

    var subtitle: String {
        switch self {
        case .safeDiscovery:
            "Zero TLS certificates needed. Observes plain HTTP and relays HTTPS as encrypted CONNECT tunnels — opt any discovered host into inspection later with one click."
        case .privacyAudit:
            "Captures hosts, paths, headers, and privacy/fingerprinting findings while redacting credentials, tokens, and Audit JSON leaf values."
        case .fullDebugging:
            "Stores full headers, query values, and request/response bodies locally in the encrypted SQLCipher database for deep debugging."
        }
    }

    var systemImage: String {
        switch self {
        case .safeDiscovery: "safari"
        case .privacyAudit: "shield.lefthalf.filled"
        case .fullDebugging: "doc.text.magnifyingglass"
        }
    }

    var profile: String {
        switch self {
        case .safeDiscovery: "metadata"
        case .privacyAudit: "audit"
        case .fullDebugging: "developer"
        }
    }

    var redactionEnabled: Bool {
        switch self {
        case .safeDiscovery: true
        case .privacyAudit: true
        case .fullDebugging: false
        }
    }

    var tags: [String] {
        switch self {
        case .safeDiscovery: ["no certs", "tunnels + HTTP", "profile: metadata"]
        case .privacyAudit: ["profile: audit", "redaction: on"]
        case .fullDebugging: ["profile: developer", "redaction: off (local DB)"]
        }
    }

    var accentColor: Color {
        switch self {
        case .safeDiscovery: .teal
        case .privacyAudit: .accentColor
        case .fullDebugging: .purple
        }
    }
}

// MARK: - Pure Testable Wizard Configuration

struct WizardConfiguration: Sendable, Equatable {
    var targetSelection: WizardTargetSelection
    var targetPath: String
    var appendElectronProxyFlag: Bool
    var proxyMode: ProxyMode
    var reverseUpstream: String
    var capturePreset: WizardCapturePreset
    var port: String
    var inspectedHosts: String
    var certMode: CertMode
    var tunnelWithoutUA: String
    var profileName: String
    var saveProfile: Bool

    init(
        targetSelection: WizardTargetSelection = .general(.macOSApp),
        targetPath: String? = nil,
        appendElectronProxyFlag: Bool? = nil,
        proxyMode: ProxyMode? = nil,
        reverseUpstream: String? = nil,
        capturePreset: WizardCapturePreset? = nil,
        port: String = String(WizardPreflightChecker.defaultPort),
        inspectedHosts: String? = nil,
        certMode: CertMode? = nil,
        tunnelWithoutUA: String? = nil,
        profileName: String? = nil,
        saveProfile: Bool = true
    ) {
        self.targetSelection = targetSelection
        self.port = port
        self.saveProfile = saveProfile

        switch targetSelection {
        case .general(let kind):
            self.targetPath = targetPath ?? ""
            self.appendElectronProxyFlag = appendElectronProxyFlag ?? false
            self.proxyMode = proxyMode ?? .forward
            self.reverseUpstream = reverseUpstream ?? ""
            self.capturePreset = capturePreset ?? .safeDiscovery
            self.inspectedHosts = inspectedHosts ?? ""
            self.certMode = certMode ?? .ca
            self.tunnelWithoutUA = tunnelWithoutUA ?? ""
            self.profileName = profileName ?? Self.suggestedProfileName(
                for: .general(kind),
                targetPath: targetPath ?? ""
            )

        case .starterTemplate(let template):
            let draft = template.makeProfile(port: port)
            self.targetPath = targetPath ?? draft.targetPath
            self.appendElectronProxyFlag = appendElectronProxyFlag ?? draft.appendElectronProxyFlag
            self.proxyMode = proxyMode ?? draft.proxyMode
            self.reverseUpstream = reverseUpstream ?? draft.reverseUpstream
            self.capturePreset = capturePreset ?? .privacyAudit
            self.inspectedHosts = inspectedHosts ?? draft.hosts
            self.certMode = certMode ?? draft.certMode
            self.tunnelWithoutUA = tunnelWithoutUA ?? draft.tunnelWithoutUA
            self.profileName = profileName ?? Self.suggestedProfileName(
                for: .starterTemplate(template),
                targetPath: draft.targetPath
            )
        }
    }

    init(from profile: AppProfile) {
        self.targetSelection = .general(profile.targetKind)
        self.targetPath = profile.targetPath
        self.appendElectronProxyFlag = profile.appendElectronProxyFlag
        self.proxyMode = profile.proxyMode
        self.reverseUpstream = profile.reverseUpstream
        if profile.isSafeDiscoveryMode && profile.captureProfile == "metadata" {
            self.capturePreset = .safeDiscovery
        } else if profile.captureProfile == "developer" && !profile.redactionEnabled {
            self.capturePreset = .fullDebugging
        } else {
            self.capturePreset = .privacyAudit
        }
        self.port = profile.port
        self.inspectedHosts = profile.hosts
        self.certMode = profile.certMode
        self.tunnelWithoutUA = profile.tunnelWithoutUA
        self.profileName = profile.name
        self.saveProfile = true
    }

    var targetKind: AppTargetKind {
        targetSelection.targetKind
    }

    var normalizedPort: String {
        AppProfile.canonicalPort(port)
    }

    var portNumber: UInt16 {
        UInt16(normalizedPort) ?? WizardPreflightChecker.defaultPort
    }

    var effectiveHosts: String {
        if proxyMode == .reverse {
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

    var isSafeDiscoveryMode: Bool {
        proxyMode == .forward && inspectedHostCount == 0
    }

    var resolvedProfileName: String {
        let trimmed = profileName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return trimmed
        }
        return Self.suggestedProfileName(for: targetSelection, targetPath: targetPath)
    }

    static func suggestedProfileName(
        for selection: WizardTargetSelection,
        targetPath: String,
        inspection: TargetInspectionResult? = nil
    ) -> String {
        if case .starterTemplate = selection {
            return selection.shortTitle
        }

        let trimmedPath = targetPath.trimmingCharacters(in: .whitespacesAndNewlines)
        switch selection.targetKind {
        case .macOSApp:
            if let name = inspection?.displayName, !name.isEmpty, name != "macOS Application" {
                return name
            }
            if !trimmedPath.isEmpty {
                let url = URL(fileURLWithPath: trimmedPath)
                let base = url.deletingPathExtension().lastPathComponent
                if !base.isEmpty { return base }
            }
            return "macOS App"

        case .cliCommand:
            if let name = inspection?.displayName, !name.isEmpty, name != "CLI Tool" {
                return name
            }
            if !trimmedPath.isEmpty {
                let token = trimmedPath
                    .split(whereSeparator: { $0.isWhitespace })
                    .first
                    .map(String.init) ?? trimmedPath
                let cleaned = token.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                let last = URL(fileURLWithPath: cleaned).lastPathComponent
                if !last.isEmpty { return last }
            }
            return "CLI Tool"

        case .genericProxy:
            return "Local Proxy"
        }
    }

    /// Converts this wizard configuration into an `AppProfile` ready for persistence or in-memory use.
    func makeAppProfile(id: UUID = UUID()) -> AppProfile {
        AppProfile(
            id: id,
            name: resolvedProfileName,
            targetKind: targetKind,
            targetPath: targetKind == .genericProxy ? "" : targetPath.trimmingCharacters(in: .whitespacesAndNewlines),
            appendElectronProxyFlag: targetKind == .macOSApp && appendElectronProxyFlag,
            proxyMode: proxyMode,
            reverseUpstream: proxyMode == .reverse ? reverseUpstream.trimmingCharacters(in: .whitespacesAndNewlines) : "",
            hosts: effectiveHosts,
            certMode: certMode,
            tunnelWithoutUA: proxyMode == .forward ? tunnelWithoutUA.trimmingCharacters(in: .whitespacesAndNewlines) : "",
            captureProfile: capturePreset.profile,
            redactionEnabled: capturePreset.redactionEnabled,
            port: normalizedPort
        )
    }

    /// Builds the scoped launch command preview for this configuration.
    func scopedLaunchCommand(certPath: String?) -> String {
        makeAppProfile().scopedLaunchCommand(certPath: certPath)
    }

    /// Applies this wizard configuration to a `Recorder` without spawning any subprocesses or auto-saving.
    @MainActor
    func applyConfiguration(to model: Recorder) {
        model.activeProfileID = nil
        model.selectedPreset = .custom
        model.targetKind = targetKind
        model.customTargetPath = targetKind == .genericProxy ? "" : targetPath.trimmingCharacters(in: .whitespacesAndNewlines)
        model.appendElectronProxyFlag = targetKind == .macOSApp && appendElectronProxyFlag
        model.proxyMode = proxyMode
        model.reverseUpstream = proxyMode == .reverse && !reverseUpstream.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? reverseUpstream.trimmingCharacters(in: .whitespacesAndNewlines)
            : "https://api.anthropic.com"
        model.profile = capturePreset.profile
        model.redactionEnabled = capturePreset.redactionEnabled
        model.hosts = effectiveHosts
        model.certMode = certMode
        model.tunnelWithoutUA = proxyMode == .forward ? tunnelWithoutUA.trimmingCharacters(in: .whitespacesAndNewlines) : ""
        model.appLabel = resolvedProfileName
        model.port = normalizedPort
    }
}

// MARK: - Universal 5-Step App Setup Wizard Sheet

typealias ClaudeCodeWizardSheet = AppSetupWizardSheet

struct AppSetupWizardSheet: View {
    @ObservedObject var model: Recorder
    @Binding var isPresented: Bool
    var onOpenConnectionMonitor: (() -> Void)?
    var onRunInConsole: (() -> Void)?

    @State private var step: WizardStep
    @State private var targetSelection: WizardTargetSelection
    @State private var appPathInput: String
    @State private var cliCommandInput: String
    @State private var appendElectronProxyFlag: Bool
    @State private var proxyMode: ProxyMode
    @State private var reverseUpstreamInput: String
    @State private var capturePreset: WizardCapturePreset
    @State private var portInput: String
    @State private var hostsInput: String
    @State private var certMode: CertMode
    @State private var tunnelWithoutUAInput: String
    @State private var profileNameInput: String
    @State private var hasEditedProfileName = false
    @State private var saveAsProfile: Bool
    @State private var savedProfileID: UUID?
    @State private var didAutoApplyElectronDefaults = false

    @State private var preflightReport: WizardPreflightReport?
    @State private var targetInspection: TargetInspectionResult?
    @State private var isCheckingPreflight = false
    @State private var isInspectingBinarySurface = false
    @State private var isBinarySurfaceExpanded = true
    @State private var binarySurfaceTask: Task<Void, Never>?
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
        initialTargetSelection: WizardTargetSelection = .general(.macOSApp),
        initialTargetPath: String? = nil,
        initialCapturePreset: WizardCapturePreset? = nil,
        initialHosts: String? = nil,
        initialProfileName: String? = nil,
        initialPreflightReport: WizardPreflightReport? = nil,
        initialTargetInspection: TargetInspectionResult? = nil,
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

        let config = WizardConfiguration(
            targetSelection: initialTargetSelection,
            targetPath: initialTargetPath,
            capturePreset: initialCapturePreset,
            port: startingPort,
            inspectedHosts: initialHosts,
            profileName: initialProfileName
        )

        self._step = State(initialValue: initialStep)
        self._targetSelection = State(initialValue: config.targetSelection)
        self._appPathInput = State(initialValue: config.targetKind == .macOSApp ? config.targetPath : "")
        self._cliCommandInput = State(initialValue: config.targetKind == .cliCommand ? config.targetPath : "")
        self._appendElectronProxyFlag = State(initialValue: config.appendElectronProxyFlag)
        self._proxyMode = State(initialValue: config.proxyMode)
        self._reverseUpstreamInput = State(initialValue: config.reverseUpstream.isEmpty ? "https://api.anthropic.com" : config.reverseUpstream)
        self._capturePreset = State(initialValue: config.capturePreset)
        self._portInput = State(initialValue: config.port)
        self._hostsInput = State(initialValue: config.inspectedHosts)
        self._certMode = State(initialValue: config.certMode)
        self._tunnelWithoutUAInput = State(initialValue: config.tunnelWithoutUA)
        self._profileNameInput = State(initialValue: config.profileName)
        self._hasEditedProfileName = State(initialValue: initialProfileName != nil)
        self._saveAsProfile = State(initialValue: config.saveProfile)
        self._preflightReport = State(initialValue: initialPreflightReport)
        self._targetInspection = State(initialValue: initialTargetInspection)
        self._baselineRowCount = State(initialValue: initialBaselineRowCount)
    }

    private var activeTargetPath: String {
        switch targetSelection.targetKind {
        case .macOSApp: appPathInput
        case .cliCommand: cliCommandInput
        case .genericProxy: ""
        }
    }

    private var currentConfiguration: WizardConfiguration {
        WizardConfiguration(
            targetSelection: targetSelection,
            targetPath: activeTargetPath,
            appendElectronProxyFlag: appendElectronProxyFlag,
            proxyMode: proxyMode,
            reverseUpstream: reverseUpstreamInput,
            capturePreset: capturePreset,
            port: portInput,
            inspectedHosts: hostsInput,
            certMode: certMode,
            tunnelWithoutUA: tunnelWithoutUAInput,
            profileName: profileNameInput,
            saveProfile: saveAsProfile
        )
    }

    private var previewCertPath: String? {
        guard proxyMode == .forward, !currentConfiguration.effectiveHosts.isEmpty else {
            return nil
        }
        return model.rootURL?.path ?? Engine.directory.appending(path: "<session-cert>.pem").path
    }

    private var previewLaunchCommand: String {
        currentConfiguration.scopedLaunchCommand(certPath: previewCertPath)
    }

    private var liveLaunchCommand: String {
        if model.running {
            return model.scopedLaunchCommand
        }
        return previewLaunchCommand
    }

    private var hasResolvedCertForLaunch: Bool {
        proxyMode == .reverse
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

    private func isElectronTarget(inspection: TargetInspectionResult? = nil) -> Bool {
        let effectiveInspection = inspection ?? targetInspection
        return effectiveInspection?.runtimeKind == .electron
            || targetSelection == .starterTemplate(.claudeDesktop)
            || appendElectronProxyFlag
    }

    var body: some View {
        VStack(spacing: 0) {
            wizardHeader
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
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
                .padding(.horizontal, 22)
                .padding(.vertical, 14)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(Color(nsColor: .windowBackgroundColor))

            Divider()
            wizardFooter
        }
        .frame(minWidth: 740, idealWidth: 760, minHeight: 580, idealHeight: 620)
        .preferredColorScheme(model.appearance.colorScheme)
        .onAppear {
            if (preflightReport == nil || targetInspection == nil) && (step == .preflight || step == .launch) {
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
            if newStep == .consent && !hasEditedProfileName {
                profileNameInput = WizardConfiguration.suggestedProfileName(
                    for: targetSelection,
                    targetPath: activeTargetPath,
                    inspection: targetInspection
                )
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
            binarySurfaceTask?.cancel()
        }
    }

    // MARK: - Pinned Header & Progress Stepper

    private var wizardHeader: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 12) {
                TorwaechterLogoMark(size: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text("App Monitoring Setup")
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
        .padding(.horizontal, 22)
        .padding(.top, 14)
        .padding(.bottom, 12)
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
                            .fixedSize(horizontal: true, vertical: false)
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
                        .padding(.horizontal, 5)
                }
            }
        }
    }

    // MARK: - Pinned Footer

    private var wizardFooter: some View {
        HStack(spacing: 12) {
            if step == .target {
                Button("Cancel") {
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
                    Button("Cancel") {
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
                Button(
                    saveAsProfile ? "Save Profile & Start Proxy" : "Start Proxy & Continue",
                    systemImage: "play.fill"
                ) {
                    baselineRowCount = model.rows.count
                    commitConfigurationAndStart()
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
        .padding(.horizontal, 22)
        .padding(.vertical, 12)
        .background(.bar)
    }

    // MARK: - Step 1: Choose What to Monitor

    private var step1TargetView: some View {
        VStack(alignment: .leading, spacing: 12) {
            if !model.savedProfiles.isEmpty {
                savedProfilesQuickJumpBar
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Monitor Any App or Tool")
                        .font(.headline)
                    Spacer()
                    Text("Defaults to Safe Discovery · Zero certs required")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                VStack(spacing: 8) {
                    macOSAppTargetCard
                    cliCommandTargetCard
                    genericProxyTargetCard
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("Starter Templates (Optional)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text("· Pre-filled recipes, never auto-saved")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }

                LazyVGrid(
                    columns: [
                        GridItem(.flexible(), spacing: 8),
                        GridItem(.flexible(), spacing: 8),
                        GridItem(.flexible(), spacing: 8)
                    ],
                    spacing: 8
                ) {
                    ForEach(StarterTemplate.allCases) { template in
                        starterTemplateCard(template)
                    }
                }

                if targetSelection == .starterTemplate(.claudeCodeQuickAPI) {
                    ReverseProxyScopeWarningBanner(upstream: reverseUpstreamInput)
                }
            }
        }
    }

    private var savedProfilesQuickJumpBar: some View {
        HStack(spacing: 8) {
            Image(systemName: "bookmark.fill")
                .font(.caption)
                .foregroundStyle(Color.accentColor)
            Text("Already have a saved profile?")
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(model.savedProfiles) { profile in
                        Button {
                            jumpToSavedProfile(profile)
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: profile.targetKind.systemImage)
                                    .font(.caption2)
                                Text(profile.name)
                                    .font(.caption.weight(.medium))
                                    .lineLimit(1)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3.5)
                            .background(Color.accentColor.opacity(0.12), in: Capsule())
                        }
                        .buttonStyle(.plain)
                        .help("Load “\(profile.name)” and jump directly to Launch")
                    }
                }
            }
        }
        .torwaechterCard(tint: .accentColor, cornerRadius: 9, padding: 8)
    }

    private var macOSAppTargetCard: some View {
        let isSelected = targetSelection == .general(.macOSApp)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 12) {
                targetIconBadge(systemImage: AppTargetKind.macOSApp.systemImage, accent: .accentColor, selected: isSelected)
                VStack(alignment: .leading, spacing: 2) {
                    Text(AppTargetKind.macOSApp.title)
                        .font(.subheadline.weight(.semibold))
                    Text("Inspect any macOS app bundle with scoped per-process routing. Automatically detects Electron / Chromium.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer(minLength: 8)
                selectionIndicator(isSelected: isSelected, accent: .accentColor)
            }
            .contentShape(Rectangle())
            .onTapGesture {
                selectGeneralTarget(.macOSApp)
            }

            HStack(spacing: 8) {
                TextField(
                    "Path to .app bundle",
                    text: Binding(
                        get: { appPathInput },
                        set: { newValue in
                            appPathInput = newValue
                            if targetSelection != .general(.macOSApp) {
                                selectGeneralTarget(.macOSApp)
                            }
                            updateSuggestedNameIfUnedited()
                        }
                    ),
                    prompt: Text("/Applications/Cursor.app or /Applications/Slack.app")
                )
                .textFieldStyle(.roundedBorder)
                .font(.system(.caption, design: .monospaced))

                Button("Choose App…", systemImage: "folder") {
                    selectGeneralTarget(.macOSApp)
                    pickMacOSApplication()
                }
                .controlSize(.small)
            }
            .padding(.leading, 46)
        }
        .torwaechterCard(tint: isSelected ? .accentColor : nil, cornerRadius: 11, padding: 11)
    }

    private var cliCommandTargetCard: some View {
        let isSelected = targetSelection == .general(.cliCommand)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 12) {
                targetIconBadge(systemImage: AppTargetKind.cliCommand.systemImage, accent: .purple, selected: isSelected)
                VStack(alignment: .leading, spacing: 2) {
                    Text(AppTargetKind.cliCommand.title)
                        .font(.subheadline.weight(.semibold))
                    Text("Monitor any CLI binary, script, or agent via scoped HTTP_PROXY / HTTPS_PROXY environment variables.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer(minLength: 8)
                selectionIndicator(isSelected: isSelected, accent: .purple)
            }
            .contentShape(Rectangle())
            .onTapGesture {
                selectGeneralTarget(.cliCommand)
            }

            HStack(spacing: 8) {
                TextField(
                    "CLI command",
                    text: Binding(
                        get: { cliCommandInput },
                        set: { newValue in
                            cliCommandInput = newValue
                            if targetSelection != .general(.cliCommand) {
                                selectGeneralTarget(.cliCommand)
                            }
                            updateSuggestedNameIfUnedited()
                        }
                    ),
                    prompt: Text(verbatim: "curl https://example.com, node app.js, python3 script.py, gh")
                )
                .textFieldStyle(.roundedBorder)
                .font(.system(.caption, design: .monospaced))

                Button("Browse…", systemImage: "doc") {
                    selectGeneralTarget(.cliCommand)
                    pickCLIExecutable()
                }
                .controlSize(.small)
            }
            .padding(.leading, 46)
        }
        .torwaechterCard(tint: isSelected ? .purple : nil, cornerRadius: 11, padding: 11)
    }

    private var genericProxyTargetCard: some View {
        let isSelected = targetSelection == .general(.genericProxy)
        return Button {
            selectGeneralTarget(.genericProxy)
        } label: {
            HStack(alignment: .center, spacing: 12) {
                targetIconBadge(systemImage: AppTargetKind.genericProxy.systemImage, accent: .teal, selected: isSelected)
                VStack(alignment: .leading, spacing: 2) {
                    Text(AppTargetKind.genericProxy.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text("Start 127.0.0.1:\(currentConfiguration.normalizedPort) and point any client at it manually with env vars — no target command required.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 8)
                selectionIndicator(isSelected: isSelected, accent: .teal)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .torwaechterCard(tint: isSelected ? .teal : nil, cornerRadius: 11, padding: 11)
    }

    private func starterTemplateCard(_ template: StarterTemplate) -> some View {
        let isSelected = targetSelection == .starterTemplate(template)
        let accent: Color = switch template {
        case .claudeCodeAudit: .accentColor
        case .claudeCodeQuickAPI: .green
        case .claudeDesktop: .orange
        }

        return Button {
            selectStarterTemplate(template)
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Image(systemName: template.systemImage)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(accent)
                    Spacer()
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.subheadline)
                        .foregroundStyle(isSelected ? accent : .secondary.opacity(0.45))
                }

                Text(template.title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
                    .multilineTextAlignment(.leading)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 4) {
                    ForEach(template.tags.prefix(2), id: \.self) { tag in
                        Text(tag)
                            .font(.system(size: 9.5, weight: .medium))
                            .foregroundStyle(isSelected ? accent : .secondary)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(
                                (isSelected ? accent.opacity(0.14) : Color.secondary.opacity(0.12)),
                                in: RoundedRectangle(cornerRadius: 4, style: .continuous)
                            )
                            .lineLimit(1)
                    }
                }
            }
            .frame(maxWidth: .infinity, minHeight: 74, alignment: .topLeading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .torwaechterCard(tint: isSelected ? accent : nil, cornerRadius: 10, padding: 10)
    }

    private func targetIconBadge(systemImage: String, accent: Color, selected: Bool) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(accent.opacity(selected ? 0.20 : 0.11))
                .frame(width: 34, height: 34)
            Image(systemName: systemImage)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(accent)
        }
    }

    private func selectionIndicator(isSelected: Bool, accent: Color) -> some View {
        Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
            .font(.title3)
            .foregroundStyle(isSelected ? accent : .secondary.opacity(0.45))
    }

    // MARK: - Step 2: Live Environment Preflight

    private var step2PreflightView: some View {
        let report = preflightReport
        let inspection = targetInspection ?? WizardPreflightChecker.inspectTarget(
            kind: targetSelection.targetKind,
            pathOrCommand: activeTargetPath
        )

        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Live Environment Preflight")
                        .font(.headline)
                    Text("Read-only runtime detection of your target, loopback port, and available terminals.")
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
                targetInspectionPreflightRow(inspection: inspection)
                Divider().padding(.leading, 44)
                portPreflightRow(report: report)
                Divider().padding(.leading, 44)
                terminalsPreflightRow(report: report)
                Divider().padding(.leading, 44)
                networkExtensionPreflightRow(report: report)
            }
            .torwaechterCard(cornerRadius: 12, padding: 0)

            if targetSelection.targetKind != .genericProxy,
               (report?.binarySurface != nil || isInspectingBinarySurface) {
                BinarySurfacePreflightCard(
                    report: report?.binarySurface,
                    isLoading: isInspectingBinarySurface,
                    isExpanded: $isBinarySurfaceExpanded
                )
            }

            if isElectronTarget(inspection: inspection) {
                ElectronTrustCaveatBanner()
            }

            if inspection.runtimeKind == .electron && inspection.isCurrentlyRunning {
                electronSingleInstanceAdvisory(appName: inspection.displayName)
            }
        }
    }

    private func targetInspectionPreflightRow(inspection: TargetInspectionResult) -> some View {
        let icon: String
        let iconColor: Color
        let badgeText: String
        let badgeColor: Color
        let rowTitle: String

        switch inspection.runtimeKind {
        case .electron:
            icon = "cpu.fill"
            iconColor = .orange
            badgeText = "Electron / Chromium Detected"
            badgeColor = .orange
            rowTitle = "\(inspection.displayName) (.app)"

        case .nativeApp:
            if inspection.exists {
                icon = "checkmark.circle.fill"
                iconColor = .green
                badgeText = "macOS App Bundle Detected"
                badgeColor = .green
                rowTitle = "\(inspection.displayName) (.app)"
            } else {
                icon = "exclamationmark.triangle.fill"
                iconColor = .orange
                badgeText = activeTargetPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? "No App Selected"
                    : "App Not Found"
                badgeColor = .orange
                rowTitle = "macOS Application (.app)"
            }

        case .cli:
            if inspection.exists {
                icon = "checkmark.circle.fill"
                iconColor = .green
                badgeText = "CLI Executable Ready"
                badgeColor = .green
                rowTitle = "CLI Tool (\(inspection.displayName))"
            } else {
                icon = "exclamationmark.triangle.fill"
                iconColor = .orange
                badgeText = activeTargetPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? "No Command Entered"
                    : "Not Found in PATH"
                badgeColor = .orange
                rowTitle = "CLI Tool or Command"
            }

        case .genericProxy:
            icon = "checkmark.circle.fill"
            iconColor = .green
            badgeText = "Ready · Loopback Proxy"
            badgeColor = .green
            rowTitle = "Generic Local Proxy"
        }

        return preflightRow(
            icon: icon,
            iconColor: iconColor,
            title: rowTitle,
            badgeText: badgeText,
            badgeColor: badgeColor
        ) {
            VStack(alignment: .leading, spacing: 6) {
                if let resolved = inspection.resolvedPath {
                    Text(resolved)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }

                Text(inspection.summaryNote)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if inspection.runtimeKind == .electron {
                    HStack(spacing: 8) {
                        if appendElectronProxyFlag && certMode == .leaf {
                            Label("Enabled --proxy-server=http://127.0.0.1:\(currentConfiguration.normalizedPort) + Direct Leaf (--leaf-out)", systemImage: "checkmark.seal.fill")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.orange)
                        } else {
                            Button("Apply Electron Recommendations (--proxy-server + Direct Leaf)") {
                                appendElectronProxyFlag = true
                                certMode = .leaf
                                didAutoApplyElectronDefaults = true
                            }
                            .controlSize(.small)
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    .padding(.top, 2)
                } else if targetSelection.targetKind == .macOSApp && !inspection.exists {
                    Button("Choose App…", systemImage: "folder") {
                        pickMacOSApplication()
                        runPreflightCheck()
                    }
                    .controlSize(.small)
                }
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
                terminalStatusPill(name: "iTerm2", available: hasITerm, note: hasITerm ? "Installed" : "Not installed")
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

    private func electronSingleInstanceAdvisory(appName: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.title3)
                .foregroundStyle(.orange)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 6) {
                Text("\(appName) is currently running")
                    .font(.subheadline.weight(.semibold))
                Text("Electron / Chromium apps use a single-instance lock, so launching a scoped command while \(appName) is already open may focus the existing unproxied window instead of routing through Torwächter. Quit \(appName) manually when convenient before launching a scoped session — Torwächter never terminates running apps.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if let onOpenConnectionMonitor {
                    Button("Open Passive Connection Monitor", systemImage: "antenna.radiowaves.left.and.right") {
                        isPresented = false
                        onOpenConnectionMonitor()
                    }
                    .controlSize(.small)
                    .padding(.top, 2)
                }
            }
        }
        .torwaechterCard(tint: .orange, cornerRadius: 12, padding: 13)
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
        .padding(.vertical, 6.5)
    }

    // MARK: - Step 3: Capture Policy & Hosts

    private var step3CaptureView: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Capture Policy & Inspected Hosts")
                    .font(.headline)
                Text("Start in Safe Discovery Mode with zero certificates, or opt specific hostnames into ephemeral HTTPS inspection.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            if proxyMode == .reverse {
                ReverseProxyScopeWarningBanner(
                    upstream: reverseUpstreamInput,
                    onSwitchToForwardProxy: {
                        if targetSelection == .starterTemplate(.claudeCodeQuickAPI) {
                            selectStarterTemplate(.claudeCodeAudit)
                        } else {
                            proxyMode = .forward
                        }
                    }
                )
            }

            VStack(spacing: 8) {
                ForEach(WizardCapturePreset.allCases) { preset in
                    capturePresetCard(preset)
                }
            }

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    Text("Proxy Mode")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Picker("Proxy Mode", selection: $proxyMode) {
                        ForEach(ProxyMode.allCases) { mode in
                            Text(mode.title).tag(mode)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .frame(width: 260)
                }

                if proxyMode == .reverse {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("Reverse Upstream Origin")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        TextField("https://api.anthropic.com", text: $reverseUpstreamInput)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.caption, design: .monospaced))
                        Text("Zero TLS certificates generated locally. Torwächter forwards loopback requests to this verified HTTPS upstream.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Divider()

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Inspected HTTPS Hosts")
                                .font(.subheadline.weight(.semibold))
                            Text(
                                currentConfiguration.isSafeDiscoveryMode
                                    ? "Safe Discovery · 0 hosts"
                                    : "\(currentConfiguration.inspectedHostCount) \(currentConfiguration.inspectedHostCount == 1 ? "host" : "hosts")"
                            )
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(currentConfiguration.isSafeDiscoveryMode ? .teal : .secondary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(
                                (currentConfiguration.isSafeDiscoveryMode ? Color.teal.opacity(0.14) : Color.secondary.opacity(0.14)),
                                in: Capsule()
                            )

                            Spacer()

                            if !hostsInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                Button("Clear (Safe Discovery)") {
                                    hostsInput = ""
                                }
                                .controlSize(.small)
                            } else if let template = targetSelection.starterTemplate,
                                      !template.makeProfile().hosts.isEmpty {
                                Button("Restore Template Hosts") {
                                    hostsInput = template.makeProfile().hosts
                                }
                                .controlSize(.small)
                            }
                        }

                        TextField(
                            "Optional comma-separated hostnames",
                            text: $hostsInput,
                            prompt: Text("Leave blank for Safe Discovery Mode (tunnels + plain HTTP, no cert needed)")
                        )
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))

                        Text(
                            currentConfiguration.isSafeDiscoveryMode
                                ? "Safe Discovery Mode: HTTPS remains encrypted as CONNECT tunnels and zero TLS certificates are needed. You can right-click any discovered host in the workspace later to add it to this profile with one click."
                                : "Only listed hostnames are decrypted with a 24-hour ephemeral session certificate. All other HTTPS traffic remains encrypted."
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }

                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Certificate Mode")
                                .font(.caption.weight(.semibold))
                            Text(currentConfiguration.isSafeDiscoveryMode ? "Inactive in Safe Discovery Mode" : certMode.subtitle)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Picker("Certificate Mode", selection: $certMode) {
                            ForEach(CertMode.allCases) { mode in
                                Text(mode.title).tag(mode)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.segmented)
                        .frame(width: 240)
                        .disabled(currentConfiguration.isSafeDiscoveryMode)
                    }

                    if targetSelection.targetKind == .macOSApp {
                        Toggle(isOn: $appendElectronProxyFlag) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text("Append --proxy-server=http://127.0.0.1:\(currentConfiguration.normalizedPort)")
                                    .font(.caption.weight(.medium))
                                Text("Recommended for Electron and Chromium macOS apps so they route through the loopback proxy.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .torwaechterCard(cornerRadius: 12, padding: 12)
        }
    }

    private func capturePresetCard(_ preset: WizardCapturePreset) -> some View {
        let isSelected = capturePreset == preset
        let recommended = targetSelection.isStarterTemplate
            ? (preset == .privacyAudit)
            : (preset == .safeDiscovery)

        return Button {
            capturePreset = preset
            if preset == .safeDiscovery && proxyMode == .forward {
                hostsInput = ""
            }
        } label: {
            HStack(alignment: .top, spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(preset.accentColor.opacity(isSelected ? 0.20 : 0.12))
                        .frame(width: 36, height: 36)
                    Image(systemName: preset.systemImage)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(preset.accentColor)
                }

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(preset.title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.primary)
                        if recommended {
                            Text("Recommended")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(preset.accentColor, in: Capsule())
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
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(
                                    (isSelected ? preset.accentColor.opacity(0.14) : Color.secondary.opacity(0.12)),
                                    in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                                )
                        }
                    }
                }

                Spacer(minLength: 8)

                selectionIndicator(isSelected: isSelected, accent: preset.accentColor)
                    .padding(.top, 2)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .torwaechterCard(tint: isSelected ? preset.accentColor : nil, cornerRadius: 11, padding: 11)
    }

    // MARK: - Step 4: Explicit Consent, Profile Name & Save

    private var step4ConsentView: some View {
        let config = currentConfiguration

        return VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Explicit Consent & Save Profile")
                    .font(.headline)
                Text("Review Torwächter's loopback boundaries and save this setup as a reusable App Profile.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            // Consent Checklist
            VStack(alignment: .leading, spacing: 6) {
                consentChecklistRow(
                    icon: "network",
                    title: "IPv4 loopback only (127.0.0.1:\(config.normalizedPort))",
                    detail: "Never listens on Wi-Fi, Ethernet, or any external interface."
                )
                Divider().padding(.leading, 28)
                consentChecklistRow(
                    icon: (proxyMode == .reverse || config.isSafeDiscoveryMode) ? "bolt.shield.fill" : "key.horizontal.fill",
                    title: proxyMode == .reverse
                        ? "Zero-certificate reverse proxy mode"
                        : (config.isSafeDiscoveryMode
                           ? "Safe Discovery Mode — zero TLS certificates generated"
                           : "Ephemeral 24-hour memory-signed \(certMode.title) cert"),
                    detail: proxyMode == .reverse
                        ? "Forwards loopback HTTP to verified upstream TLS (\(reverseUpstreamInput)). Zero local certificates."
                        : (config.isSafeDiscoveryMode
                           ? "Plain HTTP is observed and HTTPS flows as encrypted CONNECT tunnels with zero cert trust required."
                           : "Private signing key stays in RAM only. Public PEM is stored transiently in Application Support and deleted on stop.")
                )
                Divider().padding(.leading, 28)
                consentChecklistRow(
                    icon: "hand.raised.fill",
                    title: "Zero macOS Keychain or system proxy modifications",
                    detail: "Never installs trusted roots in Keychain, never alters System Settings proxies, and only routes the process you launch."
                )
            }
            .torwaechterCard(cornerRadius: 11, padding: 10)

            if proxyMode == .reverse {
                ReverseProxyScopeWarningBanner(upstream: reverseUpstreamInput)
            } else if isElectronTarget() && !config.effectiveHosts.isEmpty {
                ElectronTrustCaveatBanner()
            }

            // Save as Reusable App Profile Card
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "bookmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(Color.accentColor)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Save as Reusable App Profile")
                            .font(.subheadline.weight(.semibold))
                        Text("Reuse this target, capture depth, and host list in one click from the sidebar or menu bar.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                HStack(spacing: 10) {
                    Text("Profile Name")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 82, alignment: .leading)
                    TextField(
                        "Profile Name",
                        text: Binding(
                            get: { profileNameInput },
                            set: { newValue in
                                profileNameInput = newValue
                                hasEditedProfileName = true
                            }
                        ),
                        prompt: Text("e.g. Cursor, curl, Claude Code CLI")
                    )
                    .textFieldStyle(.roundedBorder)
                }

                Toggle(isOn: $saveAsProfile) {
                    Text("Save to App Profiles (profiles.json)")
                        .font(.subheadline.weight(.medium))
                }

                HStack(spacing: 8) {
                    summaryChip(label: "Target", value: config.targetKind.shortTitle)
                    summaryChip(label: "Capture", value: "\(capturePreset.profile) · \(capturePreset.redactionEnabled ? "redact on" : "full local")")
                    summaryChip(
                        label: proxyMode == .reverse ? "Mode" : "Scope",
                        value: proxyMode == .reverse
                            ? "Reverse Proxy"
                            : (config.isSafeDiscoveryMode
                               ? "Safe Discovery"
                               : "\(config.inspectedHostCount) inspected \(config.inspectedHostCount == 1 ? "host" : "hosts")")
                    )
                }
            }
            .torwaechterCard(tint: saveAsProfile ? .accentColor : nil, cornerRadius: 11, padding: 10)

            // Scoped Launch Command Preview
            VStack(alignment: .leading, spacing: 6) {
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
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.primary.opacity(0.10), lineWidth: 1)
                    )
            }
            .torwaechterCard(cornerRadius: 11, padding: 10)
        }
    }

    private func consentChecklistRow(icon: String, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(.green)
                .frame(width: 18, alignment: .center)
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
                .font(.system(size: 9.5, weight: .semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold))
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 9)
        .padding(.vertical, 6)
        .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
    }

    // MARK: - Step 5: Launch & Live Connection Check

    private var step5LaunchView: some View {
        let port = model.running ? model.port : currentConfiguration.normalizedPort
        let isGenericProxy = targetSelection.targetKind == .genericProxy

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
                        commitConfigurationAndStart()
                    }
                    .controlSize(.small)
                    .buttonStyle(.borderedProminent)
                } else {
                    Text(
                        proxyMode == .reverse
                            ? "Reverse · No Cert"
                            : (currentConfiguration.isSafeDiscoveryMode ? "Safe Discovery · No Cert" : "Forward · 24h Cert")
                    )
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
                HStack {
                    Text(isGenericProxy ? "Connect any client to 127.0.0.1:\(port)" : "Launch “\(currentConfiguration.resolvedProfileName)”")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    if isGenericProxy {
                        Text("Point any app or shell using HTTP_PROXY / HTTPS_PROXY")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 9) {
                    launchActionCard(
                        title: "Open in iTerm2",
                        subtitle: isITermAvailable
                            ? "Opens a fresh iTerm2 window with your scoped environment variables."
                            : "iTerm2 is not installed on this Mac.",
                        systemImage: "macwindow.badge.plus",
                        badge: isITermAvailable ? "Featured" : nil,
                        accent: .accentColor,
                        featured: isITermAvailable && !isGenericProxy,
                        disabled: !isITermAvailable || !hasResolvedCertForLaunch || isLaunchingExternal
                    ) {
                        launchInITerm()
                    }

                    launchActionCard(
                        title: "Run in Torwächter Console",
                        subtitle: "Runs directly inside Torwächter's built-in ANSI-colored console drawer.",
                        systemImage: "apple.terminal.on.rectangle",
                        badge: "Built-in",
                        accent: .purple,
                        featured: !isITermAvailable && !isGenericProxy,
                        disabled: !hasResolvedCertForLaunch || isGenericProxy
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
                        subtitle: isGenericProxy
                            ? "Copy the HTTP_PROXY / HTTPS_PROXY prefix and append any command in your shell."
                            : "Paste into your preferred terminal, tmux pane, or shell session.",
                        systemImage: copiedCommand ? "checkmark.circle.fill" : "doc.on.doc",
                        badge: isGenericProxy ? "Recommended" : nil,
                        accent: copiedCommand ? .green : .teal,
                        featured: isGenericProxy,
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
                    Text("Torwächter is actively recording your scoped session. Enter the workspace to inspect live traffic.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("Waiting for first request on 127.0.0.1:\(port)…")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text("Launch your target using one of the options below, or enter the workspace immediately at any time.")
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

    // MARK: - Selection & File Picker Helpers

    private func selectGeneralTarget(_ kind: AppTargetKind) {
        let wasTemplate = targetSelection.isStarterTemplate
        targetSelection = .general(kind)
        if wasTemplate {
            // Returning from a template restores Safe Discovery Mode defaults.
            proxyMode = .forward
            hostsInput = ""
            certMode = .ca
            tunnelWithoutUAInput = ""
            capturePreset = .safeDiscovery
            appendElectronProxyFlag = false
            didAutoApplyElectronDefaults = false
        } else if kind != .macOSApp {
            appendElectronProxyFlag = false
        }
        targetInspection = nil
        updateSuggestedNameIfUnedited()
    }

    private func selectStarterTemplate(_ template: StarterTemplate) {
        targetSelection = .starterTemplate(template)
        let draft = template.makeProfile(port: currentConfiguration.normalizedPort)
        switch draft.targetKind {
        case .macOSApp:
            appPathInput = draft.targetPath
        case .cliCommand:
            cliCommandInput = draft.targetPath
        case .genericProxy:
            break
        }
        appendElectronProxyFlag = draft.appendElectronProxyFlag
        proxyMode = draft.proxyMode
        reverseUpstreamInput = draft.reverseUpstream.isEmpty ? "https://api.anthropic.com" : draft.reverseUpstream
        hostsInput = draft.hosts
        certMode = draft.certMode
        tunnelWithoutUAInput = draft.tunnelWithoutUA
        capturePreset = .privacyAudit
        didAutoApplyElectronDefaults = draft.appendElectronProxyFlag
        targetInspection = nil
        if !hasEditedProfileName {
            profileNameInput = WizardConfiguration.suggestedProfileName(
                for: .starterTemplate(template),
                targetPath: draft.targetPath
            )
        }
    }

    private func jumpToSavedProfile(_ profile: AppProfile) {
        model.applyAppProfile(profile)
        savedProfileID = profile.id
        targetSelection = .general(profile.targetKind)
        switch profile.targetKind {
        case .macOSApp: appPathInput = profile.targetPath
        case .cliCommand: cliCommandInput = profile.targetPath
        case .genericProxy: break
        }
        appendElectronProxyFlag = profile.appendElectronProxyFlag
        proxyMode = profile.proxyMode
        reverseUpstreamInput = profile.reverseUpstream.isEmpty ? "https://api.anthropic.com" : profile.reverseUpstream
        hostsInput = profile.hosts
        certMode = profile.certMode
        tunnelWithoutUAInput = profile.tunnelWithoutUA
        portInput = profile.port
        profileNameInput = profile.name
        hasEditedProfileName = true
        saveAsProfile = true
        if profile.isSafeDiscoveryMode && profile.captureProfile == "metadata" {
            capturePreset = .safeDiscovery
        } else if profile.captureProfile == "developer" && !profile.redactionEnabled {
            capturePreset = .fullDebugging
        } else {
            capturePreset = .privacyAudit
        }
        baselineRowCount = model.rows.count
        model.markProfileUsed(id: profile.id)
        if autoStartOnStep5 && !model.running {
            model.start()
        }
        step = .launch
    }

    private func updateSuggestedNameIfUnedited() {
        guard !hasEditedProfileName else { return }
        profileNameInput = WizardConfiguration.suggestedProfileName(
            for: targetSelection,
            targetPath: activeTargetPath,
            inspection: targetInspection
        )
    }

    private func pickMacOSApplication() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        appPathInput = url.path
        didAutoApplyElectronDefaults = false
        targetInspection = nil
        updateSuggestedNameIfUnedited()
    }

    private func pickCLIExecutable() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.unixExecutable, .item]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        cliCommandInput = url.path
        targetInspection = nil
        updateSuggestedNameIfUnedited()
    }

    // MARK: - Preflight & Launch Actions

    private func runPreflightCheck(portOverride: UInt16? = nil) {
        let portToCheck = portOverride ?? currentConfiguration.portNumber
        let kind = targetSelection.targetKind
        let pathOrCommand = activeTargetPath
        let cachedSurface = preflightReport?.binarySurface
        let isPortOnlyRefresh = (portOverride != nil)
        isCheckingPreflight = true

        if !isPortOnlyRefresh {
            binarySurfaceTask?.cancel()
            binarySurfaceTask = nil
        }

        Task.detached(priority: .userInitiated) {
            let report = WizardPreflightChecker.run(port: portToCheck)
            let inspection = WizardPreflightChecker.inspectTarget(
                kind: kind,
                pathOrCommand: pathOrCommand
            )
            await MainActor.run {
                let keepCachedSurface = isPortOnlyRefresh
                    && kind != .genericProxy
                    && inspection.exists
                    && cachedSurface != nil
                    && cachedSurface?.targetPath == inspection.resolvedPath

                self.preflightReport = keepCachedSurface
                    ? report.withBinarySurface(cachedSurface)
                    : report
                self.targetInspection = inspection
                self.isCheckingPreflight = false

                // Auto-apply Electron recommendations for custom .macOSApp targets on detection.
                if inspection.runtimeKind == .electron
                    && !self.didAutoApplyElectronDefaults
                    && self.targetSelection.targetKind == .macOSApp {
                    self.appendElectronProxyFlag = inspection.suggestedElectronProxyFlag
                    self.certMode = inspection.suggestedCertMode
                    self.didAutoApplyElectronDefaults = true
                }
                if !self.hasEditedProfileName {
                    self.profileNameInput = WizardConfiguration.suggestedProfileName(
                        for: self.targetSelection,
                        targetPath: self.activeTargetPath,
                        inspection: inspection
                    )
                }

                // Launch bounded read-only binary surface inspection asynchronously so Step 2 stays instant.
                guard !keepCachedSurface else { return }

                self.binarySurfaceTask?.cancel()
                guard kind != .genericProxy, inspection.exists, let resolvedPath = inspection.resolvedPath else {
                    self.isInspectingBinarySurface = false
                    self.binarySurfaceTask = nil
                    return
                }

                self.isInspectingBinarySurface = true
                self.binarySurfaceTask = Task.detached(priority: .utility) {
                    let surface = await BinarySurfaceInspector.inspect(
                        targetKind: kind,
                        inspection: inspection
                    )
                    guard !Task.isCancelled else { return }
                    await MainActor.run {
                        guard self.targetInspection?.resolvedPath == resolvedPath else { return }
                        if let currentReport = self.preflightReport {
                            self.preflightReport = currentReport.withBinarySurface(surface)
                        }
                        self.isInspectingBinarySurface = false
                    }
                }
            }
        }
    }

    private func commitConfigurationAndStart() {
        let config = currentConfiguration
        if saveAsProfile {
            let profile = config.makeAppProfile(id: savedProfileID ?? UUID())
            let saved = model.saveAppProfile(profile)
            savedProfileID = saved.id
            model.applyAppProfile(saved)
            model.markProfileUsed(id: saved.id)
        } else {
            config.applyConfiguration(to: model)
        }

        if autoStartOnStep5 && !model.running {
            model.start()
        }
    }

    private func prepareLaunchStep() {
        if baselineRowCount == nil {
            baselineRowCount = model.rows.count
        }
        if autoStartOnStep5 && !model.running {
            commitConfigurationAndStart()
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

// MARK: - Honesty & Scope Advisory Banners

struct ElectronTrustCaveatBanner: View {
    @Environment(\.colorScheme) private var colorScheme

    private var accent: Color {
        colorScheme == .dark
            ? Color(red: 0.62, green: 0.68, blue: 1.00)
            : Color(red: 0.25, green: 0.32, blue: 0.78)
    }

    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            Image(systemName: "key.viewfinder")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(accent)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 7) {
                    Text("Chromium / Electron Keychain Trust Caveat")
                        .font(.subheadline.weight(.semibold))
                    Spacer(minLength: 4)
                    Text("macOS SecTrust")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(accent)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
                        .overlay(
                            Capsule().strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
                        )
                }

                VStack(alignment: .leading, spacing: 3) {
                    caveatBullet(
                        "NODE_EXTRA_CA_CERTS applies only to Electron's Node.js main process."
                    )
                    caveatBullet(
                        "Chromium's renderer & network service validates TLS via macOS SecTrust (Keychain) and ignores NODE_EXTRA_CA_CERTS."
                    )
                    caveatBullet(
                        "Because Torwächter never installs Keychain roots or disables certificate checks, Chromium HTTPS stays in Safe Discovery Mode (opaque tunnels, zero certs) unless you manually grant temporary SSL trust to the 24-hour --leaf-out PEM in Keychain Access and remove it when finished."
                    )
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(tint: accent, cornerRadius: 11, padding: 11)
    }

    private func caveatBullet(_ text: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text("•")
                .font(.caption.bold())
                .foregroundStyle(accent)
            Text(text)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct ReverseProxyScopeWarningBanner: View {
    @Environment(\.colorScheme) private var colorScheme
    var upstream: String = "https://api.anthropic.com"
    var onSwitchToForwardProxy: (() -> Void)? = nil

    private var accent: Color {
        TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
    }

    private var displayUpstream: String {
        let trimmed = upstream.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "api.anthropic.com" }
        if let host = URL(string: trimmed)?.host, !host.isEmpty {
            return host
        }
        return trimmed
    }

    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(accent)
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 7) {
                    Text("API-Only Scope — Sidecar Blindness")
                        .font(.subheadline.weight(.semibold))
                    Spacer(minLength: 4)
                    Text("Reverse Proxy")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(accent)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
                        .overlay(
                            Capsule().strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
                        )
                }

                Text("Reverse-proxy mode (ANTHROPIC_BASE_URL) only observes traffic sent to the configured upstream (\(displayUpstream)). Sidecar hosts — including Sift (s-cdn), Statsig, Sentry, Segment, and external MCP/web calls — bypass reverse-proxy mode completely.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if let onSwitchToForwardProxy {
                    Button(action: onSwitchToForwardProxy) {
                        Label("Switch to Forward Proxy (Full Audit)", systemImage: "shield.lefthalf.filled")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .padding(.top, 2)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(tint: accent, cornerRadius: 11, padding: 11)
    }
}

// MARK: - Local Binary Surface (Read-Only) Card

struct BinarySurfacePreflightCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let report: BinarySurfaceReport?
    let isLoading: Bool
    @Binding var isExpanded: Bool

    @State private var copiedEslogger = false
    @State private var copyResetTask: Task<Void, Never>?

    private static let maxVisibleImportPills = 12

    private var headerAccent: Color {
        TorwaechterTheme.categoryColor("api", scheme: colorScheme)
    }

    private var frameworkAccent: Color {
        TorwaechterTheme.categoryColor("configuration", scheme: colorScheme)
    }

    private var elevatedEntitlementAccent: Color {
        TorwaechterTheme.categoryColor("fingerprinting", scheme: colorScheme)
    }

    private var standardEntitlementAccent: Color {
        TorwaechterTheme.categoryColor("sdk", scheme: colorScheme)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            headerBar

            if isExpanded {
                Divider()
                    .opacity(0.6)

                if let report {
                    expandedBody(for: report)
                } else if isLoading {
                    loadingBody
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .torwaechterCard(cornerRadius: 12, padding: 9.5)
        .onDisappear {
            copyResetTask?.cancel()
        }
    }

    private var headerBar: some View {
        HStack(spacing: 8) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) {
                    isExpanded.toggle()
                }
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 11, alignment: .center)

                    Image(systemName: "doc.text.magnifyingglass")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(headerAccent)

                    Text("Local Binary Surface (Read-Only)")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    if isLoading && report == nil {
                        HStack(spacing: 5) {
                            ProgressView()
                                .controlSize(.mini)
                            Text("Scanning…")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(TorwaechterTheme.subtleTint(for: colorScheme), in: Capsule())
                    } else if let report {
                        summaryBadge(for: report)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Spacer(minLength: 6)

            if let report {
                Button {
                    copyEsloggerCommand(report.esloggerCommand)
                } label: {
                    Label(
                        copiedEslogger ? "Copied" : "Copy eslogger Command",
                        systemImage: copiedEslogger ? "checkmark" : "doc.on.doc"
                    )
                    .font(.caption.weight(.medium))
                    .foregroundStyle(copiedEslogger ? Color.green : Color.primary)
                }
                .controlSize(.small)
                .buttonStyle(.bordered)
                .help(report.esloggerCommand)
            }
        }
    }

    private func summaryBadge(for report: BinarySurfaceReport) -> some View {
        let accent: Color = switch report.kind {
        case .machO:
            report.hasFindings ? headerAccent : .green
        case .script:
            TorwaechterTheme.categoryColor("telemetry", scheme: colorScheme)
        case .unavailable:
            .secondary
        }
        return Text(report.summaryBadgeText)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(accent)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(TorwaechterTheme.badgeFill(accent, scheme: colorScheme), in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(TorwaechterTheme.badgeStroke(accent, scheme: colorScheme), lineWidth: 0.75)
            )
            .lineLimit(1)
    }

    private var loadingBody: some View {
        HStack(spacing: 8) {
            ProgressView()
                .controlSize(.small)
            Text("Inspecting local Mach-O frameworks, imported symbols, and entitlements via otool, nm, and codesign (unprivileged)…")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private func expandedBody(for report: BinarySurfaceReport) -> some View {
        switch report.kind {
        case .script, .unavailable:
            VStack(alignment: .leading, spacing: 6) {
                if let note = report.note, !note.isEmpty {
                    Text(note)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                esloggerPreviewStrip(command: report.esloggerCommand)
            }

        case .machO:
            VStack(alignment: .leading, spacing: 5.5) {
                if !report.linkedFrameworks.isEmpty {
                    surfaceSectionRow(label: "Frameworks") {
                        FlowChipLayout(spacing: 4.5) {
                            ForEach(report.linkedFrameworks, id: \.self) { framework in
                                frameworkPill(framework)
                            }
                        }
                    }
                }

                if !report.highSignalImports.isEmpty {
                    let visibleImports = Array(report.highSignalImports.prefix(Self.maxVisibleImportPills))
                    let overflowCount = max(0, report.highSignalImports.count - visibleImports.count)
                    let presentCategories = report.importsByCategory.map(\.category)

                    surfaceSectionRow(label: "Imports") {
                        VStack(alignment: .leading, spacing: 3) {
                            FlowChipLayout(spacing: 4.5) {
                                ForEach(visibleImports) { item in
                                    importSymbolPill(item)
                                }
                                if overflowCount > 0 {
                                    Text("+\(overflowCount) more")
                                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(
                                            TorwaechterTheme.subtleTint(for: colorScheme),
                                            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        )
                                }
                            }

                            if !presentCategories.isEmpty {
                                importCategoryLegend(categories: presentCategories)
                            }
                        }
                    }
                }

                if !report.notableEntitlements.isEmpty {
                    surfaceSectionRow(label: "Entitlements") {
                        FlowChipLayout(spacing: 4.5) {
                            ForEach(report.notableEntitlements) { entitlement in
                                entitlementPill(entitlement)
                            }
                        }
                    }
                }

                if !report.hasFindings {
                    HStack(spacing: 6) {
                        Image(systemName: "checkmark.shield.fill")
                            .font(.caption)
                            .foregroundStyle(.green)
                        Text("No flagged privacy frameworks, sensitive native imports, or elevated entitlements found in the main Mach-O slice.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                if let note = report.note, !note.isEmpty {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                        Text(note)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                hopperHintFooter
            }
        }
    }

    private func surfaceSectionRow<Content: View>(
        label: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(label.uppercased())
                .font(.system(size: 9.5, weight: .semibold))
                .tracking(0.45)
                .foregroundStyle(.secondary)
                .frame(width: 82, alignment: .leading)
                .padding(.top, 3)

            content()
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func frameworkPill(_ framework: String) -> some View {
        HStack(spacing: 3.5) {
            Image(systemName: "shippingbox")
                .font(.system(size: 8.5, weight: .semibold))
            Text(framework)
                .font(.system(size: 10.5, weight: .medium, design: .monospaced))
        }
        .foregroundStyle(frameworkAccent)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(
            TorwaechterTheme.badgeFill(frameworkAccent, scheme: colorScheme),
            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 5, style: .continuous)
                .strokeBorder(TorwaechterTheme.badgeStroke(frameworkAccent, scheme: colorScheme), lineWidth: 0.75)
        )
        .fixedSize()
        .help("Linked Apple framework: \(framework).framework")
    }

    private func importSymbolPill(_ item: BinaryImportedSymbol) -> some View {
        let accent = item.category.accentColor(for: colorScheme)
        return HStack(spacing: 3.5) {
            Image(systemName: item.category.systemImage)
                .font(.system(size: 8.5, weight: .semibold))
            Text(item.symbol)
                .font(.system(size: 10.5, weight: .medium, design: .monospaced))
        }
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
        .help("\(item.category.title) import: _\(item.symbol)")
    }

    private func importCategoryLegend(categories: [BinaryImportCategory]) -> some View {
        HStack(spacing: 10) {
            ForEach(categories) { category in
                HStack(spacing: 4) {
                    Circle()
                        .fill(category.accentColor(for: colorScheme))
                        .frame(width: 5.5, height: 5.5)
                    Text(category.title)
                        .font(.system(size: 9.5, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    private func entitlementPill(_ entitlement: BinaryEntitlement) -> some View {
        let accent = entitlement.isElevated ? elevatedEntitlementAccent : standardEntitlementAccent
        let icon = entitlement.isElevated ? "exclamationmark.shield.fill" : "checkmark.shield"
        let tooltip = entitlement.valueSummary.map { "\(entitlement.key) = \($0)" } ?? entitlement.key

        return HStack(spacing: 3.5) {
            Image(systemName: icon)
                .font(.system(size: 8.5, weight: .semibold))
            Text(entitlement.label)
                .font(.system(size: 10.5, weight: .medium))
        }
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
        .help(tooltip)
    }

    private func esloggerPreviewStrip(command: String) -> some View {
        Text(command)
            .font(.system(size: 10, design: .monospaced))
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.middle)
            .textSelection(.enabled)
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                TorwaechterTheme.subtleTint(for: colorScheme),
                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 0.75)
            )
    }

    private var hopperHintFooter: some View {
        HStack(alignment: .firstTextBaseline, spacing: 5) {
            Image(systemName: "arrow.turn.down.right")
                .font(.system(size: 9.5, weight: .semibold))
                .foregroundStyle(.tertiary)
            (
                Text("Deeper ARM64 branch/call proof: run Hopper Reverse Toolkit (")
                    + Text("hopper_audit_privacy_imports.py").font(.system(size: 10, design: .monospaced))
                    + Text(") on the Mach-O binary.")
            )
            .font(.caption2)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, 2)
    }

    private func copyEsloggerCommand(_ command: String) {
        ScopedLauncher.copyToPasteboard(command)
        copiedEslogger = true
        copyResetTask?.cancel()
        copyResetTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            copiedEslogger = false
        }
    }
}
