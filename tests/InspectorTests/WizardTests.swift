import AppKit
import Darwin
import Foundation
import SwiftUI
import Testing
@testable import Torwaechter

// MARK: - Universal Wizard Defaults & Safe Discovery Mode Tests

@MainActor @Test func wizardDefaultsToGeneralTargetAndSafeDiscoveryMode() {
    let defaultConfig = WizardConfiguration()
    #expect(defaultConfig.targetSelection == .general(.macOSApp))
    #expect(!defaultConfig.targetSelection.isStarterTemplate)
    #expect(defaultConfig.capturePreset == .safeDiscovery)
    #expect(defaultConfig.effectiveHosts.isEmpty)
    #expect(defaultConfig.isSafeDiscoveryMode)
    #expect(defaultConfig.proxyMode == .forward)
    #expect(defaultConfig.saveProfile == true)

    let certURL = URL(fileURLWithPath: "/tmp/torwaechter-should-not-be-used.pem")

    for kind in AppTargetKind.allCases {
        let samplePath: String = switch kind {
        case .macOSApp: "/Applications/Cursor.app"
        case .cliCommand: "curl https://example.com"
        case .genericProxy: ""
        }

        let config = WizardConfiguration(
            targetSelection: .general(kind),
            targetPath: samplePath,
            port: "8891"
        )
        #expect(config.targetKind == kind)
        #expect(config.capturePreset == .safeDiscovery)
        #expect(config.effectiveHosts.isEmpty)
        #expect(config.isSafeDiscoveryMode)
        #expect(config.proxyMode == .forward)

        let tempURL = FileManager.default.temporaryDirectory
            .appending(path: "torwaechter-wiz-general-\(UUID().uuidString)/profiles.json")
        defer { try? FileManager.default.removeItem(at: tempURL.deletingLastPathComponent()) }
        let store = AppProfileStore(fileURL: tempURL)
        let model = Recorder(profileStore: store)

        config.applyConfiguration(to: model)
        #expect(model.targetKind == kind)
        #expect(model.hosts.isEmpty)
        #expect(model.profile == "metadata")
        #expect(model.redactionEnabled == true)
        #expect(model.port == "8891")

        // Safe Discovery Mode requires zero TLS certificates and emits no --inspect/--ca-out/--leaf-out flags.
        let args = model.buildRecordArguments(certURL: certURL)
        #expect(args.prefix(6) == ["record", "--port", "8891", "--profile", "metadata", "--live-progress"])
        #expect(!args.contains("--inspect"))
        #expect(!args.contains("--ca-out"))
        #expect(!args.contains("--leaf-out"))
        #expect(!args.contains("--reverse-upstream"))

        // Launch command omits cert env vars in Safe Discovery Mode.
        let cmd = config.scopedLaunchCommand(certPath: certURL.path)
        #expect(cmd.contains("HTTP_PROXY=http://127.0.0.1:8891"))
        #expect(cmd.contains("HTTPS_PROXY=http://127.0.0.1:8891"))
        #expect(!cmd.contains("NODE_EXTRA_CA_CERTS"))
        #expect(!cmd.contains("SSL_CERT_FILE"))

        // Applying configuration without saving must never auto-create profiles.json.
        #expect(model.savedProfiles.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: tempURL.path))
    }
}

// MARK: - Opt-In Starter Templates Matrix Tests (Never Auto-Saved)

@MainActor @Test func wizardStarterTemplatesAreOptInAndConfigureRecorderCleanly() {
    let certURL = URL(fileURLWithPath: "/tmp/torwaechter-test-session.pem")
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-wiz-templates-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let storeURL = tempDir.appending(path: "profiles.json")
    let store = AppProfileStore(fileURL: storeURL)

    for template in StarterTemplate.allCases {
        for preset in WizardCapturePreset.allCases {
            let model = Recorder(profileStore: store)
            let config = WizardConfiguration(
                targetSelection: .starterTemplate(template),
                capturePreset: preset,
                port: "8899"
            )
            config.applyConfiguration(to: model)

            let expectedDraft = template.makeProfile(port: "8899")
            #expect(model.targetKind == expectedDraft.targetKind)
            #expect(model.customTargetPath == expectedDraft.targetPath)
            #expect(model.appendElectronProxyFlag == expectedDraft.appendElectronProxyFlag)
            #expect(model.proxyMode == expectedDraft.proxyMode)
            #expect(model.profile == preset.profile)
            #expect(model.redactionEnabled == preset.redactionEnabled)
            #expect(model.hosts == expectedDraft.hosts)
            #expect(model.certMode == expectedDraft.certMode)
            #expect(model.tunnelWithoutUA == expectedDraft.tunnelWithoutUA)
            #expect(model.port == "8899")

            let args = model.buildRecordArguments(certURL: expectedDraft.proxyMode == .reverse ? nil : certURL)
            #expect(args.prefix(6) == ["record", "--port", "8899", "--profile", preset.profile, "--live-progress"])

            if preset.redactionEnabled {
                #expect(args.contains("--redaction"))
            } else {
                #expect(!args.contains("--redaction"))
            }

            model.rootURL = expectedDraft.proxyMode == .reverse ? nil : certURL
            let launchCommand = model.scopedLaunchCommand

            switch template {
            case .claudeCodeAudit:
                #expect(args.contains("--inspect"))
                #expect(args.contains("api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com,statsig.anthropic.com,o1158394.ingest.sentry.io"))
                #expect(args.contains("--ca-out"))
                #expect(args.contains(certURL.path))
                #expect(!args.contains("--leaf-out"))
                #expect(!args.contains("--reverse-upstream"))
                #expect(launchCommand.contains("HTTP_PROXY=http://127.0.0.1:8899"))
                #expect(launchCommand.contains("NODE_EXTRA_CA_CERTS=\(certURL.path)"))
                #expect(launchCommand.hasSuffix(" claude"))

            case .claudeCodeQuickAPI:
                #expect(args.contains("--reverse-upstream"))
                #expect(args.contains("https://api.anthropic.com"))
                #expect(!args.contains("--inspect"))
                #expect(!args.contains("--ca-out"))
                #expect(!args.contains("--leaf-out"))
                #expect(launchCommand == "ANTHROPIC_BASE_URL=http://127.0.0.1:8899 claude")

            case .claudeDesktop:
                #expect(args.contains("--inspect"))
                #expect(args.contains("api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com"))
                #expect(args.contains("--leaf-out"))
                #expect(args.contains(certURL.path))
                #expect(args.contains("--tunnel-without-user-agent"))
                #expect(args.contains("api.anthropic.com"))
                #expect(launchCommand.contains("--proxy-server=http://127.0.0.1:8899"))
                #expect(launchCommand.contains("/Applications/Claude.app/Contents/MacOS/Claude"))
                #expect(launchCommand.contains("NODE_EXTRA_CA_CERTS=\(certURL.path)"))
            }

            // Starter templates must remain opt-in and never auto-save until explicitly saved.
            #expect(model.savedProfiles.isEmpty)
            #expect(!FileManager.default.fileExists(atPath: storeURL.path))
        }
    }
}

// MARK: - Profile Saving via Isolated AppProfileStore

@MainActor @Test func wizardSavesProfileCleanlyToIsolatedAppProfileStore() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-wiz-save-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let storeURL = tempDir.appending(path: "profiles.json")
    let store = AppProfileStore(fileURL: storeURL)
    let model = Recorder(profileStore: store)
    #expect(model.savedProfiles.isEmpty)

    let config = WizardConfiguration(
        targetSelection: .general(.macOSApp),
        targetPath: "/Applications/Cursor.app",
        appendElectronProxyFlag: true,
        capturePreset: .privacyAudit,
        port: "8895",
        inspectedHosts: "api2.cursor.sh",
        certMode: .leaf,
        profileName: "Cursor IDE",
        saveProfile: true
    )

    let profile = config.makeAppProfile()
    let saved = model.saveAppProfile(profile)
    #expect(saved.name == "Cursor IDE")
    #expect(saved.targetKind == .macOSApp)
    #expect(saved.targetPath == "/Applications/Cursor.app")
    #expect(saved.appendElectronProxyFlag == true)
    #expect(saved.certMode == .leaf)
    #expect(saved.hostList == ["api2.cursor.sh"])
    #expect(model.activeProfileID == saved.id)
    #expect(FileManager.default.fileExists(atPath: storeURL.path))

    let reloadedModel = Recorder(profileStore: store)
    #expect(reloadedModel.savedProfiles.count == 1)
    #expect(reloadedModel.savedProfiles.first?.name == "Cursor IDE")
    #expect(reloadedModel.savedProfiles.first?.port == "8895")
}

// MARK: - Loopback Port Preflight & Socket Tests

@Test func loopbackPortAvailabilityAndNextFreePort() throws {
    #expect(!WizardPreflightChecker.isLoopbackPortAvailable(0))

    // Bind an ephemeral IPv4 loopback TCP socket so we have a guaranteed occupied port.
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    try #require(fd >= 0)
    defer { Darwin.close(fd) }

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)

    let bindResult = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    try #require(bindResult == 0)
    try #require(Darwin.listen(fd, 1) == 0)

    var boundAddr = sockaddr_in()
    var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    let nameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.getsockname(fd, sockPtr, &addrLen)
        }
    }
    try #require(nameResult == 0)

    let occupiedPort = UInt16(bigEndian: boundAddr.sin_port)
    try #require(occupiedPort > 0)

    #expect(!WizardPreflightChecker.isLoopbackPortAvailable(occupiedPort))

    let nextPort = WizardPreflightChecker.findNextAvailablePort(startingAt: occupiedPort)
    #expect(nextPort != occupiedPort)
    #expect(nextPort > occupiedPort)
    #expect(Int(nextPort) - Int(occupiedPort) <= Int(WizardPreflightChecker.portScanLimit))
    #expect(WizardPreflightChecker.isLoopbackPortAvailable(nextPort))
}

@Test func preflightFindsClaudeCLIInSyntheticPath() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-wizard-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let fakeClaude = tempDir.appending(path: "claude")
    try "#!/bin/sh\necho claude\n".write(to: fakeClaude, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeClaude.path)

    let resolved = WizardPreflightChecker.findClaudeCLI(
        environment: ["PATH": tempDir.path],
        homeDirectory: tempDir.path
    )
    #expect(resolved == fakeClaude.standardizedFileURL.path)
}

@Test func iTermDetectionDoesNotCrash() {
    let installed = ScopedLauncher.isITermInstalled()
    #expect(installed == true || installed == false)
}

@Test func wizardPreferencesAutoOpenLogic() {
    let previousCompleted = UserDefaults.standard.object(forKey: WizardPreferences.hasCompletedKey)
    let previousSuppress = UserDefaults.standard.object(forKey: WizardPreferences.suppressAutoOpenKey)
    defer {
        if let previousCompleted {
            UserDefaults.standard.set(previousCompleted, forKey: WizardPreferences.hasCompletedKey)
        } else {
            UserDefaults.standard.removeObject(forKey: WizardPreferences.hasCompletedKey)
        }
        if let previousSuppress {
            UserDefaults.standard.set(previousSuppress, forKey: WizardPreferences.suppressAutoOpenKey)
        } else {
            UserDefaults.standard.removeObject(forKey: WizardPreferences.suppressAutoOpenKey)
        }
    }

    WizardPreferences.hasCompleted = false
    WizardPreferences.suppressAutoOpen = false
    #expect(WizardPreferences.shouldAutoOpen(hasExistingRows: false, isRecording: false))
    #expect(!WizardPreferences.shouldAutoOpen(hasExistingRows: true, isRecording: false))
    #expect(!WizardPreferences.shouldAutoOpen(hasExistingRows: false, isRecording: true))

    WizardPreferences.markCompleted()
    #expect(WizardPreferences.hasCompleted)
    #expect(!WizardPreferences.shouldAutoOpen(hasExistingRows: false, isRecording: false))
}

// MARK: - Offscreen AppKit Rendering in Light & Dark Modes (760x620)

@MainActor @Test func universalSetupWizardAndRecordSheetRenderInLightAndDarkModes() throws {
    _ = NSApplication.shared

    let screenshotDir = ProcessInfo.processInfo.environment["TORWAECHTER_WIZARD_SCREENSHOT_DIR"]

    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-wiz-render-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let samplePreflight = WizardPreflightReport(
        claudeCLIPath: "/Users/developer/.local/bin/claude",
        claudeAppPath: "/Applications/Claude.app",
        isClaudeAppRunning: false,
        checkedPort: 8877,
        isPortAvailable: true,
        suggestedPort: 8877,
        isITermInstalled: true,
        isTerminalAppInstalled: true,
        hasEmbeddedNetworkExtension: false,
        checkedAt: Date()
    )

    let electronInspection = TargetInspectionResult(
        runtimeKind: .electron,
        exists: true,
        resolvedPath: "/Applications/Cursor.app",
        bundleIdentifier: "com.todesktop.230313mzl4w4u92",
        displayName: "Cursor",
        isCurrentlyRunning: true,
        suggestedElectronProxyFlag: true,
        suggestedCertMode: .leaf,
        summaryNote: "Detected Electron/Chromium app (Cursor). Recommends --proxy-server and Direct Leaf (--leaf-out) certificate mode. Currently running — launch a separate scoped instance or quit it yourself before testing."
    )

    let sampleRows = [
        Row(
            id: "wiz-row-1",
            session: "sess-wizard",
            time: 1_735_800_000_000,
            host: "api.example.com",
            method: "POST",
            path: "/v1/events",
            scheme: "https",
            coverage: "tunnel",
            protocolName: "http/1.1",
            details: "{}",
            status: 200,
            duration: 185,
            client: ClientInfo(app: "Cursor", process: "Cursor", pid: 4123),
            requestBytes: 1240,
            responseBytes: 3820
        )
    ]

    let modes: [(name: String, appearance: NSAppearance.Name, mode: AppearanceMode)] = [
        ("light", .aqua, .light),
        ("dark", .darkAqua, .dark)
    ]

    for (modeName, appearanceName, appearanceMode) in modes {
        let store = AppProfileStore(fileURL: tempDir.appending(path: "profiles-\(modeName).json"))

        // Step 1: Universal Target Selection (Light & Dark)
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .target,
                initialTargetSelection: .general(.macOSApp),
                initialTargetPath: "/Applications/Cursor.app",
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: screenshotDir.map { "\($0)/setup-wizard-step1-\(modeName).png" }
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 2: Live Environment Preflight with Electron Detection & Running Advisory
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .preflight,
                initialTargetSelection: .general(.macOSApp),
                initialTargetPath: "/Applications/Cursor.app",
                initialPreflightReport: samplePreflight,
                initialTargetInspection: electronInspection,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 3: Capture Policy & Safe Discovery
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .capture,
                initialTargetSelection: .general(.macOSApp),
                initialTargetPath: "/Applications/Cursor.app",
                initialCapturePreset: .safeDiscovery,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 4: Consent, Profile Name & Save Card
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .consent,
                initialTargetSelection: .general(.macOSApp),
                initialTargetPath: "/Applications/Cursor.app",
                initialCapturePreset: .safeDiscovery,
                initialProfileName: "Cursor",
                autoStartOnStep5: false
            )
            let savePath: String? = (modeName == "dark")
                ? screenshotDir.map { "\($0)/setup-wizard-step4-dark.png" }
                : nil
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: savePath
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 5: Launch & Live Connection Check (Waiting + Receiving)
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let config = WizardConfiguration(
                targetSelection: .general(.cliCommand),
                targetPath: "curl https://example.com",
                capturePreset: .safeDiscovery,
                profileName: "curl"
            )
            config.applyConfiguration(to: model)
            model.running = true
            model.message = "HTTPS tunnels only"
            model.rows = sampleRows
            let view = ClaudeCodeWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .launch,
                initialTargetSelection: .general(.cliCommand),
                initialTargetPath: "curl https://example.com",
                initialCapturePreset: .safeDiscovery,
                initialProfileName: "curl",
                initialPreflightReport: samplePreflight,
                initialBaselineRowCount: 0,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Unified Record / Edit Profile Sheet (with saved profiles populated)
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let cursor = AppProfile(
                name: "Cursor",
                targetKind: .macOSApp,
                targetPath: "/Applications/Cursor.app",
                appendElectronProxyFlag: true,
                proxyMode: .forward,
                hosts: "",
                certMode: .leaf,
                captureProfile: "audit",
                redactionEnabled: true,
                port: "8877"
            )
            let curlProfile = AppProfile(
                name: "API Script (curl)",
                targetKind: .cliCommand,
                targetPath: "curl https://api.example.com/v1/health",
                proxyMode: .forward,
                hosts: "api.example.com",
                certMode: .ca,
                captureProfile: "developer",
                redactionEnabled: false,
                port: "8877"
            )
            model.saveAppProfile(curlProfile)
            model.saveAppProfile(cursor)
            model.applyAppProfile(cursor)

            let view = RecordSetupSheet(model: model, isPresented: .constant(true))
            let savePath = screenshotDir.map { "\($0)/record-edit-profile-\(modeName).png" }
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: savePath
            )
            #expect(size.width >= 620)
            #expect(size.height >= 540)
        }
    }

    // Optional Claude Code for Mac 5-step walkthrough frames (only when screenshotDir is explicitly set)
    if let screenshotDir {
        let store = AppProfileStore(fileURL: tempDir.appending(path: "profiles-claude-walkthrough.json"))
        let claudeInspection = TargetInspectionResult(
            runtimeKind: .cli,
            exists: true,
            resolvedPath: "/Users/developer/.local/bin/claude",
            bundleIdentifier: nil,
            displayName: "claude",
            isCurrentlyRunning: false,
            suggestedElectronProxyFlag: false,
            suggestedCertMode: .ca,
            summaryNote: "Found CLI executable at /Users/developer/.local/bin/claude. Ready for scoped HTTP_PROXY/HTTPS_PROXY launch."
        )
        let claudeModel = Recorder(profileStore: store)
        claudeModel.appearance = .dark
        let claudeConfig = WizardConfiguration(
            targetSelection: .starterTemplate(.claudeCodeAudit),
            capturePreset: .privacyAudit,
            profileName: "Claude Code CLI"
        )
        claudeConfig.applyConfiguration(to: claudeModel)

        let steps: [(WizardStep, String, Bool)] = [
            (.target, "claude-step1-dark.png", false),
            (.preflight, "claude-step2-dark.png", false),
            (.capture, "claude-step3-dark.png", false),
            (.consent, "claude-step4-dark.png", false),
            (.launch, "claude-step5-dark.png", true)
        ]
        for (step, filename, isLive) in steps {
            claudeModel.rootURL = URL(fileURLWithPath: "/Users/developer/Library/Application Support/Torwaechter/session-24h.pem")
            if isLive {
                claudeModel.running = true
                claudeModel.message = "Inspecting 6 hosts · 24h session cert ready"
                claudeModel.rows = sampleRows
            }
            let view = AppSetupWizardSheet(
                model: claudeModel,
                isPresented: .constant(true),
                initialStep: step,
                initialTargetSelection: .starterTemplate(.claudeCodeAudit),
                initialCapturePreset: .privacyAudit,
                initialProfileName: "Claude Code CLI",
                initialPreflightReport: samplePreflight,
                initialTargetInspection: claudeInspection,
                initialBaselineRowCount: 0,
                autoStartOnStep5: false
            )
            _ = try renderOffscreen(
                view: view,
                appearanceName: .darkAqua,
                width: 760,
                height: 620,
                saveTo: "\(screenshotDir)/\(filename)"
            )
        }
    }
}

@MainActor @Test func wizardElectronCaveatAndReverseProxyWarningRenderInLightAndDarkModes() throws {
    _ = NSApplication.shared

    let screenshotDir = ProcessInfo.processInfo.environment["TORWAECHTER_WIZARD_SCREENSHOT_DIR"]
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-wiz-honesty-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let samplePreflight = WizardPreflightReport(
        claudeCLIPath: "/Users/developer/.local/bin/claude",
        claudeAppPath: "/Applications/Claude.app",
        isClaudeAppRunning: false,
        checkedPort: 8877,
        isPortAvailable: true,
        suggestedPort: 8877,
        isITermInstalled: true,
        isTerminalAppInstalled: true,
        hasEmbeddedNetworkExtension: false,
        checkedAt: Date()
    )

    let electronInspection = TargetInspectionResult(
        runtimeKind: .electron,
        exists: true,
        resolvedPath: "/Applications/Claude.app",
        bundleIdentifier: "com.anthropic.claudefordesktop",
        displayName: "Claude",
        isCurrentlyRunning: false,
        suggestedElectronProxyFlag: true,
        suggestedCertMode: .leaf,
        summaryNote: "Detected Electron/Chromium app (Claude). Recommends --proxy-server and Direct Leaf (--leaf-out) certificate mode."
    )

    let modes: [(name: String, appearance: NSAppearance.Name, mode: AppearanceMode)] = [
        ("light", .aqua, .light),
        ("dark", .darkAqua, .dark)
    ]

    for (modeName, appearanceName, appearanceMode) in modes {
        let store = AppProfileStore(fileURL: tempDir.appending(path: "profiles-\(modeName).json"))

        // Step 2: Electron target showing Chromium/Keychain Trust Caveat
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .preflight,
                initialTargetSelection: .starterTemplate(.claudeDesktop),
                initialPreflightReport: samplePreflight,
                initialTargetInspection: electronInspection,
                autoStartOnStep5: false
            )
            let savePath: String? = (modeName == "dark")
                ? screenshotDir.map { "\($0)/wizard-electron-caveat-dark.png" }
                : nil
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: savePath
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 3: Quick API Reverse Proxy showing Sidecar-Blindness Warning + Switch button
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .capture,
                initialTargetSelection: .starterTemplate(.claudeCodeQuickAPI),
                initialCapturePreset: .privacyAudit,
                autoStartOnStep5: false
            )
            let savePath: String? = (modeName == "dark")
                ? screenshotDir.map { "\($0)/wizard-reverse-warning-dark.png" }
                : nil
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: savePath
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 1: Quick API template selection showing Reverse Proxy scope warning
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .target,
                initialTargetSelection: .starterTemplate(.claudeCodeQuickAPI),
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 4: Consent & Save with Electron target + inspected hosts (shows Keychain caveat)
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .consent,
                initialTargetSelection: .starterTemplate(.claudeDesktop),
                initialTargetInspection: electronInspection,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 4: Consent & Save with Quick API Reverse Proxy (shows Sidecar-Blindness warning)
        do {
            let model = Recorder(profileStore: store)
            model.appearance = appearanceMode
            let view = AppSetupWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .consent,
                initialTargetSelection: .starterTemplate(.claudeCodeQuickAPI),
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                width: 760,
                height: 620,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }
    }
}

@MainActor
private func renderOffscreen<V: View>(
    view: V,
    appearanceName: NSAppearance.Name,
    width: CGFloat = 760,
    height: CGFloat = 620,
    saveTo path: String?
) throws -> CGSize {
    let appearance = NSAppearance(named: appearanceName)
    let frame = NSRect(x: 0, y: 0, width: width, height: height)

    let host = NSHostingView(rootView: view)
    host.appearance = appearance
    host.frame = frame

    let window = NSWindow(
        contentRect: frame,
        styleMask: [.titled, .closable],
        backing: .buffered,
        defer: false
    )
    window.appearance = appearance
    window.contentView = host
    window.layoutIfNeeded()
    host.layoutSubtreeIfNeeded()

    let fitting = host.fittingSize

    if let path {
        var bitmapRep: NSBitmapImageRep?
        let captureBlock = {
            if let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
                host.cacheDisplay(in: host.bounds, to: rep)
                bitmapRep = rep
            }
        }
        if let appearance {
            appearance.performAsCurrentDrawingAppearance(captureBlock)
        } else {
            captureBlock()
        }
        guard let rep = bitmapRep,
              let pngData = rep.representation(using: .png, properties: [:]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        let url = URL(fileURLWithPath: path)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try pngData.write(to: url, options: .atomic)
    }

    window.contentView = nil
    window.orderOut(nil)
    return fitting
}
