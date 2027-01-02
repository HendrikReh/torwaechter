import AppKit
import Darwin
import Foundation
import SwiftUI
import Testing
@testable import Torwaechter

// MARK: - Wizard Configuration Matrix Tests (3 Target Modes x 3 Capture Presets)

@MainActor @Test func wizardApplyConfigurationAllTargetAndCaptureCombinations() {
    let certURL = URL(fileURLWithPath: "/tmp/torwaechter-test-session.pem")

    for target in WizardTargetMode.allCases {
        for preset in WizardCapturePreset.allCases {
            let model = Recorder()
            applyConfiguration(
                to: model,
                targetMode: target,
                capturePreset: preset,
                port: "8899"
            )

            #expect(model.selectedPreset == target.launchPreset)
            #expect(model.proxyMode == target.proxyMode)
            #expect(model.reverseUpstream == target.reverseUpstream)
            #expect(model.profile == preset.profile)
            #expect(model.redactionEnabled == preset.redactionEnabled)
            #expect(model.hosts == target.defaultHosts)
            #expect(model.certMode == target.certMode)
            #expect(model.tunnelWithoutUA == target.tunnelWithoutUA)
            #expect(model.appLabel == target.appLabel)
            #expect(model.port == "8899")

            let args = model.buildRecordArguments(certURL: target.proxyMode == .reverse ? nil : certURL)

            // Common base arguments
            #expect(args.prefix(6) == ["record", "--port", "8899", "--profile", preset.profile, "--live-progress"])

            // Redaction flag presence/absence
            if preset.redactionEnabled {
                #expect(args.contains("--redaction"))
            } else {
                #expect(!args.contains("--redaction"))
            }

            // Simulate active cert URL for scopedLaunchCommand check in forward mode
            model.rootURL = target.proxyMode == .reverse ? nil : certURL
            let launchCommand = model.scopedLaunchCommand

            switch target {
            case .claudeCodeAudit:
                #expect(args.contains("--inspect"))
                #expect(args.contains("api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com,statsig.anthropic.com,o1158394.ingest.sentry.io"))
                #expect(args.contains("--ca-out"))
                #expect(args.contains(certURL.path))
                #expect(!args.contains("--leaf-out"))
                #expect(!args.contains("--reverse-upstream"))
                #expect(!args.contains("--tunnel-without-user-agent"))
                #expect(launchCommand.contains("HTTP_PROXY=http://127.0.0.1:8899"))
                #expect(launchCommand.contains("HTTPS_PROXY=http://127.0.0.1:8899"))
                #expect(launchCommand.contains("NODE_EXTRA_CA_CERTS=\(certURL.path)"))
                #expect(launchCommand.contains("SSL_CERT_FILE=\(certURL.path)"))
                #expect(launchCommand.hasSuffix(" claude"))

            case .claudeCodeQuickAPI:
                #expect(args.contains("--reverse-upstream"))
                #expect(args.contains("https://api.anthropic.com"))
                #expect(!args.contains("--inspect"))
                #expect(!args.contains("--ca-out"))
                #expect(!args.contains("--leaf-out"))
                #expect(!args.contains("--tunnel-without-user-agent"))
                #expect(launchCommand == "ANTHROPIC_BASE_URL=http://127.0.0.1:8899 claude")

            case .claudeDesktop:
                #expect(args.contains("--inspect"))
                #expect(args.contains("api.anthropic.com,claude.ai,s-cdn.anthropic.com,a-cdn.anthropic.com"))
                #expect(args.contains("--leaf-out"))
                #expect(args.contains(certURL.path))
                #expect(!args.contains("--ca-out"))
                #expect(args.contains("--tunnel-without-user-agent"))
                #expect(args.contains("api.anthropic.com"))
                #expect(!args.contains("--reverse-upstream"))
                #expect(launchCommand.contains("--proxy-server=http://127.0.0.1:8899"))
                #expect(launchCommand.contains("/Applications/Claude.app/Contents/MacOS/Claude"))
                #expect(launchCommand.contains("NODE_EXTRA_CA_CERTS=\(certURL.path)"))
            }
        }
    }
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

    // Occupied port must report unavailable.
    #expect(!WizardPreflightChecker.isLoopbackPortAvailable(occupiedPort))

    // Next available port starting at the occupied port must skip to a free port within +50.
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

// MARK: - Offscreen AppKit Rendering in Light & Dark Mode

@MainActor @Test func wizardRendersInLightAndDarkModes() throws {
    _ = NSApplication.shared

    let screenshotDir = ProcessInfo.processInfo.environment["TORWAECHTER_WIZARD_SCREENSHOT_DIR"]

    let samplePreflight = WizardPreflightReport(
        claudeCLIPath: "/Users/developer/.local/bin/claude",
        claudeAppPath: "/Applications/Claude.app",
        isClaudeAppRunning: true,
        checkedPort: 8877,
        isPortAvailable: true,
        suggestedPort: 8877,
        isITermInstalled: true,
        isTerminalAppInstalled: true,
        hasEmbeddedNetworkExtension: false,
        checkedAt: Date()
    )

    let sampleRows = [
        Row(
            id: "wiz-row-1",
            session: "sess-wizard",
            time: 1_735_800_000_000,
            host: "api.anthropic.com",
            method: "POST",
            path: "/v1/messages",
            scheme: "https",
            coverage: "inspected",
            protocolName: "http/1.1",
            details: "{}",
            status: 200,
            duration: 420,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 4123),
            requestBytes: 1840,
            responseBytes: 6420
        ),
        Row(
            id: "wiz-row-2",
            session: "sess-wizard",
            time: 1_735_800_001_500,
            host: "statsig.anthropic.com",
            method: "POST",
            path: "/v1/rgstr",
            scheme: "https",
            coverage: "inspected",
            protocolName: "http/1.1",
            details: "{}",
            status: 202,
            duration: 95,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 4123),
            requestBytes: 640,
            responseBytes: 128
        )
    ]

    let modes: [(name: String, appearance: NSAppearance.Name, mode: AppearanceMode)] = [
        ("light", .aqua, .light),
        ("dark", .darkAqua, .dark)
    ]

    for (modeName, appearanceName, appearanceMode) in modes {
        // Step 1: Target & Mode
        do {
            let model = Recorder()
            model.appearance = appearanceMode
            let view = ClaudeCodeWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .target,
                initialTargetMode: .claudeCodeAudit,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                saveTo: screenshotDir.map { "\($0)/wizard-step1-\(modeName).png" }
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 2: Live Environment Preflight (with Electron advisory when Claude Desktop selected in dark screenshot check)
        do {
            let model = Recorder()
            model.appearance = appearanceMode
            let view = ClaudeCodeWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .preflight,
                initialTargetMode: .claudeCodeAudit,
                initialPreflightReport: samplePreflight,
                autoStartOnStep5: false
            )
            let savePath: String? = (modeName == "dark")
                ? screenshotDir.map { "\($0)/wizard-step2-dark.png" }
                : nil
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                saveTo: savePath
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 2 with Claude Desktop running advisory
        do {
            let model = Recorder()
            model.appearance = appearanceMode
            let view = ClaudeCodeWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .preflight,
                initialTargetMode: .claudeDesktop,
                initialPreflightReport: samplePreflight,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 4: Consent & Scope Review
        do {
            let model = Recorder()
            model.appearance = appearanceMode
            applyConfiguration(to: model, targetMode: .claudeCodeAudit, capturePreset: .privacyAudit)
            let view = ClaudeCodeWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .consent,
                initialTargetMode: .claudeCodeAudit,
                initialCapturePreset: .privacyAudit,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                saveTo: nil
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 5: Launch & Live Connection Check (Waiting state)
        do {
            let model = Recorder()
            model.appearance = appearanceMode
            applyConfiguration(to: model, targetMode: .claudeCodeAudit, capturePreset: .privacyAudit)
            model.running = true
            model.rootURL = URL(fileURLWithPath: "/Users/developer/Library/Application Support/Torwaechter/session-24h.pem")
            model.message = "Inspecting 6 hosts · 24h session cert ready"
            let view = ClaudeCodeWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .launch,
                initialTargetMode: .claudeCodeAudit,
                initialCapturePreset: .privacyAudit,
                initialPreflightReport: samplePreflight,
                initialBaselineRowCount: 0,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
                saveTo: screenshotDir.map { "\($0)/wizard-step5-\(modeName).png" }
            )
            #expect(size.width >= 740)
            #expect(size.height >= 580)
        }

        // Step 5: Launch & Live Connection Check (Receiving traffic state)
        do {
            let model = Recorder()
            model.appearance = appearanceMode
            applyConfiguration(to: model, targetMode: .claudeCodeAudit, capturePreset: .privacyAudit)
            model.running = true
            model.rootURL = URL(fileURLWithPath: "/Users/developer/Library/Application Support/Torwaechter/session-24h.pem")
            model.message = "Inspecting 6 hosts · 24h session cert ready"
            model.rows = sampleRows
            let view = ClaudeCodeWizardSheet(
                model: model,
                isPresented: .constant(true),
                initialStep: .launch,
                initialTargetMode: .claudeCodeAudit,
                initialCapturePreset: .privacyAudit,
                initialPreflightReport: samplePreflight,
                initialBaselineRowCount: 0,
                autoStartOnStep5: false
            )
            let size = try renderOffscreen(
                view: view,
                appearanceName: appearanceName,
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
    width: CGFloat = 780,
    height: CGFloat = 600,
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
