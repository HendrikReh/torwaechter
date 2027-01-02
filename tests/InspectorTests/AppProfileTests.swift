import Foundation
import Testing
@testable import Torwaechter

// MARK: - AppProfileStore Persistence & Neutral Default Tests

@Test func appProfileStoreEmptyDefaultAndRoundTripWith0600Permissions() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-profile-store-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let storeURL = tempDir.appending(path: "profiles.json")
    let store = AppProfileStore(fileURL: storeURL)

    // Fresh store must be empty — zero pre-seeded Claude profiles.
    #expect(store.load().isEmpty)
    #expect(!FileManager.default.fileExists(atPath: storeURL.path))

    let createdAt = Date(timeIntervalSince1970: 1_735_000_000)
    let lastUsedAt = Date(timeIntervalSince1970: 1_735_003_600)
    let cursorProfile = AppProfile(
        name: "Cursor IDE",
        targetKind: .macOSApp,
        targetPath: "/Applications/Cursor.app",
        appendElectronProxyFlag: true,
        proxyMode: .forward,
        reverseUpstream: "",
        hosts: "api2.cursor.sh,api.openai.com",
        certMode: .leaf,
        tunnelWithoutUA: "api2.cursor.sh",
        captureProfile: "audit",
        redactionEnabled: true,
        extraRedactions: "x-cursor-token",
        customInclude: "",
        port: "8891",
        createdAt: createdAt,
        lastUsedAt: lastUsedAt
    )

    let cliProfile = AppProfile(
        name: "Python Script",
        targetKind: .cliCommand,
        targetPath: "python3 agent.py --verbose",
        appendElectronProxyFlag: false,
        proxyMode: .forward,
        reverseUpstream: "",
        hosts: "",
        certMode: .ca,
        tunnelWithoutUA: "",
        captureProfile: "developer",
        redactionEnabled: false,
        extraRedactions: "",
        customInclude: "",
        port: "8877",
        createdAt: createdAt,
        lastUsedAt: nil
    )

    try store.save([cursorProfile, cliProfile])

    // Verify file exists with owner-only 0600 permissions inside a 0700 directory.
    let fileAttrs = try FileManager.default.attributesOfItem(atPath: storeURL.path)
    let filePerms = (fileAttrs[.posixPermissions] as? NSNumber)?.intValue
    #expect(filePerms == 0o600)

    let dirAttrs = try FileManager.default.attributesOfItem(atPath: tempDir.path)
    let dirPerms = (dirAttrs[.posixPermissions] as? NSNumber)?.intValue
    #expect(dirPerms == 0o700)

    let reloaded = store.load()
    #expect(reloaded == [cursorProfile, cliProfile])
    #expect(reloaded[0].hostList == ["api2.cursor.sh", "api.openai.com"])
    #expect(!reloaded[0].isSafeDiscoveryMode)
    #expect(reloaded[1].hostList.isEmpty)
    #expect(reloaded[1].isSafeDiscoveryMode)
}

// MARK: - Starter Templates Tests

@Test func starterTemplatesBuildExpectedProfilesWithoutAutoSaving() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-templates-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let storeURL = tempDir.appending(path: "profiles.json")
    let store = AppProfileStore(fileURL: storeURL)

    #expect(StarterTemplate.allCases.count == 3)

    let audit = StarterTemplate.claudeCodeAudit.makeProfile(port: "8881")
    #expect(audit.targetKind == .cliCommand)
    #expect(audit.targetPath == "claude")
    #expect(!audit.appendElectronProxyFlag)
    #expect(audit.proxyMode == .forward)
    #expect(audit.certMode == .ca)
    #expect(audit.captureProfile == "audit")
    #expect(audit.redactionEnabled == true)
    #expect(audit.port == "8881")
    #expect(audit.hostList == [
        "api.anthropic.com",
        "claude.ai",
        "s-cdn.anthropic.com",
        "a-cdn.anthropic.com",
        "statsig.anthropic.com",
        "o1158394.ingest.sentry.io"
    ])
    #expect(!audit.isSafeDiscoveryMode)
    #expect(StarterTemplate.claudeCodeAudit.tags.contains("Session CA"))
    #expect(!StarterTemplate.claudeCodeAudit.subtitle.isEmpty)

    let quickAPI = StarterTemplate.claudeCodeQuickAPI.makeProfile(port: "8882")
    #expect(quickAPI.targetKind == .cliCommand)
    #expect(quickAPI.targetPath == "claude")
    #expect(!quickAPI.appendElectronProxyFlag)
    #expect(quickAPI.proxyMode == .reverse)
    #expect(quickAPI.reverseUpstream == "https://api.anthropic.com")
    #expect(quickAPI.hosts.isEmpty)
    #expect(quickAPI.certMode == .ca)
    #expect(quickAPI.captureProfile == "audit")
    #expect(quickAPI.redactionEnabled == true)
    #expect(quickAPI.port == "8882")
    #expect(!quickAPI.isSafeDiscoveryMode)
    #expect(quickAPI.scopedLaunchCommand(certPath: "/tmp/ignored.pem") == "ANTHROPIC_BASE_URL=http://127.0.0.1:8882 claude")

    let desktop = StarterTemplate.claudeDesktop.makeProfile(port: "8883")
    #expect(desktop.targetKind == .macOSApp)
    #expect(desktop.targetPath == "/Applications/Claude.app")
    #expect(desktop.appendElectronProxyFlag == true)
    #expect(desktop.proxyMode == .forward)
    #expect(desktop.certMode == .leaf)
    #expect(desktop.tunnelWithoutUA == "api.anthropic.com")
    #expect(desktop.captureProfile == "audit")
    #expect(desktop.redactionEnabled == true)
    #expect(desktop.port == "8883")
    #expect(desktop.hostList == [
        "api.anthropic.com",
        "claude.ai",
        "s-cdn.anthropic.com",
        "a-cdn.anthropic.com"
    ])
    let desktopCmd = desktop.scopedLaunchCommand(certPath: "/tmp/leaf.pem")
    #expect(desktopCmd.contains("HTTP_PROXY=http://127.0.0.1:8883"))
    #expect(desktopCmd.contains("HTTPS_PROXY=http://127.0.0.1:8883"))
    #expect(desktopCmd.contains("NODE_EXTRA_CA_CERTS=/tmp/leaf.pem"))
    #expect(desktopCmd.contains("SSL_CERT_FILE=/tmp/leaf.pem"))
    #expect(desktopCmd.contains("/Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:8883"))

    // Calling makeProfile() on starter templates must never auto-save to disk.
    #expect(!FileManager.default.fileExists(atPath: storeURL.path))
    #expect(store.load().isEmpty)
}

// MARK: - Universal Read-Only Preflight Target Inspection Tests

@Test func inspectTargetDetectsElectronNativeCLIMissingAndGenericProxy() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-inspect-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    // 1. Synthetic Electron .app bundle with Electron Framework.framework
    let electronApp = tempDir.appending(path: "SyntheticElectron.app")
    let electronFramework = electronApp.appending(path: "Contents/Frameworks/Electron Framework.framework")
    try FileManager.default.createDirectory(at: electronFramework, withIntermediateDirectories: true)
    let electronInfoPlist = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0"><dict>
      <key>CFBundleIdentifier</key><string>com.example.synthetic.electron</string>
      <key>CFBundleDisplayName</key><string>Synthetic Electron</string>
    </dict></plist>
    """
    try electronInfoPlist.write(
        to: electronApp.appending(path: "Contents/Info.plist"),
        atomically: true,
        encoding: .utf8
    )

    let electronResult = WizardPreflightChecker.inspectTarget(
        kind: .macOSApp,
        pathOrCommand: electronApp.path
    )
    #expect(electronResult.runtimeKind == .electron)
    #expect(electronResult.exists == true)
    #expect(electronResult.resolvedPath == electronApp.standardizedFileURL.path)
    #expect(electronResult.bundleIdentifier == "com.example.synthetic.electron")
    #expect(electronResult.displayName == "Synthetic Electron")
    #expect(electronResult.isCurrentlyRunning == false)
    #expect(electronResult.suggestedElectronProxyFlag == true)
    #expect(electronResult.suggestedCertMode == .leaf)

    // 2. Synthetic native macOS .app bundle (no Electron/Chromium frameworks)
    let nativeApp = tempDir.appending(path: "SyntheticNative.app")
    try FileManager.default.createDirectory(
        at: nativeApp.appending(path: "Contents/MacOS"),
        withIntermediateDirectories: true
    )
    let nativeInfoPlist = """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0"><dict>
      <key>CFBundleIdentifier</key><string>com.example.synthetic.native</string>
      <key>CFBundleName</key><string>Synthetic Native</string>
    </dict></plist>
    """
    try nativeInfoPlist.write(
        to: nativeApp.appending(path: "Contents/Info.plist"),
        atomically: true,
        encoding: .utf8
    )

    let nativeResult = WizardPreflightChecker.inspectTarget(
        kind: .macOSApp,
        pathOrCommand: nativeApp.path
    )
    #expect(nativeResult.runtimeKind == .nativeApp)
    #expect(nativeResult.exists == true)
    #expect(nativeResult.resolvedPath == nativeApp.standardizedFileURL.path)
    #expect(nativeResult.bundleIdentifier == "com.example.synthetic.native")
    #expect(nativeResult.displayName == "Synthetic Native")
    #expect(nativeResult.isCurrentlyRunning == false)
    #expect(nativeResult.suggestedElectronProxyFlag == false)
    #expect(nativeResult.suggestedCertMode == .ca)

    // 3. Synthetic CLI executable found in searchPaths (with arguments preserved)
    let fakeBinDir = tempDir.appending(path: "bin")
    try FileManager.default.createDirectory(at: fakeBinDir, withIntermediateDirectories: true)
    let fakeCLI = fakeBinDir.appending(path: "my-agent-cli")
    try "#!/bin/sh\necho ok\n".write(to: fakeCLI, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fakeCLI.path)

    let cliResult = WizardPreflightChecker.inspectTarget(
        kind: .cliCommand,
        pathOrCommand: "my-agent-cli --model fast",
        searchPaths: [fakeBinDir.path]
    )
    #expect(cliResult.runtimeKind == .cli)
    #expect(cliResult.exists == true)
    #expect(cliResult.resolvedPath == fakeCLI.standardizedFileURL.path)
    #expect(cliResult.displayName == "my-agent-cli")
    #expect(cliResult.suggestedElectronProxyFlag == false)
    #expect(cliResult.suggestedCertMode == .ca)

    // 4. Missing CLI executable
    let missingCLI = WizardPreflightChecker.inspectTarget(
        kind: .cliCommand,
        pathOrCommand: "definitely-not-installed-binary-xyz",
        searchPaths: [fakeBinDir.path]
    )
    #expect(missingCLI.runtimeKind == .cli)
    #expect(missingCLI.exists == false)
    #expect(missingCLI.resolvedPath == nil)
    #expect(missingCLI.suggestedElectronProxyFlag == false)
    #expect(missingCLI.suggestedCertMode == .ca)

    // 5. Generic proxy
    let genericResult = WizardPreflightChecker.inspectTarget(
        kind: .genericProxy,
        pathOrCommand: ""
    )
    #expect(genericResult.runtimeKind == .genericProxy)
    #expect(genericResult.exists == true)
    #expect(genericResult.resolvedPath == nil)
    #expect(genericResult.suggestedElectronProxyFlag == false)
    #expect(genericResult.suggestedCertMode == .ca)
}

// MARK: - Recorder Profile CRUD & Scoped Launch Command Tests

@MainActor @Test func recorderProfileCRUDAddHostAndCustomElectronLaunchCommand() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-recorder-profiles-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let store = AppProfileStore(fileURL: tempDir.appending(path: "profiles.json"))
    let model = Recorder(profileStore: store)

    // Fresh Recorder starts neutral: no pre-seeded profiles, no active profile, custom preset.
    #expect(model.savedProfiles.isEmpty)
    #expect(model.activeProfileID == nil)
    #expect(model.activeProfile == nil)
    #expect(model.selectedPreset == .custom)
    #expect(model.targetKind == .genericProxy)
    #expect(model.appendElectronProxyFlag == false)

    // Create & save a custom Electron app profile (Cursor.app) in Safe Discovery Mode initially.
    let cursor = AppProfile(
        name: "Cursor",
        targetKind: .macOSApp,
        targetPath: "/Applications/Cursor.app",
        appendElectronProxyFlag: true,
        proxyMode: .forward,
        reverseUpstream: "",
        hosts: "",
        certMode: .leaf,
        tunnelWithoutUA: "",
        captureProfile: "audit",
        redactionEnabled: true,
        extraRedactions: "x-api-key",
        customInclude: "",
        port: "8901"
    )
    let saved = model.saveAppProfile(cursor)
    #expect(saved.id == cursor.id)
    #expect(model.savedProfiles.count == 1)
    #expect(model.activeProfileID == cursor.id)
    #expect(model.activeProfile == cursor)

    // Apply profile and verify all Recorder settings sync.
    model.applyAppProfile(saved)
    #expect(model.appLabel == "Cursor")
    #expect(model.targetKind == .macOSApp)
    #expect(model.customTargetPath == "/Applications/Cursor.app")
    #expect(model.appendElectronProxyFlag == true)
    #expect(model.certMode == .leaf)
    #expect(model.port == "8901")
    #expect(model.redactionEnabled == true)
    #expect(model.redactions == "x-api-key")
    #expect(model.hosts.isEmpty)

    // Safe Discovery Mode (empty hosts) omits cert env vars even if rootURL is set,
    // while still passing --proxy-server for any Electron .app!
    model.rootURL = URL(fileURLWithPath: "/tmp/cursor-leaf.pem")
    let discoveryCmd = model.scopedLaunchCommand
    #expect(discoveryCmd.contains("HTTP_PROXY=http://127.0.0.1:8901"))
    #expect(discoveryCmd.contains("HTTPS_PROXY=http://127.0.0.1:8901"))
    #expect(!discoveryCmd.contains("NODE_EXTRA_CA_CERTS="))
    #expect(discoveryCmd.contains("/Applications/Cursor.app/Contents/MacOS/Cursor --proxy-server=http://127.0.0.1:8901"))

    // addHost strips :port, deduplicates case-insensitively, persists, and updates active model.hosts.
    let updated1 = model.addHost("api2.cursor.sh:443", toProfileID: cursor.id)
    #expect(updated1?.hostList == ["api2.cursor.sh"])
    #expect(model.hosts == "api2.cursor.sh")

    let updated2 = model.addHost("API2.CURSOR.SH:8443", toProfileID: cursor.id)
    #expect(updated2?.hostList == ["api2.cursor.sh"])

    let updated3 = model.addHost(" https://telemetry.cursor.sh:443/v1 ", toProfileID: cursor.id)
    #expect(updated3?.hostList == ["api2.cursor.sh", "telemetry.cursor.sh"])
    #expect(model.hosts == "api2.cursor.sh,telemetry.cursor.sh")

    // Now that hosts are non-empty, scopedLaunchCommand includes cert env vars + Electron --proxy-server.
    let inspectCmd = model.scopedLaunchCommand
    #expect(inspectCmd.contains("NODE_EXTRA_CA_CERTS=/tmp/cursor-leaf.pem"))
    #expect(inspectCmd.contains("SSL_CERT_FILE=/tmp/cursor-leaf.pem"))
    #expect(inspectCmd.contains("/Applications/Cursor.app/Contents/MacOS/Cursor --proxy-server=http://127.0.0.1:8901"))

    // currentSettingsAsProfile captures current state cleanly.
    let snapshot = model.currentSettingsAsProfile(id: cursor.id, name: "Cursor Updated")
    #expect(snapshot.id == cursor.id)
    #expect(snapshot.name == "Cursor Updated")
    #expect(snapshot.hosts == "api2.cursor.sh,telemetry.cursor.sh")
    #expect(snapshot.appendElectronProxyFlag == true)

    // markProfileUsed stamps lastUsedAt and persists.
    model.markProfileUsed(id: cursor.id)
    #expect(model.activeProfile?.lastUsedAt != nil)

    // duplicateAppProfile creates "<name> Copy" with a distinct UUID and persists.
    let duplicate = model.duplicateAppProfile(id: cursor.id)
    #expect(duplicate != nil)
    #expect(duplicate?.id != cursor.id)
    #expect(duplicate?.name == "Cursor Copy")
    #expect(duplicate?.hosts == "api2.cursor.sh,telemetry.cursor.sh")
    #expect(model.savedProfiles.count == 2)

    // Verify persistence by constructing a second Recorder pointed at the same store.
    let reloadedModel = Recorder(profileStore: store)
    #expect(reloadedModel.savedProfiles.count == 2)
    #expect(reloadedModel.savedProfiles.contains { $0.id == cursor.id && $0.hosts == "api2.cursor.sh,telemetry.cursor.sh" })
    #expect(reloadedModel.savedProfiles.contains { $0.name == "Cursor Copy" })

    // deleteAppProfile removes profile, clears activeProfileID when active, and persists.
    model.deleteAppProfile(id: cursor.id)
    #expect(model.activeProfileID == nil)
    #expect(model.savedProfiles.count == 1)
    #expect(store.load().count == 1)
}

@Test func appProfileScopedLaunchCommandHandlesCLIArgsSpacedPathsAndGenericProxy() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-cli-space-\(UUID().uuidString)")
    let spacedDir = tempDir.appending(path: "My Tools")
    try FileManager.default.createDirectory(at: spacedDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let spacedCLI = spacedDir.appending(path: "custom-agent")
    try "#!/bin/sh\necho hi\n".write(to: spacedCLI, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: spacedCLI.path)

    // Existing CLI binary with spaces in path is shell-quoted cleanly.
    let spacedProfile = AppProfile(
        name: "Spaced CLI",
        targetKind: .cliCommand,
        targetPath: spacedCLI.path,
        proxyMode: .forward,
        hosts: "api.example.com",
        port: "8895"
    )
    let spacedCmd = spacedProfile.scopedLaunchCommand(certPath: "/tmp/ca.pem")
    #expect(spacedCmd.contains("'\(spacedCLI.path)'"))
    #expect(spacedCmd.contains("NODE_EXTRA_CA_CERTS=/tmp/ca.pem"))

    // CLI command with arguments preserves arguments verbatim.
    let argsProfile = AppProfile(
        name: "Python Agent",
        targetKind: .cliCommand,
        targetPath: "python3 agent.py --model sonnet",
        proxyMode: .forward,
        hosts: "",
        port: "8896"
    )
    let argsCmd = argsProfile.scopedLaunchCommand(certPath: "/tmp/unused.pem")
    #expect(argsCmd == "HTTP_PROXY=http://127.0.0.1:8896 HTTPS_PROXY=http://127.0.0.1:8896 python3 agent.py --model sonnet")

    // Generic proxy uses placeholder target.
    let genericProfile = AppProfile(
        name: "Local Proxy",
        targetKind: .genericProxy,
        targetPath: "",
        proxyMode: .forward,
        hosts: "",
        port: "8897"
    )
    #expect(genericProfile.isSafeDiscoveryMode)
    #expect(genericProfile.scopedLaunchCommand(certPath: nil) == "HTTP_PROXY=http://127.0.0.1:8897 HTTPS_PROXY=http://127.0.0.1:8897 <your-cli-or-app-command>")

    // Round-trip Date() directly without precision loss.
    let store = AppProfileStore(fileURL: tempDir.appending(path: "profiles.json"))
    try store.save([spacedProfile, argsProfile, genericProfile])
    #expect(store.load() == [spacedProfile, argsProfile, genericProfile])
}

@Test func inspectTargetDetectsHelperAppAndSpacedCLI() throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appending(path: "torwaechter-helper-inspect-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    // Electron/Chromium app detected via Contents/Helpers/*Helper*.app
    let cefApp = tempDir.appending(path: "ChromiumStyle.app")
    let helperApp = cefApp.appending(path: "Contents/Helpers/ChromiumStyle Helper.app")
    try FileManager.default.createDirectory(at: helperApp, withIntermediateDirectories: true)

    let result = WizardPreflightChecker.inspectTarget(kind: .macOSApp, pathOrCommand: cefApp.path)
    #expect(result.runtimeKind == .electron)
    #expect(result.exists == true)
    #expect(result.suggestedElectronProxyFlag == true)
    #expect(result.suggestedCertMode == .leaf)

    // Quoted CLI executable with spaces + arguments
    let spacedDir = tempDir.appending(path: "My Bin")
    try FileManager.default.createDirectory(at: spacedDir, withIntermediateDirectories: true)
    let cli = spacedDir.appending(path: "tool")
    try "#!/bin/sh\necho ok\n".write(to: cli, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: cli.path)

    let cliResult = WizardPreflightChecker.inspectTarget(
        kind: .cliCommand,
        pathOrCommand: "'\(cli.path)' --status"
    )
    #expect(cliResult.runtimeKind == .cli)
    #expect(cliResult.exists == true)
    #expect(cliResult.resolvedPath == cli.standardizedFileURL.path)
}
