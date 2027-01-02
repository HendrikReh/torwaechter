import AppKit
import Foundation
import SwiftUI
import Testing
@testable import Torwaechter

// MARK: - Helper for Offscreen AppKit Rendering (True Light & Dark Appearances)

@MainActor private func renderThemeOffscreen<V: View>(
    _ view: V,
    size: CGSize,
    colorScheme: ColorScheme,
    snapshotFilename: String? = nil
) -> NSBitmapImageRep? {
    _ = NSApplication.shared
    let appearanceName: NSAppearance.Name = (colorScheme == .dark) ? .darkAqua : .aqua
    let appearance = NSAppearance(named: appearanceName)

    let host = NSHostingView(rootView: view.preferredColorScheme(colorScheme))
    host.appearance = appearance
    host.frame = NSRect(origin: .zero, size: size)

    let window = NSWindow(
        contentRect: NSRect(origin: .zero, size: size),
        styleMask: [.titled, .closable, .resizable],
        backing: .buffered,
        defer: false
    )
    window.appearance = appearance
    window.contentView = host
    host.layoutSubtreeIfNeeded()
    window.displayIfNeeded()

    guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else {
        return nil
    }
    if let appearance {
        appearance.performAsCurrentDrawingAppearance {
            host.cacheDisplay(in: host.bounds, to: rep)
        }
    } else {
        host.cacheDisplay(in: host.bounds, to: rep)
    }

    if let snapshotFilename,
       let dir = ProcessInfo.processInfo.environment["TORWAECHTER_THEME_SNAPSHOT_DIR"],
       !dir.isEmpty,
       let pngData = rep.representation(using: .png, properties: [:]) {
        let outURL = URL(fileURLWithPath: dir).appending(path: snapshotFilename)
        try? pngData.write(to: outURL)
    }
    return rep
}

// MARK: - ANSI SGR Color Parser Tests

@Test func ansiRendererParses16Color256ColorRGBAndAttributes() throws {
    let sample = [
        "\u{001B}[1;32mOK\u{001B}[0m ",
        "\u{001B}[93mBRIGHT\u{001B}[39m ",
        "\u{001B}[3;4;38;5;208mORANGE256\u{001B}[23;24;0m ",
        "\u{001B}[38;2;255;100;180;48;2;20;30;45mTRUECOLOR\u{001B}[0m ",
        "\u{001B}[2mDIMMED\u{001B}[22m",
        "\u{001B}]0;Window Title\u{0007}\u{001B}[2K\r\n"
    ].joined()

    let expectedPlain = ScopedTerminalSession.stripANSI(sample)
    #expect(expectedPlain == "OK BRIGHT ORANGE256 TRUECOLOR DIMMED\n")

    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let rendered = ANSIRenderer.render(sample, scheme: scheme, highlightSemantics: false)
        #expect(String(rendered.characters) == expectedPlain)
        #expect(rendered.runs.count >= 6)

        // Verify TRUECOLOR run got both foreground & background colors
        let truecolorRange = try #require(rendered.range(of: "TRUECOLOR"))
        let run = rendered[truecolorRange]
        #expect(run.foregroundColor != nil)
        #expect(run.backgroundColor != nil)

        // Verify ORANGE256 run has underline
        let orangeRange = try #require(rendered.range(of: "ORANGE256"))
        #expect(rendered[orangeRange].underlineStyle == .single)
    }

    // Verify Light & Dark calibrated ANSI colors differ for yellow & cyan legibility
    let lightYellow = TorwaechterTheme.ansi16Color(index: 3, scheme: .light)
    let darkYellow = TorwaechterTheme.ansi16Color(index: 3, scheme: .dark)
    #expect(lightYellow != darkYellow)

    let lightCyan = TorwaechterTheme.ansi16Color(index: 6, scheme: .light)
    let darkCyan = TorwaechterTheme.ansi16Color(index: 6, scheme: .dark)
    #expect(lightCyan != darkCyan)
}

@Test func ansiRendererHighlightsSemanticsAndSearchMatches() {
    let raw = """
    $ HTTP_PROXY=http://127.0.0.1:8877 ANTHROPIC_BASE_URL=http://127.0.0.1:8877 claude
    INFO Connected to https://api.anthropic.com/v1/messages
    WARN Retrying after 429 rate limit
    ERROR Upstream TLS handshake failed
    DEBUG trace-id=abc-123
    [Process exited with status 0]
    """

    let rendered = ANSIRenderer.render(raw, scheme: .dark, highlightSemantics: true, searchQuery: "127.0.0.1:8877")
    #expect(String(rendered.characters) == raw)
    #expect(rendered.runs.count > 10)

    let palette = SyntaxPalette.forScheme(.dark)
    if let errRange = rendered.range(of: "ERROR") {
        #expect(rendered[errRange].foregroundColor == palette.logError)
    }
    if let warnRange = rendered.range(of: "WARN") {
        #expect(rendered[warnRange].foregroundColor == palette.logWarn)
    }
    if let infoRange = rendered.range(of: "INFO") {
        #expect(rendered[infoRange].foregroundColor == palette.logInfo)
    }
    if let urlRange = rendered.range(of: "https://api.anthropic.com/v1/messages") {
        #expect(rendered[urlRange].foregroundColor == palette.logURL)
        #expect(rendered[urlRange].underlineStyle == .single)
    }
    if let matchRange = rendered.range(of: "127.0.0.1:8877") {
        #expect(rendered[matchRange].backgroundColor == palette.searchMatchBg)
    }
    #expect(ANSIRenderer.matchCount(in: raw, query: "127.0.0.1:8877") == 2)
}

// MARK: - JSON, SSE & Filter Query Syntax Highlighter Tests

@Test func jsonSyntaxHighlighterTokenizesPrimitivesSentinelsSSEAndSearch() {
    let json = """
    {
      "model": "claude-sonnet-4",
      "max_tokens": 4096,
      "stream": true,
      "metadata": null,
      "api_key": "[redacted]",
      "prompt_text": "[withheld]"
    }
    """

    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let palette = SyntaxPalette.forScheme(scheme)
        let full = JSONSyntaxHighlighter.highlight(json, scheme: scheme, searchQuery: "claude")
        #expect(String(full.characters) == json)

        let lines = JSONSyntaxHighlighter.highlightLines(json, scheme: scheme, searchQuery: "claude")
        #expect(lines.count == 8)
        #expect(lines[0].number == 1)
        #expect(lines[1].number == 2)
        #expect(lines[1].rawText.contains("\"model\""))

        // Key vs string value styling
        if let keyRange = full.range(of: "\"model\"") {
            #expect(full[keyRange].foregroundColor == palette.key)
        }
        if let numRange = full.range(of: "4096") {
            #expect(full[numRange].foregroundColor == palette.number)
        }
        if let boolRange = full.range(of: "true") {
            #expect(full[boolRange].foregroundColor == palette.boolean)
        }
        if let nullRange = full.range(of: "null") {
            #expect(full[nullRange].foregroundColor == palette.null)
        }
        // Distinct sentinel styling
        if let redactedRange = full.range(of: "\"[redacted]\"") {
            #expect(full[redactedRange].foregroundColor == palette.redactedFg)
            #expect(full[redactedRange].backgroundColor == palette.redactedBg)
        }
        if let withheldRange = full.range(of: "\"[withheld]\"") {
            #expect(full[withheldRange].foregroundColor == palette.withheldFg)
            #expect(full[withheldRange].backgroundColor == palette.withheldBg)
        }
        // Case-insensitive search match highlighting
        if let searchRange = full.range(of: "claude") {
            #expect(full[searchRange].backgroundColor == palette.searchMatchBg)
        }
    }

    // SSE lines
    let sse = """
    event: content_block_delta
    data: {"type":"text_delta","text":"Hello","secret":"[redacted]"}
    data: [DONE]
    """
    let sseLines = JSONSyntaxHighlighter.highlightLines(sse, scheme: .dark)
    #expect(sseLines.count == 3)
    #expect(String(sseLines[0].attributed.characters) == "event: content_block_delta")
    #expect(String(sseLines[1].attributed.characters).contains("\"text_delta\""))
    #expect(sseLines[1].attributed.runs.count > 5)

    // Filter query highlighter preserves text & styles tokens
    let query = #"app == "Claude Code" and response.status >= 400 and duration > 250ms"#
    let highlighted = JSONSyntaxHighlighter.highlightFilterQuery(query, scheme: .dark)
    #expect(String(highlighted.characters) == query)
    #expect(highlighted.runs.count > 8)
    #expect(String(highlightFilterQuery(query, scheme: .light).characters) == query)
}

// MARK: - TrafficLogFilter & TrafficLogFormatter Tests

@Test func trafficLogFilterAndFormatterMatchAllCategoriesAndFailures() {
    let apiRow = Row(
        id: "r-api",
        session: "s1",
        time: 1_735_640_010_250,
        host: "api.anthropic.com",
        method: "POST",
        path: "/v1/messages",
        coverage: "inspected",
        details: "{}",
        status: 200,
        duration: 812,
        requestBytes: 18_400,
        responseBytes: 94_200,
        findings: [
            Finding(inference: "Anthropic Messages API", category: "api", confidence: "route-only", missingFields: nil, additionalFields: nil, evidence: nil)
        ]
    )

    let telemetryRow = Row(
        id: "r-tel",
        session: "s1",
        time: 1_735_640_011_120,
        host: "claude.ai",
        method: "POST",
        path: "/api/event_logging/batch",
        coverage: "inspected",
        details: "{}",
        status: 204,
        duration: 94,
        requestBytes: 2_400,
        responseBytes: 0,
        findings: [
            Finding(inference: "Event analytics batch", category: "telemetry", confidence: "high", missingFields: nil, additionalFields: nil, evidence: nil)
        ]
    )

    let httpErrorRow = Row(
        id: "r-429",
        session: "s1",
        time: 1_735_640_012_400,
        host: "api.anthropic.com",
        method: "POST",
        path: "/v1/messages",
        coverage: "inspected",
        details: "{}",
        status: 429,
        duration: 215,
        requestBytes: 9_100,
        responseBytes: 380
    )

    let tlsFailRow = Row(
        id: "r-tls",
        session: "s1",
        time: 1_735_640_013_050,
        host: "pinned.example.com",
        method: "CONNECT",
        path: "",
        coverage: "tls-handshake-failed",
        details: "{}",
        status: 0,
        duration: 48,
        tlsFailure: "peer-closed"
    )

    let tunnelResetRow = Row(
        id: "r-tun",
        session: "s1",
        time: 1_735_640_014_880,
        host: "github.com:443",
        method: "CONNECT",
        path: "",
        coverage: "tunnel-reset",
        details: "{}",
        status: 0,
        duration: 420,
        tunnelFailure: TunnelFailure(side: "origin", operation: "read", kind: "reset")
    )

    let allRows = [apiRow, telemetryRow, httpErrorRow, tlsFailRow, tunnelResetRow]
    #expect(allRows.filter { TrafficLogFilter.all.matches($0) }.count == 5)
    #expect(allRows.filter { TrafficLogFilter.findings.matches($0) }.map(\.id) == ["r-api", "r-tel"])
    #expect(allRows.filter { TrafficLogFilter.errors.matches($0) }.map(\.id) == ["r-429", "r-tls", "r-tun"])
    #expect(allRows.filter { TrafficLogFilter.api.matches($0) }.map(\.id) == ["r-api", "r-429"])
    #expect(allRows.filter { TrafficLogFilter.telemetry.matches($0) }.map(\.id) == ["r-tel"])

    let formattedAPI = TrafficLogFormatter.format(apiRow, scheme: .dark)
    let plainAPI = String(formattedAPI.characters)
    #expect(plainAPI == TrafficLogFormatter.plainText(apiRow))
    #expect(plainAPI.contains("POST"))
    #expect(plainAPI.contains("200"))
    #expect(plainAPI.contains("api.anthropic.com/v1/messages"))
    #expect(plainAPI.contains("812ms"))
    #expect(plainAPI.contains("[api]"))

    let plainTLS = TrafficLogFormatter.plainText(tlsFailRow)
    #expect(plainTLS.contains("TLS"))
    #expect(plainTLS.contains("[TLS: peer-closed]"))

    let plainReset = TrafficLogFormatter.plainText(tunnelResetRow)
    #expect(plainReset.contains("ERR"))
    #expect(plainReset.contains("[reset: origin]"))
}

// MARK: - PTY Raw ANSI Retention Test

@MainActor @Test func scopedTerminalPreservesRawANSIWhileStrippingPlainOutput() async {
    let term = ScopedTerminalSession()
    term.run(command: #"/usr/bin/printf '\033[1;32mANSI_OK\033[0m \033[38;2;90;180;255mRGB_OK\033[0m\n'"#)
    let deadline = Date().addingTimeInterval(25)
    var attempts = 0
    while term.isRunning && (attempts < 20 || Date() < deadline) {
        attempts += 1
        try? await Task.sleep(for: .milliseconds(50))
    }
    #expect(!term.isRunning)
    #expect(term.exitCode == 0)
    #expect(term.output.contains("ANSI_OK RGB_OK"))
    #expect(!term.output.contains("\u{001B}["))
    #expect(term.rawOutput.contains("\u{001B}[1;32mANSI_OK"))
    #expect(term.rawOutput.contains("\u{001B}[38;2;90;180;255mRGB_OK"))
}

// MARK: - Offscreen AppKit Rendering Tests (Light & Dark Modes + Visual Screenshots)

private struct JSONSyntaxPreviewCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let json: String
    let searchQuery: String

    var body: some View {
        let palette = SyntaxPalette.forScheme(colorScheme)
        let lines = JSONSyntaxHighlighter.highlightLines(json, scheme: colorScheme, searchQuery: searchQuery)

        VStack(alignment: .leading, spacing: 12) {
            ProCard {
                VStack(alignment: .leading, spacing: 10) {
                    ProSectionHeader(
                        title: "Inspected Payload · Syntax Preview",
                        systemImage: "curlybraces",
                        badge: "JSON · \(lines.count) lines",
                        tint: TorwaechterTheme.categoryColor("api", scheme: colorScheme)
                    )

                    HStack(spacing: 8) {
                        ProMethodPill(method: "POST")
                        ProStatusBadge(status: 200, tier: .inspected)
                        ProLatencyBadge(ms: 142)
                        ProSentinelPill(.redacted)
                        ProSentinelPill(.withheld)
                        Spacer()
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(lines) { line in
                            HStack(alignment: .top, spacing: 10) {
                                Text("\(line.number)")
                                    .font(.system(size: 11, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(palette.lineNumber)
                                    .frame(width: 24, alignment: .trailing)
                                Text(line.attributed)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                    }
                    .padding(10)
                    .background(
                        TorwaechterTheme.consoleBackground(for: colorScheme),
                        in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(TorwaechterTheme.hairline(for: colorScheme), lineWidth: 1)
                    )
                }
            }
        }
        .padding(16)
        .background(TorwaechterTheme.canvasBackground(for: colorScheme))
    }
}

@MainActor @Test func offscreenRenderConsoleDrawerAndSyntaxPreviewLightAndDark() {
    let model = Recorder()
    model.running = true
    model.port = "8877"

    let rows: [Row] = [
        Row(
            id: "log-1",
            session: "sess-demo",
            time: 1_735_640_005_120,
            host: "statsig.anthropic.com",
            method: "POST",
            path: "/v1/initialize",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/2",
            details: "{}",
            status: 200,
            duration: 68,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 1_420,
            responseBytes: 8_940,
            findings: [
                Finding(inference: "Feature flag initialization", category: "configuration", confidence: "medium", missingFields: nil, additionalFields: nil, evidence: nil)
            ]
        ),
        Row(
            id: "log-2",
            session: "sess-demo",
            time: 1_735_640_006_340,
            host: "s-cdn.anthropic.com",
            method: "GET",
            path: "/images/612820.gif?ua=Mozilla&u=[redacted]&sw=1728",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/1.1",
            details: "{}",
            status: 200,
            duration: 54,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 3_180,
            responseBytes: 842,
            findings: [
                Finding(inference: "Browser/device fingerprinting beacon", category: "fingerprinting", confidence: "high", missingFields: nil, additionalFields: nil, evidence: nil)
            ]
        ),
        Row(
            id: "log-3",
            session: "sess-demo",
            time: 1_735_640_008_910,
            host: "api.anthropic.com",
            method: "POST",
            path: "/v1/messages",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/2",
            details: "{}",
            status: 200,
            duration: 812,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 18_400,
            responseBytes: 94_200,
            findings: [
                Finding(inference: "Anthropic Messages API", category: "api", confidence: "route-only", missingFields: nil, additionalFields: nil, evidence: nil)
            ]
        ),
        Row(
            id: "log-4",
            session: "sess-demo",
            time: 1_735_640_010_045,
            host: "claude.ai",
            method: "POST",
            path: "/api/event_logging/batch",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/2",
            details: "{}",
            status: 204,
            duration: 112,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 2_860,
            responseBytes: 0,
            findings: [
                Finding(inference: "Usage telemetry batch", category: "telemetry", confidence: "high", missingFields: nil, additionalFields: nil, evidence: nil)
            ]
        ),
        Row(
            id: "log-5",
            session: "sess-demo",
            time: 1_735_640_011_480,
            host: "api.anthropic.com",
            method: "PUT",
            path: "/v1/sessions/active",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/2",
            details: "{}",
            status: 304,
            duration: 188,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 512,
            responseBytes: 128
        ),
        Row(
            id: "log-6",
            session: "sess-demo",
            time: 1_735_640_012_915,
            host: "o1158394.ingest.sentry.io",
            method: "POST",
            path: "/api/4508/envelope/",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/2",
            details: "{}",
            status: 429,
            duration: 318,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 6_400,
            responseBytes: 420,
            findings: [
                Finding(inference: "Sentry crash/error envelope", category: "error-reporting", confidence: "high", missingFields: nil, additionalFields: nil, evidence: nil)
            ]
        ),
        Row(
            id: "log-7",
            session: "sess-demo",
            time: 1_735_640_014_205,
            host: "github.com:443",
            method: "CONNECT",
            path: "",
            scheme: "",
            coverage: "tunnel-reset",
            protocolName: "CONNECT",
            details: "{}",
            status: 0,
            duration: 540,
            client: ClientInfo(app: "Claude Code", process: "git", pid: 48255),
            requestBytes: 4_200,
            responseBytes: 11_800,
            tunnelFailure: TunnelFailure(side: "origin", operation: "read", kind: "reset")
        ),
        Row(
            id: "log-8",
            session: "sess-demo",
            time: 1_735_640_015_770,
            host: "pinned.update.example.com",
            method: "DELETE",
            path: "/v2/cache/stale",
            scheme: "https",
            coverage: "tls-handshake-failed",
            protocolName: "TLS",
            details: "{}",
            status: 0,
            duration: 37,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            tlsFailure: "peer-closed"
        )
    ]

    model.rows = rows
    model.selected = "log-3"

    let term = model.terminal
    term.isRunning = true
    term.childPID = 48210
    term.lastCommand = "HTTP_PROXY=http://127.0.0.1:8877 HTTPS_PROXY=http://127.0.0.1:8877 NODE_EXTRA_CA_CERTS=/tmp/session-ca.pem claude"
    let ansiSample = """
    $ HTTP_PROXY=http://127.0.0.1:8877 HTTPS_PROXY=http://127.0.0.1:8877 claude
    \u{001B}[1;36m╭──────────────────────────────────────────────────────────────╮\u{001B}[0m
    \u{001B}[1;36m│\u{001B}[0m  \u{001B}[1;38;2;255;140;90mClaude Code\u{001B}[0m \u{001B}[2mv1.0.24\u{001B}[0m · \u{001B}[32mScoped Proxy Active\u{001B}[0m (\u{001B}[38;5;39m127.0.0.1:8877\u{001B}[0m)  \u{001B}[1;36m│\u{001B}[0m
    \u{001B}[1;36m╰──────────────────────────────────────────────────────────────╯\u{001B}[0m
    INFO  Session cert loaded (ephemeral 24h CA) · https://api.anthropic.com/v1/messages
    \u{001B}[32m✓\u{001B}[0m \u{001B}[1mPOST\u{001B}[0m /v1/messages \u{001B}[32m200 OK\u{001B}[0m  \u{001B}[38;5;214m812ms\u{001B}[0m  \u{001B}[38;2;120;210;150m↑18.0 KB ↓92.0 KB\u{001B}[0m
    \u{001B}[33m▲\u{001B}[0m WARN  Telemetry batch dispatched to https://claude.ai/api/event_logging/batch
    \u{001B}[35m◆\u{001B}[0m \u{001B}[4;38;5;207mSift beacon\u{001B}[0m \u{001B}[93m74/78 fingerprint fields\u{001B}[0m · credentials \u{001B}[38;2;245;110;175m[redacted]\u{001B}[0m
    \u{001B}[1;31m✗\u{001B}[0m ERROR Upstream rate limit 429 on https://o1158394.ingest.sentry.io/api/4508/envelope/
    DEBUG Waiting for interactive prompt input…
    """
    term.rawOutput = ansiSample
    term.output = ScopedTerminalSession.stripANSI(ansiSample)

    let sampleJSON = """
    {
      "model": "claude-sonnet-4-20250514",
      "max_tokens": 4096,
      "stream": true,
      "authorization": "[redacted]",
      "system_prompt": "[withheld]",
      "telemetry": null,
      "tools": ["Bash", "Read", "Edit"]
    }
    """

    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"

        let terminalRep = renderThemeOffscreen(
            ConsoleDrawerView(
                model: model,
                terminal: term,
                initialTab: .terminal,
                compact: true,
                onExpandToTab: {},
                onClose: {}
            )
            .frame(width: 960, height: 340),
            size: CGSize(width: 960, height: 340),
            colorScheme: scheme,
            snapshotFilename: "console-terminal-\(suffix).png"
        )
        #expect(terminalRep != nil)
        #expect((terminalRep?.pixelsWide ?? 0) >= 960)

        let trafficRep = renderThemeOffscreen(
            ConsoleDrawerView(
                model: model,
                terminal: term,
                initialTab: .trafficLog,
                compact: true,
                onExpandToTab: {},
                onClose: {}
            )
            .frame(width: 960, height: 340),
            size: CGSize(width: 960, height: 340),
            colorScheme: scheme,
            snapshotFilename: "console-traffic-log-\(suffix).png"
        )
        #expect(trafficRep != nil)
        #expect((trafficRep?.pixelsWide ?? 0) >= 960)

        let jsonRep = renderThemeOffscreen(
            JSONSyntaxPreviewCard(json: sampleJSON, searchQuery: "claude")
                .frame(width: 680, height: 310),
            size: CGSize(width: 680, height: 310),
            colorScheme: scheme,
            snapshotFilename: "json-syntax-preview-\(suffix).png"
        )
        #expect(jsonRep != nil)
        #expect((jsonRep?.pixelsWide ?? 0) >= 680)
    }
}
