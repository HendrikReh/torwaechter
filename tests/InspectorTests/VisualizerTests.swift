import AppKit
import Foundation
import SwiftUI
import Testing
@testable import Torwaechter

// MARK: - Rich Synthetic Claude Code / Sift Fixture Data

enum SyntheticFixtures {
    static let statsJSON = #"""
    {
      "records": 42,
      "outbound_bytes": 186400,
      "inbound_bytes": 614200,
      "inspected_outbound_bytes": 148200,
      "inspected_inbound_bytes": 542800,
      "tunnel_outbound_bytes": 38200,
      "tunnel_inbound_bytes": 71400,
      "coverage": {
        "inspected": 34,
        "tunnel": 6,
        "tls-handshake-failed": 1,
        "tunnel-reset": 1
      },
      "tls_failures": {
        "peer-closed": 1
      },
      "tunnel_resets": {
        "origin": 1
      },
      "apps": [
        {
          "app": "Claude Code",
          "requests": 36,
          "outbound_bytes": 162400,
          "inbound_bytes": 564200,
          "findings": 14,
          "processes": ["claude", "node"]
        },
        {
          "app": "Claude",
          "requests": 6,
          "outbound_bytes": 24000,
          "inbound_bytes": 50000,
          "findings": 2,
          "processes": ["Claude Helper"]
        }
      ],
      "categories": [
        {"category": "fingerprinting", "requests": 4, "outbound_bytes": 12400, "inbound_bytes": 3200},
        {"category": "telemetry", "requests": 8, "outbound_bytes": 28600, "inbound_bytes": 9400},
        {"category": "error-reporting", "requests": 2, "outbound_bytes": 6400, "inbound_bytes": 1200},
        {"category": "configuration", "requests": 4, "outbound_bytes": 4800, "inbound_bytes": 18600},
        {"category": "api", "requests": 18, "outbound_bytes": 112000, "inbound_bytes": 510400},
        {"category": "other", "requests": 6, "outbound_bytes": 22200, "inbound_bytes": 71400}
      ],
      "hosts": [
        {
          "host": "api.anthropic.com",
          "category": "api",
          "requests": 22,
          "inspected_requests": 20,
          "tunnel_requests": 1,
          "error_requests": 1,
          "outbound_bytes": 128000,
          "inbound_bytes": 519800,
          "inspected_outbound_bytes": 122000,
          "inspected_inbound_bytes": 510400,
          "tunnel_outbound_bytes": 6000,
          "tunnel_inbound_bytes": 9400,
          "findings": 8
        },
        {
          "host": "s-cdn.anthropic.com",
          "category": "fingerprinting",
          "requests": 4,
          "inspected_requests": 4,
          "tunnel_requests": 0,
          "error_requests": 0,
          "outbound_bytes": 12400,
          "inbound_bytes": 3200,
          "inspected_outbound_bytes": 12400,
          "inspected_inbound_bytes": 3200,
          "tunnel_outbound_bytes": 0,
          "tunnel_inbound_bytes": 0,
          "findings": 4
        },
        {
          "host": "statsig.anthropic.com",
          "category": "configuration",
          "requests": 4,
          "inspected_requests": 4,
          "tunnel_requests": 0,
          "error_requests": 0,
          "outbound_bytes": 4800,
          "inbound_bytes": 18600,
          "inspected_outbound_bytes": 4800,
          "inspected_inbound_bytes": 18600,
          "tunnel_outbound_bytes": 0,
          "tunnel_inbound_bytes": 0,
          "findings": 2
        },
        {
          "host": "o1158394.ingest.sentry.io",
          "category": "error-reporting",
          "requests": 2,
          "inspected_requests": 2,
          "tunnel_requests": 0,
          "error_requests": 0,
          "outbound_bytes": 6400,
          "inbound_bytes": 1200,
          "inspected_outbound_bytes": 6400,
          "inspected_inbound_bytes": 1200,
          "tunnel_outbound_bytes": 0,
          "tunnel_inbound_bytes": 0,
          "findings": 2
        },
        {
          "host": "claude.ai",
          "category": "telemetry",
          "requests": 4,
          "inspected_requests": 4,
          "tunnel_requests": 0,
          "error_requests": 0,
          "outbound_bytes": 2600,
          "inbound_bytes": 9400,
          "inspected_outbound_bytes": 2600,
          "inspected_inbound_bytes": 9400,
          "tunnel_outbound_bytes": 0,
          "tunnel_inbound_bytes": 0,
          "findings": 2
        },
        {
          "host": "github.com",
          "category": "other",
          "requests": 6,
          "inspected_requests": 0,
          "tunnel_requests": 5,
          "error_requests": 1,
          "outbound_bytes": 32200,
          "inbound_bytes": 62000,
          "inspected_outbound_bytes": 0,
          "inspected_inbound_bytes": 0,
          "tunnel_outbound_bytes": 32200,
          "tunnel_inbound_bytes": 62000,
          "findings": 0
        }
      ],
      "timeline": [
        {
          "bucket_ms": 1735640000000,
          "outbound_bytes": 24000,
          "inbound_bytes": 82000,
          "inspected_outbound_bytes": 24000,
          "inspected_inbound_bytes": 82000,
          "tunnel_outbound_bytes": 0,
          "tunnel_inbound_bytes": 0,
          "requests": 8,
          "findings": 2,
          "errors": 0
        },
        {
          "bucket_ms": 1735640005000,
          "outbound_bytes": 54000,
          "inbound_bytes": 195000,
          "inspected_outbound_bytes": 42000,
          "inspected_inbound_bytes": 165000,
          "tunnel_outbound_bytes": 12000,
          "tunnel_inbound_bytes": 30000,
          "requests": 11,
          "findings": 5,
          "errors": 0
        },
        {
          "bucket_ms": 1735640010000,
          "outbound_bytes": 68400,
          "inbound_bytes": 212000,
          "inspected_outbound_bytes": 54200,
          "inspected_inbound_bytes": 190000,
          "tunnel_outbound_bytes": 14200,
          "tunnel_inbound_bytes": 22000,
          "requests": 13,
          "findings": 4,
          "errors": 1
        },
        {
          "bucket_ms": 1735640015000,
          "outbound_bytes": 40000,
          "inbound_bytes": 125200,
          "inspected_outbound_bytes": 28000,
          "inspected_inbound_bytes": 105800,
          "tunnel_outbound_bytes": 12000,
          "tunnel_inbound_bytes": 19400,
          "requests": 10,
          "findings": 3,
          "errors": 1
        }
      ]
    }
    """#

    static func siftExchangeRow() -> Row {
        // 74 present baseline keys (4 missing: fpdf, je, vd, wd) + 2 newly added unexpected fields (gpu_tier, hw_sig)
        let missing: Set<String> = ["fpdf", "je", "vd", "wd"]
        var query: [KeyValuePair] = []
        var evidenceFields: [String] = []

        for (idx, key) in SiftBaseline.keys.enumerated() where !missing.contains(key) {
            let val: String = (key == "S" || key == "u" || key == "rf") ? "[redacted]" : "sample-\(idx)"
            query.append(KeyValuePair(id: "q-\(idx)-\(key)", key: key, value: val))
            evidenceFields.append(key)
        }
        query.append(KeyValuePair(id: "q-extra-1", key: "gpu_tier", value: "apple-m4"))
        query.append(KeyValuePair(id: "q-extra-2", key: "hw_sig", value: "[redacted]"))
        evidenceFields.append(contentsOf: ["gpu_tier", "hw_sig"])

        let body: JSONValue = .object([
            "client": .object([
                "version": .string("1.0.24"),
                "prompt_text": .string("[withheld]"),
                "api_key": .string("[redacted]")
            ]),
            "model": .string("claude-sonnet-4")
        ])

        let finding = Finding(
            inference: "Browser/device fingerprinting beacon",
            category: "fingerprinting",
            confidence: "high",
            missingFields: missing.sorted(),
            additionalFields: ["gpu_tier", "hw_sig"],
            evidence: FindingEvidence(
                host: "s-cdn.anthropic.com",
                method: "GET",
                path: "/images/612820.gif",
                fields: evidenceFields,
                status: 200,
                coverage: "inspected"
            )
        )

        return Row(
            id: "sess-a-1735640005000-s-cdn.anthropic.com-GET-1",
            session: "sess-2026-claude-a",
            time: 1735640005100,
            host: "s-cdn.anthropic.com",
            method: "GET",
            path: "/images/612820.gif",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/1.1",
            details: #"{"host":"s-cdn.anthropic.com","method":"GET","path":"/images/612820.gif","status":200}"#,
            status: 200,
            duration: 64,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 3180,
            responseBytes: 842,
            requestState: "json",
            responseState: "empty",
            query: query,
            requestHeaders: [
                KeyValuePair(id: "rh-1", key: "user-agent", value: "claude-code/1.0.24"),
                KeyValuePair(id: "rh-2", key: "authorization", value: "[redacted]")
            ],
            responseHeaders: [
                KeyValuePair(id: "rph-1", key: "content-type", value: "image/gif")
            ],
            requestBody: body,
            findings: [finding]
        )
    }

    static func apiMessagesRow() -> Row {
        Row(
            id: "sess-a-1735640010000-api.anthropic.com-POST-1",
            session: "sess-2026-claude-a",
            time: 1735640010250,
            host: "api.anthropic.com",
            method: "POST",
            path: "/v1/messages",
            scheme: "https",
            coverage: "inspected",
            protocolName: "HTTP/2",
            details: #"{"host":"api.anthropic.com","method":"POST","path":"/v1/messages","status":200}"#,
            status: 200,
            duration: 812,
            client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
            requestBytes: 18400,
            responseBytes: 94200,
            requestState: "json",
            responseState: "sse-events",
            requestBody: .object([
                "model": .string("[withheld]"),
                "max_tokens": .string("[withheld]"),
                "stream": .string("[withheld]")
            ]),
            findings: [
                Finding(
                    inference: "Anthropic Messages API",
                    category: "api",
                    confidence: "route-only",
                    missingFields: nil,
                    additionalFields: nil,
                    evidence: FindingEvidence(host: "api.anthropic.com", method: "POST", path: "/v1/messages", fields: [], status: 200, coverage: "inspected")
                )
            ]
        )
    }

    static func tunnelErrorRow() -> Row {
        Row(
            id: "sess-a-1735640015000-github.com-CONNECT-1",
            session: "sess-2026-claude-a",
            time: 1735640015300,
            host: "github.com:443",
            method: "CONNECT",
            path: "",
            scheme: "",
            coverage: "tunnel-reset",
            protocolName: "CONNECT",
            details: #"{"host":"github.com:443","method":"CONNECT","coverage":"tunnel-reset"}"#,
            status: 0,
            duration: 420,
            client: ClientInfo(app: "Claude Code", process: "git", pid: 48255),
            requestBytes: 4200,
            responseBytes: 11800,
            tunnelFailure: TunnelFailure(side: "origin", operation: "read", kind: "reset", clientEof: false, originEof: true)
        )
    }

    static func compareRoutes() -> [CompareRouteRow] {
        [
            CompareRouteRow(
                route: "GET s-cdn.anthropic.com/images/612820.gif",
                requests: [2, 4],
                bytes: [6200, 15600],
                added: ["gpu_tier", "hw_sig"],
                removed: ["je"],
                stable: ["ua", "sw", "sh", "cd", "z"],
                changed: ["t", "ts", "r"],
                withheld: ["S", "u", "rf"]
            ),
            CompareRouteRow(
                route: "POST api.anthropic.com/v1/messages",
                requests: [12, 18],
                bytes: [310000, 622400],
                added: ["beta"],
                removed: [],
                stable: ["version"],
                changed: [],
                withheld: ["x-api-key"]
            ),
            CompareRouteRow(
                route: "POST o1158394.ingest.sentry.io/api/4508/envelope/",
                requests: [0, 2],
                bytes: [0, 7600],
                added: ["sentry_version", "sentry_client"],
                removed: [],
                stable: [],
                changed: [],
                withheld: ["sentry_key"]
            )
        ]
    }
}

// MARK: - Unit Tests

@Test func statsReportDecodingAndSynthesis() throws {
    let report = try StatsReport.decode(Data(SyntheticFixtures.statsJSON.utf8))
    #expect(report.records == 42)
    #expect(report.outboundBytes == 186400)
    #expect(report.inboundBytes == 614200)
    #expect(report.inspectedOutboundBytes == 148200)
    #expect(report.tunnelInboundBytes == 71400)
    #expect(report.apps.count == 2)
    #expect(report.apps.first?.app == "Claude Code")
    #expect(report.hosts.count == 6)
    #expect(report.hosts[1].category == "fingerprinting")
    #expect(report.timeline.count == 4)
    #expect(report.tlsFailures["peer-closed"] == 1)
    #expect(report.tunnelResets["origin"] == 1)

    let synthesized = StatsReport.synthesized(from: [
        SyntheticFixtures.siftExchangeRow(),
        SyntheticFixtures.apiMessagesRow(),
        SyntheticFixtures.tunnelErrorRow()
    ])
    #expect(synthesized.records == 3)
    #expect(synthesized.outboundBytes == 3180 + 18400 + 4200)
    #expect(synthesized.inboundBytes == 842 + 94200 + 11800)
    #expect(synthesized.apps.first?.app == "Claude Code")
    #expect(synthesized.hosts.contains(where: { $0.host == "s-cdn.anthropic.com" && $0.category == "fingerprinting" }))
    #expect(synthesized.tunnelResets["origin"] == 1)
}

@Test func richRowDecodingAndInFlightStreaming() throws {
    let line = #"""
    {"session":"s1","time":1735640005000,"host":"s-cdn.anthropic.com","method":"GET","path":"/images/612820.gif","scheme":"https","protocol":"HTTP/1.1","status":200,"duration_ms":55,"coverage":"inspected","client":{"app":"Claude Code","process":"claude","pid":1234},"query":[["ua","Mozilla"],["u","[redacted]"]],"request":{"bytes":1024,"headers":[["user-agent","claude"]],"body":{"meta":{"env":"prod","secret":"[redacted]","prompt":"[withheld]"}},"state":"json"},"response":{"bytes":512,"headers":[["content-type","image/gif"]],"body":null,"state":"empty"},"tunnel_failure":{"side":"origin","operation":"read","kind":"reset","client_eof":false,"origin_eof":true},"findings":[{"inference":"Sift fingerprinting","category":"fingerprinting","confidence":"high","missing_fields":["je"],"additional_fields":["gpu_tier"],"evidence":{"host":"s-cdn.anthropic.com","method":"GET","path":"/images/612820.gif","fields":["ua","u","gpu_tier"],"status":200,"coverage":"inspected"}}]}
    """#
    let rows = try Row.decode(Data((line + "\n").utf8))
    #expect(rows.count == 1)
    let row = try #require(rows.first)
    #expect(row.client == ClientInfo(app: "Claude Code", process: "claude", pid: 1234))
    #expect(row.requestBytes == 1024)
    #expect(row.responseBytes == 512)
    #expect(row.protocolName == "HTTP/1.1")
    #expect(row.query.count == 2)
    #expect(row.requestHeaders.count == 1)
    #expect(row.responseHeaders.count == 1)
    #expect(row.tunnelFailure?.kind == "reset")
    #expect(row.findings.first?.additionalFields == ["gpu_tier"])
    #expect(row.findings.first?.missingFields == ["je"])

    let inflightLine = #"{"inflight":{"active":2,"outbound_bytes":4096,"inbound_bytes":18200,"hosts":[{"host":"api.anthropic.com","active":2,"outbound_bytes":4096,"inbound_bytes":18200,"tunnel":false}]}}"#
    let snapshot = try #require(InFlightSnapshot.decodeLine(inflightLine))
    #expect(snapshot.active == 2)
    #expect(snapshot.outboundBytes == 4096)
    #expect(snapshot.inboundBytes == 18200)
    #expect(snapshot.hosts.first?.host == "api.anthropic.com")
    #expect(snapshot.hosts.first?.tunnel == false)
}

@MainActor @Test func recorderLineBufferedProcessOutput() {
    let model = Recorder()
    // Feed startup JSON + inflight progress split across chunks
    model.consumeProcessOutput(Data("{\"port\":9911,\"session\":\"sess-live\"}\n{\"inflight\":{\"active\":1,\"outbound_bytes\":500,".utf8))
    #expect(model.running == true)
    #expect(model.port == "9911")
    #expect(model.activeSessionID == "sess-live")
    #expect(model.inflight == nil)

    model.consumeProcessOutput(Data("\"inbound_bytes\":1200,\"hosts\":[{\"host\":\"api.anthropic.com\",\"active\":1,\"outbound_bytes\":500,\"inbound_bytes\":1200,\"tunnel\":false}]}}\n".utf8))
    #expect(model.inflight?.active == 1)
    #expect(model.inflight?.inboundBytes == 1200)

    // Dropping back to active == 0 clears inflight
    model.consumeProcessOutput(Data("{\"inflight\":{\"active\":0,\"outbound_bytes\":0,\"inbound_bytes\":0,\"hosts\":[]}}\n".utf8))
    #expect(model.inflight == nil)
}

@MainActor @Test func scopedLauncherPresetsAndCommandGeneration() {
    let model = Recorder()
    #expect(model.selectedPreset == .custom)
    #expect(LaunchPresetKind.claudeDesktop.title == "Claude for Mac")
    #expect(LaunchPresetKind.allCases.first == .claudeDesktop)

    model.applyPreset(.claudeCode)
    #expect(model.certMode == .ca)
    #expect(model.profile == "audit")
    #expect(model.hosts.contains("api.anthropic.com"))
    #expect(model.hosts.contains("statsig.anthropic.com"))
    #expect(model.hosts.contains("o1158394.ingest.sentry.io"))
    #expect(model.tunnelWithoutUA.isEmpty)

    let caArgs = model.buildRecordArguments(certURL: URL(filePath: "/tmp/ca.pem"))
    #expect(caArgs.contains("--live-progress"))
    #expect(caArgs.contains("--ca-out"))
    #expect(!caArgs.contains("--leaf-out"))
    #expect(!caArgs.contains("--tunnel-without-user-agent"))
    #expect(!caArgs.contains("--redaction"))
    #expect(!caArgs.contains("--redact"))
    #expect(!caArgs.contains("--reverse-upstream"))

    // Reverse proxy mode uses ANTHROPIC_BASE_URL and --reverse-upstream without session certificates.
    model.proxyMode = .reverse
    model.reverseUpstream = "https://api.anthropic.com"
    let reverseArgs = model.buildRecordArguments(certURL: URL(filePath: "/tmp/unused.pem"))
    #expect(reverseArgs.contains("--reverse-upstream"))
    #expect(reverseArgs.contains("https://api.anthropic.com"))
    #expect(!reverseArgs.contains("--ca-out"))
    #expect(!reverseArgs.contains("--inspect"))
    let reverseCmd = ScopedLauncher.launchCommand(
        port: "8877",
        certPath: nil,
        certMode: .ca,
        preset: .claudeCode,
        proxyMode: .reverse
    )
    #expect(reverseCmd == "ANTHROPIC_BASE_URL=http://127.0.0.1:8877 claude")
    model.proxyMode = .forward

    // Redaction is off by default; extra redacted fields are ignored until redaction is enabled.
    model.redactions = "custom_secret"
    let offArgs = model.buildRecordArguments(certURL: URL(filePath: "/tmp/ca.pem"))
    #expect(!offArgs.contains("--redaction"))
    #expect(!offArgs.contains("--redact"))

    model.redactionEnabled = true
    let onArgs = model.buildRecordArguments(certURL: URL(filePath: "/tmp/ca.pem"))
    #expect(onArgs.contains("--redaction"))
    #expect(onArgs.contains("--redact"))
    #expect(onArgs.contains("custom_secret"))
    model.redactionEnabled = false
    model.redactions = ""

    let cliCmd = ScopedLauncher.launchCommand(
        port: "8877",
        certPath: "/tmp/ca.pem",
        certMode: .ca,
        preset: .claudeCode
    )
    #expect(cliCmd == "HTTP_PROXY=http://127.0.0.1:8877 HTTPS_PROXY=http://127.0.0.1:8877 NODE_EXTRA_CA_CERTS=/tmp/ca.pem SSL_CERT_FILE=/tmp/ca.pem claude")

    model.applyPreset(.claudeDesktop)
    #expect(model.certMode == .leaf)
    #expect(model.tunnelWithoutUA == "api.anthropic.com")

    let desktopCmd = ScopedLauncher.launchCommand(
        port: "8877",
        certPath: "/tmp/leaf.pem",
        certMode: .leaf,
        preset: .claudeDesktop
    )
    #expect(desktopCmd.contains("/Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:8877"))

    let leafArgs = model.buildRecordArguments(certURL: URL(filePath: "/tmp/leaf.pem"))
    #expect(leafArgs.contains("--live-progress"))
    #expect(leafArgs.contains("--leaf-out"))
    #expect(!leafArgs.contains("--ca-out"))
    #expect(leafArgs.contains("--tunnel-without-user-agent"))
    #expect(leafArgs.contains("api.anthropic.com"))

    let spacedCmd = ScopedLauncher.launchCommand(
        port: "9000",
        certPath: "/Users/test/Application Support/Torwaechter/cert.pem",
        certMode: .leaf,
        preset: .custom,
        customTarget: "/Applications/My Test.app"
    )
    #expect(spacedCmd.contains("NODE_EXTRA_CA_CERTS='/Users/test/Application Support/Torwaechter/cert.pem'"))
    #expect(spacedCmd.contains("'/Applications/My Test.app/Contents/MacOS/My Test'"))
}

@Test func directSocketSummaryDecodingAndBadgeFormatting() throws {
    let payload = """
    {"app_name":"Claude Code","matched_pid_count":2,"total_external":3,"port_443_count":2,"port_53_count":1,"other_port_count":0}
    """
    let summary = try DirectSocketSummary.decode(Data(payload.utf8))
    #expect(summary.appName == "Claude Code")
    #expect(summary.matchedPIDCount == 2)
    #expect(summary.totalExternal == 3)
    #expect(summary.port443Count == 2)
    #expect(summary.port53Count == 1)
    #expect(summary.otherPortCount == 0)
    #expect(summary.badgeText == "Direct (unproxied) sockets: 3 (443: 2, 53: 1)")

    let empty = DirectSocketSummary.empty(appName: "Claude Code")
    #expect(empty.badgeText == "Direct (unproxied) sockets: 0")

    let withOther = DirectSocketSummary(
        appName: "Claude",
        matchedPIDCount: 3,
        totalExternal: 4,
        port443Count: 2,
        port53Count: 1,
        otherPortCount: 1
    )
    #expect(withOther.badgeText == "Direct (unproxied) sockets: 4 (443: 2, 53: 1, other: 1)")
}

@Test func detailInspectorFieldGroupingAnd78FieldGrid() {
    #expect(SiftBaseline.keys.count == 78)
    #expect(SiftBaseline.keySet.count == 78)

    let row = SyntheticFixtures.siftExchangeRow()
    let grouped = DetailFieldExtractor.grouped(from: row)
    let byStatus = Dictionary(uniqueKeysWithValues: grouped.map { ($0.status, $0.fields) })

    #expect((byStatus[.retained]?.count ?? 0) > 70)
    #expect(byStatus[.redacted]?.contains(where: { $0.keyPath == "S" && $0.origin == .query }) == true)
    #expect(byStatus[.redacted]?.contains(where: { $0.keyPath == "client.api_key" && $0.origin == .body }) == true)
    #expect(byStatus[.withheld]?.contains(where: { $0.keyPath == "client.prompt_text" && $0.origin == .body }) == true)

    let grid = DetailFieldExtractor.fingerprintingGrid(for: row)
    #expect(grid != nil)
    #expect(grid?.totalBaseline == 78)
    #expect(grid?.matchedCount == 74)
    #expect(grid?.missingFields == ["fpdf", "je", "vd", "wd"])
    #expect(grid?.additionalFields == ["gpu_tier", "hw_sig"])
    #expect(grid?.cells.count == 78)
    #expect(grid?.cells.filter { $0.state == .missing }.count == 4)
    #expect(grid?.cells.filter { $0.state == .redacted }.count == 3)
}

@Test func llmSummaryAndExchangeTurnDiff() {
    let turn1 = Row(
        id: "t1",
        session: "s-llm",
        time: 1_735_640_000_000,
        host: "api.anthropic.com",
        method: "POST",
        path: "/v1/messages",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: "{}",
        status: 200,
        duration: 420,
        client: ClientInfo(app: "Claude Code", process: "claude", pid: 42),
        requestBytes: 1200,
        responseBytes: 800,
        requestState: "json",
        responseState: "sse-events",
        query: [],
        requestHeaders: [KeyValuePair(id: "h1", key: "anthropic-version", value: "2023-06-01")],
        responseHeaders: [KeyValuePair(id: "rh1", key: "content-type", value: "text/event-stream")],
        requestBody: .object([
            "model": .string("claude-sonnet-4-20250514"),
            "max_tokens": .number(4096),
            "system": .string("You are helpful."),
            "tools": .array([.object(["name": .string("Bash")])]),
            "messages": .array([
                .object(["role": .string("user"), "content": .string("List files")])
            ])
        ]),
        responseBody: .object([
            "format": .string("anthropic-sse"),
            "event_count": .number(7),
            "model": .string("claude-sonnet-4-20250514"),
            "stop_reason": .string("tool_use"),
            "usage": .object([
                "input_tokens": .number(500),
                "output_tokens": .number(45),
                "cache_read_input_tokens": .number(200)
            ]),
            "tools_used": .array([.string("Bash")]),
            "content_blocks": .array([
                .object(["index": .number(0), "type": .string("text"), "text": .string("Running ls")]),
                .object(["index": .number(1), "type": .string("tool_use"), "name": .string("Bash")])
            ])
        ])
    )

    let turn2 = Row(
        id: "t2",
        session: "s-llm",
        time: 1_735_640_005_000,
        host: "api.anthropic.com",
        method: "POST",
        path: "/v1/messages",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: "{}",
        status: 200,
        duration: 610,
        client: ClientInfo(app: "Claude Code", process: "claude", pid: 42),
        requestBytes: 2400,
        responseBytes: 950,
        requestState: "json",
        responseState: "sse-events",
        query: [],
        requestHeaders: [
            KeyValuePair(id: "h1", key: "anthropic-version", value: "2023-06-01"),
            KeyValuePair(id: "h2", key: "x-request-id", value: "req-2")
        ],
        responseHeaders: [KeyValuePair(id: "rh1", key: "content-type", value: "text/event-stream")],
        requestBody: .object([
            "model": .string("claude-sonnet-4-20250514"),
            "max_tokens": .number(4096),
            "system": .string("You are helpful."),
            "tools": .array([.object(["name": .string("Bash")]), .object(["name": .string("Read")])]),
            "messages": .array([
                .object(["role": .string("user"), "content": .string("List files")]),
                .object(["role": .string("assistant"), "content": .array([.object(["type": .string("tool_use"), "name": .string("Bash")])])]),
                .object(["role": .string("user"), "content": .array([.object(["type": .string("tool_result")])])])
            ])
        ])
    )

    let llm = DetailFieldExtractor.llmSummary(for: turn1)
    #expect(llm != nil)
    #expect(llm?.model == "claude-sonnet-4-20250514")
    #expect(llm?.stopReason == "tool_use")
    #expect(llm?.inputTokens == 500)
    #expect(llm?.outputTokens == 45)
    #expect(llm?.cacheReadTokens == 200)
    #expect(llm?.declaredTools == ["Bash"])
    #expect(llm?.toolsUsed == ["Bash"])
    #expect(llm?.assistantPreview?.contains("Running ls") == true)
    #expect(llm?.systemPromptPreview == "You are helpful.")
    #expect(llm?.turnPreviews.count == 1)
    #expect(llm?.turnPreviews.first?.role == "user")
    #expect(llm?.turnPreviews.first?.text == "List files")

    let llm2 = DetailFieldExtractor.llmSummary(for: turn2)
    #expect(llm2?.turnPreviews.count == 3)
    #expect(llm2?.turnPreviews[1].toolCalls == ["Bash"])
    #expect(llm2?.turnPreviews[2].hasToolResult == true)

    let diff = ExchangeDiff.compare(older: turn1, newer: turn2)
    #expect(diff.requestBytesDelta == 1200)
    #expect(diff.durationDeltaMs == 190)
    #expect(diff.llmMessageGrowth == 2)
    #expect(diff.newLLMMessages.count == 2)
    #expect(diff.newLLMMessages[0].role == "assistant")
    #expect(diff.newLLMMessages[1].role == "user")
    #expect(diff.addedTools == ["Read"])
    #expect(diff.removedTools.isEmpty)
    #expect(diff.systemPromptChanged == false)
    #expect(diff.addedHeaders.contains(where: { $0.key == "x-request-id" }))
}

@Test func detailInspector4TabAliasesAndPayloadFormatting() {
    #expect(DetailTab.allCases == [.overview, .headers, .payload, .connection])
    #expect(DetailTab.whatLeft == .overview)
    #expect(DetailTab.rawJSON == .payload)

    let siftRow = SyntheticFixtures.siftExchangeRow()
    #expect(PayloadSource.defaultSource(for: siftRow) == .request)

    let errRow = SyntheticFixtures.tunnelErrorRow()
    #expect(PayloadSource.defaultSource(for: errRow) == .fullRecord)

    let prettyBody = DetailFieldExtractor.prettyPrintedJSON(siftRow.requestBody!)
    #expect(prettyBody.contains("\n"))
    #expect(prettyBody.contains("[redacted]"))
    #expect(prettyBody.contains("[withheld]"))

    let lines = JSONSyntaxHighlighter.highlightLines(prettyBody, scheme: .dark, searchQuery: "claude")
    #expect(lines.count > 4)
    #expect(ANSIRenderer.matchCount(in: prettyBody, query: "claude") >= 1)

    let prettyDetails = DetailFieldExtractor.prettyPrintedJSONString(siftRow.details)
    #expect(prettyDetails.contains("\n"))
    #expect(prettyDetails.contains("s-cdn.anthropic.com"))
}

@Test func compareRouteDecodingAndDeltaSummary() throws {
    let raw = #"[{"route":"GET s-cdn.anthropic.com/images/612820.gif","requests":[1,3],"bytes":[2048,6144],"added":["gpu_tier"],"removed":["je"],"stable":["ua"],"changed":["ts"],"withheld":["u"]}]"#
    let routes = try CompareRouteRow.decode(Data(raw.utf8))
    #expect(routes.count == 1)
    #expect(routes[0].host == "s-cdn.anthropic.com")
    #expect(routes[0].method == "GET")
    #expect(routes[0].path == "/images/612820.gif")

    let statsA = StatsReport.synthesized(from: [SyntheticFixtures.apiMessagesRow()])
    let statsB = try StatsReport.decode(Data(SyntheticFixtures.statsJSON.utf8))
    let summary = CompareSummary.build(statsA: statsA, statsB: statsB, routes: SyntheticFixtures.compareRoutes())
    #expect(summary.outboundDelta == statsB.outboundBytes - statsA.outboundBytes)
    #expect(summary.inboundDelta == statsB.inboundBytes - statsA.inboundBytes)
    #expect(summary.newlyContactedHosts.contains("s-cdn.anthropic.com"))
    #expect(summary.newlyContactedHosts.contains("o1158394.ingest.sentry.io"))
}

// MARK: - Offscreen AppKit / NSHostingView Rendering Tests (Light & Dark Modes)

@MainActor private func renderOffscreen<V: View>(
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
       let dir = ProcessInfo.processInfo.environment["TORWAECHTER_SNAPSHOT_DIR"],
       !dir.isEmpty,
       let pngData = rep.representation(using: .png, properties: [:]) {
        let outURL = URL(fileURLWithPath: dir).appending(path: snapshotFilename)
        try? pngData.write(to: outURL)
    }
    return rep
}

@MainActor @Test func offscreenRenderVisualizeCompareAndDetailLightAndDark() throws {
    let model = Recorder()
    let stats = try StatsReport.decode(Data(SyntheticFixtures.statsJSON.utf8))
    let siftRow = SyntheticFixtures.siftExchangeRow()
    let apiRow = SyntheticFixtures.apiMessagesRow()
    let errRow = SyntheticFixtures.tunnelErrorRow()

    model.stats = stats
    model.rows = [siftRow, apiRow, errRow]
    model.selected = siftRow.id
    model.inflight = InFlightSnapshot(
        active: 2,
        outboundBytes: 4096,
        inboundBytes: 18200,
        hosts: [
            InFlightHost(host: "api.anthropic.com", active: 2, outboundBytes: 4096, inboundBytes: 18200, tunnel: false)
        ]
    )
    model.directSockets = DirectSocketSummary(
        appName: "Claude Code",
        matchedPIDCount: 3,
        totalExternal: 2,
        port443Count: 1,
        port53Count: 1,
        otherPortCount: 0,
        sampledAt: Date()
    )

    // Render full VisualizeView in Light & Dark modes
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderOffscreen(
            VisualizeView(model: model).frame(width: 1040, height: 1120),
            size: CGSize(width: 1040, height: 1120),
            colorScheme: scheme,
            snapshotFilename: "visualize-pro-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 1040)
    }

    // Render DetailInspector ("What Left" with 78-field Sift baseline grid) in Light & Dark modes
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderOffscreen(
            DetailInspector(model: model, initialTab: .whatLeft).frame(width: 480, height: 860),
            size: CGSize(width: 480, height: 860),
            colorScheme: scheme,
            snapshotFilename: "detail-what-left-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 480)
    }

    // Render Connection & Trust tab
    let connRep = renderOffscreen(
        DetailInspector(model: model, initialTab: .connection).frame(width: 480, height: 760),
        size: CGSize(width: 480, height: 760),
        colorScheme: .dark
    )
    #expect(connRep != nil)

    // Render CompareView in Light & Dark modes
    let statsA = StatsReport.synthesized(from: [apiRow])
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderOffscreen(
            CompareView(
                model: model,
                initialSessionA: "sess-2026-claude-a",
                initialSessionB: "sess-2026-claude-b",
                initialStatsA: statsA,
                initialStatsB: stats,
                initialRoutes: SyntheticFixtures.compareRoutes()
            ).frame(width: 1040, height: 960),
            size: CGSize(width: 1040, height: 960),
            colorScheme: scheme,
            snapshotFilename: "compare-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 1040)
    }

    // Render ScopedTerminalView (full tab & compact split drawer) in Light & Dark modes
    let term = ScopedTerminalSession()
    term.lastCommand = "HTTP_PROXY=http://127.0.0.1:8877 HTTPS_PROXY=http://127.0.0.1:8877 claude"
    term.output = "$ HTTP_PROXY=http://127.0.0.1:8877 claude\nConnected through loopback proxy.\n"
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderOffscreen(
            ScopedTerminalView(model: model, terminal: term).frame(width: 780, height: 520),
            size: CGSize(width: 780, height: 520),
            colorScheme: scheme,
            snapshotFilename: "scoped-terminal-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 780)

        let compactRep = renderOffscreen(
            ScopedTerminalView(model: model, terminal: term, compact: true, onExpandToTab: {}, onClose: {})
                .frame(width: 780, height: 220),
            size: CGSize(width: 780, height: 220),
            colorScheme: scheme
        )
        #expect(compactRep != nil)
        #expect((compactRep?.pixelsWide ?? 0) >= 780)
    }

    // Render full Exchanges Dashboard and Record Setup Sheet when generating screenshots
    if let dir = ProcessInfo.processInfo.environment["TORWAECHTER_SNAPSHOT_DIR"], !dir.isEmpty {
        model.viewMode = .exchanges
        for scheme in [ColorScheme.light, ColorScheme.dark] {
            let suffix = scheme == .dark ? "dark" : "light"
            _ = renderOffscreen(
                Dashboard(model: model).frame(width: 1440, height: 860),
                size: CGSize(width: 1440, height: 860),
                colorScheme: scheme,
                snapshotFilename: "exchanges-dashboard-\(suffix).png"
            )
            _ = renderOffscreen(
                RecordSetupSheet(model: model, isPresented: .constant(true)).frame(width: 740, height: 700),
                size: CGSize(width: 740, height: 700),
                colorScheme: scheme,
                snapshotFilename: "record-setup-\(suffix).png"
            )
        }
        model.viewMode = .visualize
    }
}

@MainActor @Test func scopedTerminalANSIStrippingAndPTYExecution() async {
    let raw = "\u{001B}[32mhello\u{001B}[0m \u{001B}]0;title\u{0007}world\r\n"
    #expect(ScopedTerminalSession.stripANSI(raw) == "hello world\n")

    let term = ScopedTerminalSession()
    term.run(command: "HTTP_PROXY=http://127.0.0.1:8877 /bin/sh -c 'echo scoped_pty_ok:$HTTP_PROXY'")
    let deadline = Date().addingTimeInterval(25)
    var attempts = 0
    while term.isRunning && (attempts < 20 || Date() < deadline) {
        attempts += 1
        try? await Task.sleep(for: .milliseconds(50))
    }
    #expect(!term.isRunning)
    #expect(term.exitCode == 0)
    #expect(term.output.contains("scoped_pty_ok:http://127.0.0.1:8877"))
}

@Test func scopedLaunchCommandOnlyInterpolatesValidPorts() {
    let injected = ScopedLauncher.launchCommand(port: "8877; touch /tmp/x", certPath: nil, certMode: .ca, preset: .claudeCode)
    #expect(injected.hasPrefix("HTTP_PROXY=http://127.0.0.1:8877 "))
    #expect(!injected.contains("touch"))
    let zero = ScopedLauncher.launchCommand(port: "0", certPath: nil, certMode: .ca, preset: .claudeCode)
    #expect(zero.contains("127.0.0.1:8877"))
    let overflow = ScopedLauncher.launchCommand(port: "65536", certPath: nil, certMode: .ca, preset: .claudeCode)
    #expect(overflow.contains("127.0.0.1:8877"))
    let empty = ScopedLauncher.launchCommand(port: "", certPath: nil, certMode: .ca, preset: .claudeCode)
    #expect(empty.contains("127.0.0.1:8877"))
    let leadingZero = ScopedLauncher.launchCommand(port: "08877", certPath: nil, certMode: .ca, preset: .claudeCode)
    #expect(leadingZero.contains("127.0.0.1:8877 "))
    #expect(!leadingZero.contains(":08877"))
    let maxPort = ScopedLauncher.launchCommand(port: "65535", certPath: nil, certMode: .leaf, preset: .claudeDesktop)
    #expect(maxPort.contains("--proxy-server=http://127.0.0.1:65535"))
    let custom = ScopedLauncher.launchCommand(port: " 9000 ", certPath: nil, certMode: .ca, preset: .claudeCode)
    #expect(custom.contains("127.0.0.1:9000"))
}

@MainActor @Test func liveProgressDecodesLostCountAndUpdatesModel() throws {
    let line = #"{"inflight":{"active":0,"outbound_bytes":0,"inbound_bytes":0,"hosts":[]},"lost":3}"#
    let update = try #require(InFlightSnapshot.decodeProgress(Data(line.utf8)))
    #expect(update.snapshot.active == 0)
    #expect(update.lost == 3)

    let model = Recorder()
    model.handleProcessLine(line)
    #expect(model.inflight == nil)
    #expect(model.lostRecords == 3)
}

@MainActor @Test func combinedListFilterEscapesBackslashesAndQuotes() {
    let model = Recorder()
    model.selectedApp = #"A\B "C""#
    model.filter = "method == GET"
    #expect(model.combinedListFilter() == #"app == "A\\B \"C\"" and method == GET"#)
}

@MainActor @Test func sessionCertificateExpiryStatusTransitions() {
    let now = Date(timeIntervalSince1970: 1_700_000_000)

    #expect(CertificateExpiryStatus.evaluate(expires: nil, now: now) == nil)

    let fresh = CertificateExpiryStatus.evaluate(expires: now.addingTimeInterval(24 * 3600), now: now)
    #expect(fresh == .valid)
    #expect(fresh?.warningMessage == nil)

    let oneHour = CertificateExpiryStatus.evaluate(expires: now.addingTimeInterval(3600), now: now)
    #expect(oneHour == .expiringSoon(remainingMinutes: 60))
    #expect(oneHour?.warningMessage?.contains("60 minutes") == true)

    let underOneMinute = CertificateExpiryStatus.evaluate(expires: now.addingTimeInterval(15), now: now)
    #expect(underOneMinute == .expiringSoon(remainingMinutes: 1))
    #expect(underOneMinute?.warningMessage?.contains("1 minute.") == true)

    let atExpiry = CertificateExpiryStatus.evaluate(expires: now, now: now)
    #expect(atExpiry == .expired)
    #expect(atExpiry?.isExpired == true)
    #expect(atExpiry?.warningMessage?.contains("expired") == true)

    let model = Recorder()
    model.expires = now.addingTimeInterval(-60)
    #expect(model.certificateExpiryStatus(now: now) == .expired)
}

@MainActor @Test func aboutDialogBuildsProblemReportAndRendersInBothThemes() throws {
    #expect(AboutInfo.systemDescription().hasPrefix("macOS "))
    #expect(AboutInfo.hardwareDescription().contains("Metal"))
    #expect(AboutInfo.parseSourceCommit("4f087f9a1b2c3d4e5f60718293a4b5c6d7e8f901") == "4f087f9a1b2c")
    #expect(AboutInfo.parseSourceCommit("not-a-commit") == nil)
    #expect(AboutInfo.parseSourceCommit(nil) == nil)
    #expect(AboutInfo.abbreviatedPath("/Users/alice/Library/Application Support/Torwaechter", homeDirectory: "/Users/alice") == "~/Library/Application Support/Torwaechter")

    let rows = AboutInfo.rows(
        cliVersion: "torwaechter 0.1.0",
        sourceCommit: "4f087f9a1b2c",
        dataFolder: "/Users/alice/Library/Application Support/Torwaechter"
    )
    #expect(rows.map(\.label) == ["System", "Hardware", "Source commit", "CLI engine", "Built with", "Data folder"])

    let details = AboutInfo.formattedDetails(version: "0.1.0", rows: rows)
    #expect(details.hasPrefix("Torwächter 0.1.0\nSystem: macOS "))
    #expect(details.contains("Source commit: 4f087f9a1b2c\n"))
    #expect(details.contains("CLI engine: torwaechter 0.1.0\n"))

    let missingEngineRows = AboutInfo.rows(cliVersion: nil, sourceCommit: nil)
    #expect(missingEngineRows.first(where: { $0.label == "CLI engine" })?.value == "Not available")

    // Verify bundled resource discovery for packaged app vs non-app bundle
    let tmp = FileManager.default.temporaryDirectory.appending(path: "about-test-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmp) }
    let appBundle = tmp.appending(path: "Torwaechter.app")
    let resDir = appBundle.appending(path: "Contents/Resources")
    try FileManager.default.createDirectory(at: resDir, withIntermediateDirectories: true)
    try Data("Apache".utf8).write(to: resDir.appending(path: "LICENSE"))
    #expect(AboutInfo.packagedResourceURL(named: "LICENSE", bundleURL: appBundle) != nil)
    #expect(AboutInfo.packagedResourceURL(named: "MISSING", bundleURL: appBundle) == nil)
    #expect(AboutInfo.packagedResourceURL(named: "LICENSE", bundleURL: tmp) == nil)

    // Render AboutView in Light & Dark color schemes
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let rep = renderOffscreen(
            AboutView(),
            size: CGSize(width: 580, height: 500),
            colorScheme: scheme
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 580)
    }
}

@MainActor @Test func contextualHelpAndEmptyStatesRenderCleanly() {
    for category in TrafficCategory.priorityOrder {
        #expect(!TrafficCategory.explanation(for: category).isEmpty)
    }
    for profile in ["metadata", "audit", "developer", "custom"] {
        #expect(!CaptureProfileHelp.summary(for: profile).isEmpty)
    }

    let idleModel = Recorder()
    let waitingModel = Recorder()
    waitingModel.running = true
    waitingModel.port = "8877"
    let filteredEmptyModel = Recorder()
    filteredEmptyModel.filter = "host == nonexistent.example"

    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let helpRep = renderOffscreen(
            HelpPopoverButton(
                title: "Inspected vs. Opaque Tunnel",
                message: "Explains inspected vs opaque traffic.",
                tip: "Opt into hosts in Record Setup."
            ).padding(8),
            size: CGSize(width: 48, height: 48),
            colorScheme: scheme
        )
        #expect(helpRep != nil)

        for model in [idleModel, waitingModel, filteredEmptyModel] {
            let vizRep = renderOffscreen(
                VisualizeView(model: model, onStartRecording: {}).frame(width: 900, height: 600),
                size: CGSize(width: 900, height: 600),
                colorScheme: scheme
            )
            #expect(vizRep != nil)
        }

        let cmpRep = renderOffscreen(
            CompareView(model: idleModel, onStartRecording: {}).frame(width: 900, height: 600),
            size: CGSize(width: 900, height: 600),
            colorScheme: scheme
        )
        #expect(cmpRep != nil)

        let reportsRep = renderOffscreen(
            Reports(model: idleModel).frame(width: 720, height: 520),
            size: CGSize(width: 720, height: 520),
            colorScheme: scheme
        )
        #expect(reportsRep != nil)

        let monitorRep = renderOffscreen(
            MonitoringView(monitor: Monitor()).frame(width: 680, height: 480),
            size: CGSize(width: 680, height: 480),
            colorScheme: scheme
        )
        #expect(monitorRep != nil)
    }
}

@Test func monitorBundleHelperDiscoveryFindsNestedHelperApps() throws {
    let tmp = FileManager.default.temporaryDirectory.appending(path: "monitor-helpers-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: tmp) }
    let app = tmp.appending(path: "Example.app")
    let framework = app.appending(path: "Contents/Frameworks/Core.framework")
    let helper1 = app.appending(path: "Contents/Frameworks/Example Helper.app")
    let helper2 = framework.appending(path: "Versions/1.0/Helpers/Example Network Helper.app")
    try FileManager.default.createDirectory(at: helper1.appending(path: "Contents/MacOS"), withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: helper2.appending(path: "Contents/MacOS"), withIntermediateDirectories: true)
    // Mirror Chrome's framework layout with sibling symlinks next to Versions/ so symlink
    // handling cannot accidentally skip descending into Versions/ or duplicate helpers.
    try FileManager.default.createSymbolicLink(
        at: framework.appending(path: "Versions/Current"),
        withDestinationURL: URL(fileURLWithPath: "1.0")
    )
    try FileManager.default.createSymbolicLink(
        at: framework.appending(path: "Helpers"),
        withDestinationURL: URL(fileURLWithPath: "Versions/Current/Helpers")
    )
    try FileManager.default.createSymbolicLink(
        at: framework.appending(path: "Resources"),
        withDestinationURL: URL(fileURLWithPath: "Versions/Current/Resources")
    )

    let found = Monitor.bundleAndHelperURLs(for: app).map(\.lastPathComponent)
    #expect(found.first == "Example.app")
    #expect(found.contains("Example Helper.app"))
    #expect(found.contains("Example Network Helper.app"))
    #expect(found.count == 3)
}

@MainActor @Test func proDetailInspectorTabsAndVisualSnapshots() {
    let missing: Set<String> = ["fpdf", "je", "vd", "wd"]
    var query: [KeyValuePair] = []
    var evidenceFields: [String] = []
    for (idx, key) in SiftBaseline.keys.enumerated() where !missing.contains(key) {
        let val: String = (key == "S" || key == "u" || key == "rf") ? "[redacted]" : "val-\(idx)"
        query.append(KeyValuePair(id: "pq-\(idx)-\(key)", key: key, value: val))
        evidenceFields.append(key)
    }
    query.append(KeyValuePair(id: "pq-extra-1", key: "gpu_tier", value: "apple-m4-max"))
    query.append(KeyValuePair(id: "pq-extra-2", key: "hw_sig", value: "[redacted]"))
    evidenceFields.append(contentsOf: ["gpu_tier", "hw_sig"])

    let richRequestBody: JSONValue = .object([
        "model": .string("claude-sonnet-4-20250514"),
        "max_tokens": .number(8192),
        "stream": .bool(true),
        "system": .string("You are Claude Code, an interactive CLI agent for software engineering. Never exfiltrate credentials."),
        "metadata": .object([
            "user_id": .string("[redacted]"),
            "workspace_prompt": .string("[withheld]"),
            "client_version": .string("1.0.24")
        ]),
        "tools": .array([
            .object(["name": .string("Bash")]),
            .object(["name": .string("Read")]),
            .object(["name": .string("Edit")]),
            .object(["name": .string("Grep")])
        ]),
        "messages": .array([
            .object(["role": .string("user"), "content": .string("Audit outbound HTTPS telemetry for Claude Code.")]),
            .object([
                "role": .string("assistant"),
                "content": .array([
                    .object(["type": .string("text"), "text": .string("Checking captured sessions and Sift fields.")]),
                    .object(["type": .string("tool_use"), "name": .string("Bash"), "input": .object(["command": .string("torwaechter stats")])])
                ])
            ]),
            .object([
                "role": .string("user"),
                "content": .array([
                    .object(["type": .string("tool_result"), "content": .string("42 exchanges recorded across 6 hosts")])
                ])
            ])
        ])
    ])

    let richResponseBody: JSONValue = .object([
        "format": .string("anthropic-sse"),
        "event_count": .number(18),
        "model": .string("claude-sonnet-4-20250514"),
        "stop_reason": .string("tool_use"),
        "usage": .object([
            "input_tokens": .number(14820),
            "output_tokens": .number(642),
            "cache_read_input_tokens": .number(9400),
            "cache_creation_input_tokens": .number(1200)
        ]),
        "tools_used": .array([.string("Bash"), .string("Read")]),
        "content_blocks": .array([
            .object(["index": .number(0), "type": .string("text"), "text": .string("Inspecting outbound Sift baseline parameters and TLS handshake evidence.")]),
            .object(["index": .number(1), "type": .string("tool_use"), "name": .string("Read")])
        ])
    ])

    let richRow = Row(
        id: "pro-inspector-rich-1",
        session: "sess-2026-pro-audit",
        time: 1_735_640_010_250,
        host: "api.anthropic.com",
        method: "POST",
        path: "/v1/messages?beta=true",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: #"{"coverage":"inspected","duration_ms":342,"host":"api.anthropic.com","method":"POST","path":"/v1/messages","status":200}"#,
        status: 200,
        duration: 342,
        client: ClientInfo(app: "Claude Code", process: "claude", pid: 48210),
        requestBytes: 18420,
        responseBytes: 94180,
        requestState: "json",
        responseState: "sse-events",
        query: query,
        requestHeaders: [
            KeyValuePair(id: "rh-1", key: "anthropic-version", value: "2023-06-01"),
            KeyValuePair(id: "rh-2", key: "anthropic-beta", value: "prompt-caching-2024-07-31,claude-code-20250219"),
            KeyValuePair(id: "rh-3", key: "x-api-key", value: "[redacted]"),
            KeyValuePair(id: "rh-4", key: "authorization", value: "[redacted]"),
            KeyValuePair(id: "rh-5", key: "x-session-token", value: "[withheld]"),
            KeyValuePair(id: "rh-6", key: "content-type", value: "application/json"),
            KeyValuePair(id: "rh-7", key: "user-agent", value: "claude-code/1.0.24 (darwin-arm64)")
        ],
        responseHeaders: [
            KeyValuePair(id: "rph-1", key: "content-type", value: "text/event-stream; charset=utf-8"),
            KeyValuePair(id: "rph-2", key: "request-id", value: "req_011CP9x7mK2qW8vL4nR6tY"),
            KeyValuePair(id: "rph-3", key: "anthropic-ratelimit-tokens-remaining", value: "784000"),
            KeyValuePair(id: "rph-4", key: "cf-ray", value: "91d4f2a8c7e1-FRA"),
            KeyValuePair(id: "rph-5", key: "set-cookie", value: "[redacted]")
        ],
        requestBody: richRequestBody,
        responseBody: richResponseBody,
        findings: [
            Finding(
                inference: "Anthropic Messages API with 74/78 Sift device fingerprint baseline keys",
                category: "fingerprinting",
                confidence: "high",
                missingFields: missing.sorted(),
                additionalFields: ["gpu_tier", "hw_sig"],
                evidence: FindingEvidence(
                    host: "api.anthropic.com",
                    method: "POST",
                    path: "/v1/messages",
                    fields: evidenceFields,
                    status: 200,
                    coverage: "inspected"
                )
            )
        ]
    )

    let model = Recorder()
    model.rows = [richRow, SyntheticFixtures.tunnelErrorRow()]
    model.selected = richRow.id

    // Tab 1: Overview & Privacy (Light & Dark)
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderOffscreen(
            DetailInspector(model: model, initialTab: .overview).frame(width: 440, height: 960),
            size: CGSize(width: 440, height: 960),
            colorScheme: scheme,
            snapshotFilename: "inspector-overview-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 440)
    }

    // Tab 2: Headers (Dark + Light verification)
    let headersDark = renderOffscreen(
        DetailInspector(model: model, initialTab: .headers).frame(width: 440, height: 860),
        size: CGSize(width: 440, height: 860),
        colorScheme: .dark,
        snapshotFilename: "inspector-headers-dark.png"
    )
    #expect(headersDark != nil)

    let headersFiltered = renderOffscreen(
        DetailInspector(model: model, initialTab: .headers, initialHeaderSearch: "anthropic").frame(width: 440, height: 640),
        size: CGSize(width: 440, height: 640),
        colorScheme: .light
    )
    #expect(headersFiltered != nil)

    // Tab 3: JSON & Payload with syntax colors, line numbers, sentinel pills & search highlight (Light & Dark)
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderOffscreen(
            DetailInspector(
                model: model,
                initialTab: .payload,
                initialPayloadSource: .request,
                initialJSONSearch: "claude"
            ).frame(width: 440, height: 860),
            size: CGSize(width: 440, height: 860),
            colorScheme: scheme,
            snapshotFilename: "inspector-json-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 440)
    }

    // Tab 4: Connection & Trust on failure record (verbatim primary failure evidence)
    model.selected = SyntheticFixtures.tunnelErrorRow().id
    let trustRep = renderOffscreen(
        DetailInspector(model: model, initialTab: .connection).frame(width: 440, height: 760),
        size: CGSize(width: 440, height: 760),
        colorScheme: .dark
    )
    #expect(trustRep != nil)
}

@Test func opaquePayloadCategoryAndFindingEvidenceDecoding() throws {
    // "opaque-payload" must sit immediately after "fingerprinting" in priorityOrder.
    let fpIdx = try #require(TrafficCategory.priorityOrder.firstIndex(of: "fingerprinting"))
    let opaqueIdx = try #require(TrafficCategory.priorityOrder.firstIndex(of: "opaque-payload"))
    #expect(opaqueIdx == fpIdx + 1)
    #expect(TrafficCategory.priority(of: "opaque-payload") == fpIdx + 1)
    #expect(TrafficCategory.title(for: "opaque-payload") == "Opaque Payload")
    #expect(TrafficCategory.icon(for: "opaque-payload") == "lock.doc.fill")
    #expect(TrafficCategory.explanation(for: "opaque-payload").contains("application-layer encrypted"))
    #expect(TorwaechterTheme.categoryColor("opaque-payload", scheme: .dark) != TorwaechterTheme.categoryColor("other", scheme: .dark))
    #expect(TorwaechterTheme.categoryColor("opaque-payload", scheme: .light) != TorwaechterTheme.categoryColor("other", scheme: .light))

    // Backward-compatible decoding when entropy_bits and opaque_blob_bytes are omitted.
    let legacyJSON = #"{"host":"api.anthropic.com","method":"POST","path":"/v1/messages","fields":["model"],"status":200,"coverage":"inspected"}"#
    let legacyEvidence = try JSONDecoder().decode(FindingEvidence.self, from: Data(legacyJSON.utf8))
    #expect(legacyEvidence.host == "api.anthropic.com")
    #expect(legacyEvidence.entropyBits == nil)
    #expect(legacyEvidence.opaqueBlobBytes == nil)

    // Full decoding with entropy_bits and opaque_blob_bytes via Row.decode.
    let opaqueLine = #"""
    {"session":"s-opaque","time":1735640020000,"host":"telemetry.example.com","method":"POST","path":"/v2/ingest","scheme":"https","protocol":"HTTP/2","status":202,"duration_ms":92,"coverage":"inspected","client":{"app":"DesktopApp","process":"DesktopApp Helper","pid":51200},"query":[],"request":{"bytes":4300,"headers":[["content-type","application/octet-stream"]],"body":null,"state":"binary"},"response":{"bytes":64,"headers":[],"body":null,"state":"empty"},"findings":[{"inference":"High-entropy opaque outbound blob (possible app-layer encrypted telemetry)","category":"opaque-payload","confidence":"high","evidence":{"host":"telemetry.example.com","method":"POST","path":"/v2/ingest","status":202,"coverage":"inspected","entropy_bits":7.92,"opaque_blob_bytes":4300}}]}
    """#
    let rows = try Row.decode(Data((opaqueLine + "\n").utf8))
    let row = try #require(rows.first)
    #expect(row.primaryCategory == "opaque-payload")
    let finding = try #require(row.findings.first)
    #expect(finding.category == "opaque-payload")
    #expect(finding.evidence?.entropyBits == 7.92)
    #expect(finding.evidence?.opaqueBlobBytes == 4300)
}

@MainActor @Test func detailInspectorOpaquePayloadRendersInLightAndDarkModes() throws {
    let opaqueRow = Row(
        id: "opaque-payload-1",
        session: "sess-2026-opaque-audit",
        time: 1_735_640_020_000,
        host: "telemetry.example.com",
        method: "POST",
        path: "/v2/events/ingest",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: #"{"coverage":"inspected","duration_ms":92,"host":"telemetry.example.com","method":"POST","path":"/v2/events/ingest","status":202}"#,
        status: 202,
        duration: 92,
        client: ClientInfo(app: "ElectronApp", process: "ElectronApp Helper (Renderer)", pid: 51204),
        requestBytes: 4300,
        responseBytes: 64,
        requestState: "binary-opaque",
        responseState: "empty",
        requestHeaders: [
            KeyValuePair(id: "oh-1", key: "content-type", value: "application/octet-stream"),
            KeyValuePair(id: "oh-2", key: "x-payload-encoding", value: "sealed-v2"),
            KeyValuePair(id: "oh-3", key: "authorization", value: "[redacted]")
        ],
        responseHeaders: [
            KeyValuePair(id: "orh-1", key: "content-length", value: "0")
        ],
        findings: [
            Finding(
                inference: "High-entropy opaque outbound blob (possible app-layer encrypted telemetry)",
                category: "opaque-payload",
                confidence: "high",
                missingFields: nil,
                additionalFields: nil,
                evidence: FindingEvidence(
                    host: "telemetry.example.com",
                    method: "POST",
                    path: "/v2/events/ingest",
                    fields: nil,
                    status: 202,
                    coverage: "inspected",
                    entropyBits: 7.92,
                    opaqueBlobBytes: 4300
                )
            )
        ]
    )

    let model = Recorder()
    model.rows = [opaqueRow]
    model.selected = opaqueRow.id

    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let suffix = scheme == .dark ? "dark" : "light"
        let rep = renderOffscreen(
            DetailInspector(model: model, initialTab: .overview).frame(width: 460, height: 680),
            size: CGSize(width: 460, height: 680),
            colorScheme: scheme,
            snapshotFilename: "inspector-opaque-payload-\(suffix).png"
        )
        #expect(rep != nil)
        #expect((rep?.pixelsWide ?? 0) >= 460)
    }

    // Also verify Connection & Trust tab renders with Visibility & Scope Boundary card
    for scheme in [ColorScheme.light, ColorScheme.dark] {
        let trustRep = renderOffscreen(
            DetailInspector(model: model, initialTab: .connection).frame(width: 460, height: 760),
            size: CGSize(width: 460, height: 760),
            colorScheme: scheme
        )
        #expect(trustRep != nil)
        #expect((trustRep?.pixelsWide ?? 0) >= 460)
    }
}

@Test func cnameResolverValidationAndThirdPartyCloakingDetection() {
    #expect(CNAMEResolver.normalizedHostname(from: "S-CDN.Anthropic.com:443") == "s-cdn.anthropic.com")
    #expect(CNAMEResolver.normalizedHostname(from: "example.com.") == "example.com")
    #expect(CNAMEResolver.normalizedHostname(from: "127.0.0.1:8877") == nil)
    #expect(CNAMEResolver.normalizedHostname(from: "[::1]:8877") == nil)
    #expect(CNAMEResolver.normalizedHostname(from: "localhost") == nil)
    #expect(CNAMEResolver.normalizedHostname(from: "-x.example.com") == nil)
    #expect(CNAMEResolver.normalizedHostname(from: "bad host;rm -rf /") == nil)

    // Third-party CNAME cloaking (e.g. first-party subdomain -> external tracker CDN)
    let cloakedDig = """
    s-cdn.anthropic.com.    300    IN    CNAME    b-0.hexagon-cdn.com.
    b-0.hexagon-cdn.com.    60     IN    A        203.0.113.10
    """
    let cloaked = CNAMEResolver.parseDigAnswer(cloakedDig, queriedHost: "s-cdn.anthropic.com")
    #expect(cloaked.cnameChain == ["b-0.hexagon-cdn.com"])
    #expect(cloaked.resolvedAddresses == ["203.0.113.10"])
    #expect(cloaked.queriedDomain == "anthropic.com")
    #expect(cloaked.targetDomain == "hexagon-cdn.com")
    #expect(cloaked.isThirdPartyCloaking == true)

    // Same-domain CNAME (multi-label public suffix)
    let sameDomainDig = """
    www.example.co.uk.      300    IN    CNAME    edge.example.co.uk.
    edge.example.co.uk.     60     IN    A        198.51.100.7
    """
    let sameDomain = CNAMEResolver.parseDigAnswer(sameDomainDig, queriedHost: "www.example.co.uk")
    #expect(sameDomain.cnameChain == ["edge.example.co.uk"])
    #expect(sameDomain.queriedDomain == "example.co.uk")
    #expect(sameDomain.targetDomain == "example.co.uk")
    #expect(sameDomain.isThirdPartyCloaking == false)

    // Direct A record with no CNAME
    let directDig = """
    api.anthropic.com.      60     IN    A        192.0.2.42
    """
    let direct = CNAMEResolver.parseDigAnswer(directDig, queriedHost: "api.anthropic.com")
    #expect(direct.cnameChain.isEmpty)
    #expect(direct.resolvedAddresses == ["192.0.2.42"])
    #expect(direct.isThirdPartyCloaking == false)
}

@Test func sensitiveTrackerContextDecodesAndExtractsOnlyOnTrackerFindings() throws {
    let beaconLine = #"""
    {"session":"s-ctx","time":1735640030000,"host":"s-cdn.anthropic.com","method":"GET","path":"/images/612820.gif","scheme":"https","protocol":"HTTP/1.1","status":200,"duration_ms":42,"coverage":"inspected","query":[["cf","1"],["fvch","2"],["t","Quarterly Roadmap"],["u","[redacted]"],["uu","user-42"]],"request":{"bytes":180,"headers":[],"body":null,"state":"empty"},"response":{"bytes":43,"headers":[],"body":null,"state":"empty"},"findings":[{"inference":"Sift fingerprint beacon","category":"fingerprinting","confidence":"high","sensitive_context_fields":["t","u","uu"],"evidence":{"host":"s-cdn.anthropic.com","method":"GET","path":"/images/612820.gif","fields":["cf","fvch","t","u","uu"],"status":200,"coverage":"inspected"}}]}
    """#
    let rows = try Row.decode(Data((beaconLine + "\n").utf8))
    let row = try #require(rows.first)
    #expect(row.findings.first?.sensitiveContextFields == ["t", "u", "uu"])

    let ctx = DetailFieldExtractor.sensitiveTrackerContext(for: row)
    #expect(ctx.map(\.key) == ["t", "u", "uu"])
    #expect(ctx.first(where: { $0.key == "t" })?.status == .retained)
    #expect(ctx.first(where: { $0.key == "u" })?.status == .redacted)

    // Non-tracker API route with t/u query parameters must not show sensitive tracker context.
    let apiRow = Row(
        id: "api-1",
        session: "s-ctx",
        host: "api.anthropic.com",
        method: "POST",
        path: "/v1/messages",
        coverage: "inspected",
        details: "{}",
        status: 200,
        duration: 100,
        query: [
            KeyValuePair(id: "q-1", key: "t", value: "1"),
            KeyValuePair(id: "q-2", key: "u", value: "2")
        ],
        findings: [
            Finding(inference: "Anthropic Messages API", category: "api", confidence: "route-only")
        ]
    )
    #expect(DetailFieldExtractor.sensitiveTrackerContext(for: apiRow).isEmpty)
}

@MainActor @Test func detailInspectorSensitiveTrackerContextAndCNAMECheckRender() {
    let row = Row(
        id: "tracker-ctx-1",
        session: "s-ctx",
        time: 1_735_640_030_000,
        host: "s-cdn.anthropic.com",
        method: "GET",
        path: "/images/612820.gif",
        scheme: "https",
        coverage: "inspected",
        protocolName: "HTTP/2",
        details: #"{"host":"s-cdn.anthropic.com","method":"GET","path":"/images/612820.gif","status":200}"#,
        status: 200,
        duration: 42,
        query: [
            KeyValuePair(id: "q-t", key: "t", value: "Architecture Review"),
            KeyValuePair(id: "q-u", key: "u", value: "[redacted]"),
            KeyValuePair(id: "q-uu", key: "uu", value: "usr-9f2a")
        ],
        findings: [
            Finding(
                inference: "Sift fingerprint beacon",
                category: "fingerprinting",
                confidence: "high",
                missingFields: ["je"],
                additionalFields: [],
                sensitiveContextFields: ["t", "u", "uu"]
            )
        ]
    )

    let model = Recorder()
    model.rows = [row]
    model.selected = row.id

    let overviewRep = renderOffscreen(
        DetailInspector(model: model, initialTab: .overview).frame(width: 460, height: 760),
        size: CGSize(width: 460, height: 760),
        colorScheme: .dark
    )
    #expect(overviewRep != nil)
    #expect((overviewRep?.pixelsWide ?? 0) >= 460)

    let trustRep = renderOffscreen(
        DetailInspector(model: model, initialTab: .connection).frame(width: 460, height: 760),
        size: CGSize(width: 460, height: 760),
        colorScheme: .light
    )
    #expect(trustRep != nil)
    #expect((trustRep?.pixelsWide ?? 0) >= 460)
}
