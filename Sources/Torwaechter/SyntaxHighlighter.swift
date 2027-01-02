import Foundation
import SwiftUI

// MARK: - ANSI SGR Color Parser & Renderer

enum ANSIRenderer {
    private struct SGRState {
        var foreground: Color?
        var background: Color?
        var isBold: Bool = false
        var isDim: Bool = false
        var isItalic: Bool = false
        var isUnderline: Bool = false
        var isInverse: Bool = false

        var hasExplicitColor: Bool {
            foreground != nil || background != nil || isInverse
        }

        mutating func reset() {
            foreground = nil
            background = nil
            isBold = false
            isDim = false
            isItalic = false
            isUnderline = false
            isInverse = false
        }
    }

    static func render(
        _ raw: String,
        scheme: ColorScheme,
        highlightSemantics: Bool = true,
        searchQuery: String = ""
    ) -> AttributedString {
        guard !raw.isEmpty else { return AttributedString() }

        let palette = SyntaxPalette.forScheme(scheme)
        let consoleBg = TorwaechterTheme.consoleBackground(for: scheme)

        // Normalize CRLF and standalone CR, then strip OSC sequences cleanly before scanning CSI.
        var normalized = raw.replacingOccurrences(of: "\r\n", with: "\n")
        normalized = stripOSCSequences(normalized)
        normalized = normalized.replacingOccurrences(of: "\r", with: "\n")

        let scalars = Array(normalized.unicodeScalars)
        let count = scalars.count
        var index = 0
        var state = SGRState()
        var result = AttributedString()
        var spanBuffer = ""
        var atLineStart = true

        func flushBuffer() {
            guard !spanBuffer.isEmpty else { return }
            let fragment = styledFragment(
                spanBuffer,
                state: state,
                palette: palette,
                consoleBg: consoleBg,
                scheme: scheme,
                highlightSemantics: highlightSemantics,
                startsAtLineBoundary: atLineStart
            )
            result += fragment
            atLineStart = spanBuffer.hasSuffix("\n")
            spanBuffer.removeAll(keepingCapacity: true)
        }

        while index < count {
            let scalar = scalars[index]
            if scalar == "\u{001B}" {
                // Escape sequence
                if index + 1 < count {
                    let next = scalars[index + 1]
                    if next == "[" {
                        // CSI sequence: ESC [ <params: 0x30-0x3F>* <intermediates: 0x20-0x2F>* <final: 0x40-0x7E>
                        var cursor = index + 2
                        var paramString = ""
                        while cursor < count {
                            let v = scalars[cursor].value
                            if v >= 0x30 && v <= 0x3F {
                                paramString.unicodeScalars.append(scalars[cursor])
                                cursor += 1
                            } else {
                                break
                            }
                        }
                        while cursor < count {
                            let v = scalars[cursor].value
                            if v >= 0x20 && v <= 0x2F {
                                cursor += 1
                            } else {
                                break
                            }
                        }
                        if cursor < count {
                            let finalScalar = scalars[cursor]
                            let v = finalScalar.value
                            if v >= 0x40 && v <= 0x7E {
                                flushBuffer()
                                if finalScalar == "m" {
                                    applySGR(paramString, to: &state, scheme: scheme)
                                }
                                index = cursor + 1
                                continue
                            }
                        }
                        // Unterminated CSI — skip ESC [
                        index = cursor
                        continue
                    } else if next.value >= 0x40 && next.value <= 0x5F {
                        // 2-byte ESC sequence (e.g., ESC c, ESC 7, ESC =, etc.)
                        index += 2
                        continue
                    }
                }
                index += 1
                continue
            }

            spanBuffer.unicodeScalars.append(scalar)
            index += 1
        }
        flushBuffer()

        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedQuery.isEmpty {
            applySearchHighlight(to: &result, query: trimmedQuery, background: palette.searchMatchBg)
        }

        return result
    }

    private static func stripOSCSequences(_ input: String) -> String {
        guard input.contains("\u{001B}]") else { return input }
        return input.replacingOccurrences(
            of: #"\x1B\][^\x07\x1B]*(?:\x07|\x1B\\)"#,
            with: "",
            options: .regularExpression
        )
    }

    private static func applySGR(_ rawParams: String, to state: inout SGRState, scheme: ColorScheme) {
        if rawParams.isEmpty {
            state.reset()
            return
        }

        // Normalize colon subparameters (e.g., 38:2::r:g:b or 38:5:n) into integer tokens.
        let tokens = rawParams
            .replacingOccurrences(of: ":", with: ";")
            .split(separator: ";", omittingEmptySubsequences: false)
            .map { Int($0) ?? 0 }

        var i = 0
        while i < tokens.count {
            let code = tokens[i]
            switch code {
            case 0:
                state.reset()
            case 1:
                state.isBold = true
            case 2:
                state.isDim = true
            case 3:
                state.isItalic = true
            case 4:
                state.isUnderline = true
            case 7:
                state.isInverse = true
            case 22:
                state.isBold = false
                state.isDim = false
            case 23:
                state.isItalic = false
            case 24:
                state.isUnderline = false
            case 27:
                state.isInverse = false
            case 30...37:
                state.foreground = TorwaechterTheme.ansi16Color(index: code - 30, scheme: scheme)
            case 39:
                state.foreground = nil
            case 40...47:
                state.background = TorwaechterTheme.ansi16Color(index: code - 40, scheme: scheme)
            case 49:
                state.background = nil
            case 90...97:
                state.foreground = TorwaechterTheme.ansi16Color(index: code - 90 + 8, scheme: scheme)
            case 100...107:
                state.background = TorwaechterTheme.ansi16Color(index: code - 100 + 8, scheme: scheme)
            case 38, 48:
                let isForeground = (code == 38)
                if i + 1 < tokens.count {
                    let mode = tokens[i + 1]
                    if mode == 5, i + 2 < tokens.count {
                        let color = xterm256Color(tokens[i + 2], scheme: scheme)
                        if isForeground { state.foreground = color } else { state.background = color }
                        i += 2
                    } else if mode == 2, i + 4 < tokens.count {
                        let r = max(0, min(255, tokens[i + 2]))
                        let g = max(0, min(255, tokens[i + 3]))
                        let b = max(0, min(255, tokens[i + 4]))
                        let color = Color(
                            red: Double(r) / 255.0,
                            green: Double(g) / 255.0,
                            blue: Double(b) / 255.0
                        )
                        if isForeground { state.foreground = color } else { state.background = color }
                        i += 4
                    }
                }
            default:
                break
            }
            i += 1
        }
    }

    static func xterm256Color(_ index: Int, scheme: ColorScheme) -> Color {
        let clamped = max(0, min(255, index))
        if clamped < 16 {
            return TorwaechterTheme.ansi16Color(index: clamped, scheme: scheme)
        }
        if clamped < 232 {
            let offset = clamped - 16
            let rLevel = offset / 36
            let gLevel = (offset % 36) / 6
            let bLevel = offset % 6
            let levels: [Double] = [0.0, 95.0 / 255.0, 135.0 / 255.0, 175.0 / 255.0, 215.0 / 255.0, 1.0]
            return Color(red: levels[rLevel], green: levels[gLevel], blue: levels[bLevel])
        }
        // Grayscale ramp 232...255 (8, 18, ..., 238)
        let gray = Double(8 + (clamped - 232) * 10) / 255.0
        return Color(red: gray, green: gray, blue: gray)
    }

    private static func styledFragment(
        _ text: String,
        state: SGRState,
        palette: SyntaxPalette,
        consoleBg: Color,
        scheme: ColorScheme,
        highlightSemantics: Bool,
        startsAtLineBoundary: Bool
    ) -> AttributedString {
        var attributed = AttributedString(text)

        let baseFg: Color = {
            if state.isInverse {
                return state.background ?? consoleBg
            }
            if let fg = state.foreground {
                return state.isDim ? fg.opacity(0.62) : fg
            }
            return state.isDim ? palette.consoleDimFg : palette.consoleDefaultFg
        }()

        attributed.foregroundColor = baseFg

        if state.isInverse {
            attributed.backgroundColor = state.foreground ?? palette.consoleDefaultFg
        } else if let bg = state.background {
            attributed.backgroundColor = bg
        }

        if state.isBold && state.isItalic {
            attributed.font = .system(size: 11.5, design: .monospaced).bold().italic()
        } else if state.isBold {
            attributed.font = .system(size: 11.5, design: .monospaced).bold()
        } else if state.isItalic {
            attributed.font = .system(size: 11.5, design: .monospaced).italic()
        }

        if state.isUnderline {
            attributed.underlineStyle = .single
        }

        if highlightSemantics && !state.hasExplicitColor && !state.isDim {
            applySemanticConsoleHighlights(
                to: &attributed,
                rawText: text,
                palette: palette,
                scheme: scheme,
                startsAtLineBoundary: startsAtLineBoundary
            )
        }

        return attributed
    }

    private static func applySemanticConsoleHighlights(
        to attributed: inout AttributedString,
        rawText: String,
        palette: SyntaxPalette,
        scheme: ColorScheme,
        startsAtLineBoundary: Bool
    ) {
        let nsText = rawText as NSString
        let fullRange = NSRange(location: 0, length: nsText.length)

        // Helper to apply color/font over regex matches cleanly
        func styleMatches(_ pattern: String, color: Color, bold: Bool = false, underline: Bool = false) {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return }
            for match in regex.matches(in: rawText, options: [], range: fullRange) {
                guard let strRange = Range(match.range, in: rawText),
                      let attrRange = Range(strRange, in: attributed) else { continue }
                attributed[attrRange].foregroundColor = color
                if bold {
                    attributed[attrRange].font = .system(size: 11.5, design: .monospaced).bold()
                }
                if underline {
                    attributed[attrRange].underlineStyle = .single
                }
            }
        }

        // Command prompt lines (`$ ...`)
        let promptPattern = startsAtLineBoundary ? #"(?m)^\$ .*"# : #"(?m)(?<=\n)\$ .*"#
        styleMatches(promptPattern, color: palette.key, bold: true)

        // Process lifecycle lines (`[Process exited ...]`, `[Failed to launch: ...]`)
        styleMatches(#"\[Process exited[^\]]*\]"#, color: palette.consoleDimFg, bold: false)
        styleMatches(#"\[Failed to launch:[^\]]*\]"#, color: palette.logError, bold: true)

        // Proxy environment variables & loopback address markers
        styleMatches(
            #"\b(?:HTTP_PROXY|HTTPS_PROXY|ANTHROPIC_BASE_URL|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE)\b"#,
            color: palette.boolean,
            bold: true
        )
        styleMatches(#"\b127\.0\.0\.1:\d{2,5}\b"#, color: TorwaechterTheme.categoryColor("configuration", scheme: scheme), bold: true)

        // URLs (`http://...` / `https://...`)
        styleMatches(#"https?://[^\s"'`<>\]\)]+"#, color: palette.logURL, underline: true)

        // Log severity tokens
        styleMatches(#"\b(?:ERROR|FATAL)\b"#, color: palette.logError, bold: true)
        styleMatches(#"\b(?:WARN|WARNING)\b"#, color: palette.logWarn, bold: true)
        styleMatches(#"\bINFO\b"#, color: palette.logInfo, bold: true)
        styleMatches(#"\bDEBUG\b"#, color: palette.logDebug, bold: false)
    }

    static func applySearchHighlight(
        to attributed: inout AttributedString,
        query: String,
        background: Color
    ) {
        let plain = String(attributed.characters)
        guard !query.isEmpty, !plain.isEmpty else { return }
        var searchStart = plain.startIndex
        while searchStart < plain.endIndex,
              let found = plain.range(of: query, options: [.caseInsensitive], range: searchStart..<plain.endIndex) {
            if let attrRange = Range(found, in: attributed) {
                attributed[attrRange].backgroundColor = background
            }
            searchStart = found.upperBound
        }
    }

    static func matchCount(in plainText: String, query: String) -> Int {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !plainText.isEmpty else { return 0 }
        var count = 0
        var searchStart = plainText.startIndex
        while searchStart < plainText.endIndex,
              let found = plainText.range(of: trimmed, options: [.caseInsensitive], range: searchStart..<plainText.endIndex) {
            count += 1
            searchStart = found.upperBound
        }
        return count
    }
}

// MARK: - JSON, SSE & Filter Query Syntax Highlighter

enum JSONSyntaxHighlighter {
    struct HighlightedLine: Identifiable, Sendable {
        let number: Int
        let rawText: String
        let attributed: AttributedString

        var id: Int { number }
    }

    static func highlight(
        _ json: String,
        scheme: ColorScheme,
        searchQuery: String = ""
    ) -> AttributedString {
        guard !json.isEmpty else { return AttributedString() }
        let lines = json.split(separator: "\n", omittingEmptySubsequences: false)
        let palette = SyntaxPalette.forScheme(scheme)
        var combined = AttributedString()
        for (idx, line) in lines.enumerated() {
            if idx > 0 { combined += AttributedString("\n") }
            combined += highlightSingleLine(String(line), palette: palette, searchQuery: searchQuery)
        }
        return combined
    }

    static func highlightLines(
        _ json: String,
        scheme: ColorScheme,
        searchQuery: String = ""
    ) -> [HighlightedLine] {
        guard !json.isEmpty else { return [] }
        let palette = SyntaxPalette.forScheme(scheme)
        let rawLines = json.split(separator: "\n", omittingEmptySubsequences: false)
        return rawLines.enumerated().map { index, sub in
            let text = String(sub)
            return HighlightedLine(
                number: index + 1,
                rawText: text,
                attributed: highlightSingleLine(text, palette: palette, searchQuery: searchQuery)
            )
        }
    }

    /// Filter Query Syntax Highlighter helper (reusable by App.swift filter bar).
    static func highlightFilterQuery(_ query: String, scheme: ColorScheme) -> AttributedString {
        guard !query.isEmpty else { return AttributedString() }
        let palette = SyntaxPalette.forScheme(scheme)
        let chars = Array(query)
        let count = chars.count
        var i = 0
        var out = AttributedString()
        let operators: Set<String> = ["==", "!=", ">=", "<=", ">", "<", "matches", "contains", "~="]
        let combinators: Set<String> = ["and", "or", "not"]
        var expectingValue = false

        while i < count {
            let ch = chars[i]
            if ch.isWhitespace {
                let start = i
                while i < count && chars[i].isWhitespace { i += 1 }
                out += AttributedString(String(chars[start..<i]))
                continue
            }

            if ch == "\"" || ch == "'" {
                let quote = ch
                let start = i
                i += 1
                while i < count {
                    if chars[i] == "\\" && i + 1 < count {
                        i += 2
                        continue
                    }
                    if chars[i] == quote {
                        i += 1
                        break
                    }
                    i += 1
                }
                var frag = AttributedString(String(chars[start..<i]))
                frag.foregroundColor = palette.string
                out += frag
                expectingValue = false
                continue
            }

            if ch == "(" || ch == ")" {
                var frag = AttributedString(String(ch))
                frag.foregroundColor = palette.punctuation
                out += frag
                i += 1
                continue
            }

            let start = i
            while i < count && !chars[i].isWhitespace && chars[i] != "(" && chars[i] != ")" {
                i += 1
            }
            let token = String(chars[start..<i])
            let lower = token.lowercased()
            var frag = AttributedString(token)

            if combinators.contains(lower) {
                frag.foregroundColor = palette.punctuation
                frag.font = .system(.body, design: .monospaced).bold()
                expectingValue = false
            } else if operators.contains(lower) {
                frag.foregroundColor = palette.boolean
                expectingValue = true
            } else if expectingValue {
                if isNumberOrDurationToken(token) {
                    frag.foregroundColor = palette.number
                } else {
                    frag.foregroundColor = palette.string
                }
                expectingValue = false
            } else {
                frag.foregroundColor = palette.key
            }
            out += frag
        }

        return out
    }

    private static func isNumberOrDurationToken(_ token: String) -> Bool {
        let stripped = token.hasSuffix("ms") ? String(token.dropLast(2))
            : (token.hasSuffix("s") ? String(token.dropLast()) : token)
        guard !stripped.isEmpty else { return false }
        return Double(stripped) != nil
    }

    private static func highlightSingleLine(
        _ line: String,
        palette: SyntaxPalette,
        searchQuery: String
    ) -> AttributedString {
        guard !line.isEmpty else { return AttributedString() }

        // Handle SSE directives (`event:`, `data:`, `id:`, `retry:`, `: comment`) gracefully
        let trimmedLeading = line.drop(while: { $0 == " " || $0 == "\t" })
        let leadingPrefix = String(line.prefix(line.count - trimmedLeading.count))

        if trimmedLeading.hasPrefix(":") {
            var frag = AttributedString(line)
            frag.foregroundColor = palette.consoleDimFg
            applySearchIfNeeded(&frag, query: searchQuery, bg: palette.searchMatchBg)
            return frag
        }

        let ssePrefixes = ["event:", "data:", "id:", "retry:"]
        for prefix in ssePrefixes where trimmedLeading.hasPrefix(prefix) {
            var out = AttributedString(leadingPrefix)
            var directive = AttributedString(prefix)
            directive.foregroundColor = palette.boolean
            directive.font = .system(size: 11.5, design: .monospaced).bold()
            out += directive

            let remainder = String(trimmedLeading.dropFirst(prefix.count))
            if prefix == "data:" {
                let afterSpaces = remainder.drop(while: { $0 == " " || $0 == "\t" })
                let spacePrefix = String(remainder.prefix(remainder.count - afterSpaces.count))
                out += AttributedString(spacePrefix)
                let payload = String(afterSpaces)
                if payload.hasPrefix("{") || payload.hasPrefix("[") || payload.hasPrefix("\"") {
                    out += highlightJSONTokens(payload, palette: palette)
                } else if payload == "[DONE]" {
                    var doneFrag = AttributedString(payload)
                    doneFrag.foregroundColor = palette.null
                    doneFrag.font = .system(size: 11.5, design: .monospaced).bold()
                    out += doneFrag
                } else {
                    var valFrag = AttributedString(payload)
                    valFrag.foregroundColor = palette.string
                    out += valFrag
                }
            } else {
                var valFrag = AttributedString(remainder)
                valFrag.foregroundColor = (prefix == "retry:") ? palette.number : palette.key
                out += valFrag
            }

            applySearchIfNeeded(&out, query: searchQuery, bg: palette.searchMatchBg)
            return out
        }

        var attributed = highlightJSONTokens(line, palette: palette)
        applySearchIfNeeded(&attributed, query: searchQuery, bg: palette.searchMatchBg)
        return attributed
    }

    private static func highlightJSONTokens(_ text: String, palette: SyntaxPalette) -> AttributedString {
        let chars = Array(text)
        let count = chars.count
        var i = 0
        var out = AttributedString()

        while i < count {
            let ch = chars[i]

            if ch.isWhitespace {
                let start = i
                while i < count && chars[i].isWhitespace { i += 1 }
                out += AttributedString(String(chars[start..<i]))
                continue
            }

            // Quoted string literal (either object key or string value / sentinel)
            if ch == "\"" {
                let start = i
                i += 1
                while i < count {
                    if chars[i] == "\\" && i + 1 < count {
                        i += 2
                        continue
                    }
                    if chars[i] == "\"" {
                        i += 1
                        break
                    }
                    i += 1
                }
                let rawLiteral = String(chars[start..<i])

                // Peek ahead skipping whitespace to check whether this string is a JSON object key
                var peek = i
                while peek < count && chars[peek].isWhitespace { peek += 1 }
                let isKey = (peek < count && chars[peek] == ":")

                var frag = AttributedString(rawLiteral)
                if isKey {
                    frag.foregroundColor = palette.key
                } else if rawLiteral == "\"[redacted]\"" {
                    frag.foregroundColor = palette.redactedFg
                    frag.backgroundColor = palette.redactedBg
                    frag.font = .system(size: 11.5, design: .monospaced).bold()
                } else if rawLiteral == "\"[withheld]\"" {
                    frag.foregroundColor = palette.withheldFg
                    frag.backgroundColor = palette.withheldBg
                    frag.font = .system(size: 11.5, design: .monospaced).bold()
                } else {
                    frag.foregroundColor = palette.string
                }
                out += frag
                continue
            }

            // Structural punctuation
            if ch == "{" || ch == "}" || ch == "[" || ch == "]" || ch == ":" || ch == "," {
                var frag = AttributedString(String(ch))
                frag.foregroundColor = palette.punctuation
                out += frag
                i += 1
                continue
            }

            // Numbers
            if ch == "-" || ch.isNumber {
                let start = i
                if chars[i] == "-" { i += 1 }
                while i < count && (chars[i].isNumber || chars[i] == "." || chars[i] == "e" || chars[i] == "E" || chars[i] == "+" || chars[i] == "-") {
                    if (chars[i] == "+" || chars[i] == "-") && i > start && chars[i - 1] != "e" && chars[i - 1] != "E" {
                        break
                    }
                    i += 1
                }
                var frag = AttributedString(String(chars[start..<i]))
                frag.foregroundColor = palette.number
                out += frag
                continue
            }

            // Keywords (true, false, null) or bareword fallback
            if ch.isLetter || ch == "_" {
                let start = i
                while i < count && (chars[i].isLetter || chars[i].isNumber || chars[i] == "_" || chars[i] == "-") {
                    i += 1
                }
                let word = String(chars[start..<i])
                var frag = AttributedString(word)
                switch word {
                case "true", "false":
                    frag.foregroundColor = palette.boolean
                    frag.font = .system(size: 11.5, design: .monospaced).bold()
                case "null":
                    frag.foregroundColor = palette.null
                    frag.font = .system(size: 11.5, design: .monospaced).italic()
                default:
                    frag.foregroundColor = palette.consoleDefaultFg
                }
                out += frag
                continue
            }

            // Unrecognized character fallback
            var frag = AttributedString(String(ch))
            frag.foregroundColor = palette.consoleDefaultFg
            out += frag
            i += 1
        }

        return out
    }

    private static func applySearchIfNeeded(_ attributed: inout AttributedString, query: String, bg: Color) {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        ANSIRenderer.applySearchHighlight(to: &attributed, query: trimmed, background: bg)
    }
}

/// Top-level convenience helper matching `highlightFilterQuery(_:scheme:)` for reuse across views.
func highlightFilterQuery(_ query: String, scheme: ColorScheme) -> AttributedString {
    JSONSyntaxHighlighter.highlightFilterQuery(query, scheme: scheme)
}

// MARK: - Live Traffic Log Single-Line Formatter

enum TrafficLogFormatter {
    static func formatTimestamp(_ ms: Int) -> String {
        guard ms > 0 else { return "--:--:--.---" }
        let seconds = Double(ms) / 1000.0
        let date = Date(timeIntervalSince1970: seconds)
        let comps = Calendar.current.dateComponents([.hour, .minute, .second], from: date)
        let hour = comps.hour ?? 0
        let minute = comps.minute ?? 0
        let second = comps.second ?? 0
        let millis = abs(ms % 1000)
        return String(format: "%02d:%02d:%02d.%03d", hour, minute, second, millis)
    }

    static func truncatedPath(_ path: String, maxLength: Int = 52) -> String {
        guard !path.isEmpty else { return "" }
        if path.count <= maxLength { return path }
        let keep = max(8, maxLength - 1)
        return String(path.prefix(keep)) + "…"
    }

    static func statusToken(for row: Row) -> String {
        let tier = row.visibilityTier
        if tier == .tlsFailed { return "TLS" }
        if tier == .tunnelError { return "ERR" }
        if row.status <= 0 { return "TUN" }
        return String(row.status)
    }

    static func tagText(for row: Row) -> String? {
        if let tls = row.tlsFailure, !tls.isEmpty {
            return "[TLS: \(tls)]"
        }
        if let tf = row.tunnelFailure {
            return "[\(tf.kind): \(tf.side)]"
        }
        if !row.findings.isEmpty {
            let cat = row.primaryCategory
            let countSuffix = row.findings.count > 1 ? " · \(row.findings.count)" : ""
            return "[\(cat)\(countSuffix)]"
        }
        if row.visibilityTier == .opaqueTunnel {
            return "[tunnel]"
        }
        return nil
    }

    static func plainText(_ row: Row, maxPathLength: Int = 52) -> String {
        let ts = formatTimestamp(row.time)
        let method = row.method.uppercased().padding(toLength: 7, withPad: " ", startingAt: 0)
        let status = statusToken(for: row).padding(toLength: 3, withPad: " ", startingAt: 0)
        let path = truncatedPath(row.path, maxLength: maxPathLength)
        let target = "\(row.host)\(path)"
        let bytes = "↑\(ByteFormatter.format(row.requestBytes)) ↓\(ByteFormatter.format(row.responseBytes))"
        let latency = "\(row.duration)ms"
        if let tag = tagText(for: row) {
            return "\(ts)  \(method) \(status)  \(target)  \(bytes)  \(latency)  \(tag)"
        }
        return "\(ts)  \(method) \(status)  \(target)  \(bytes)  \(latency)"
    }

    static func format(_ row: Row, scheme: ColorScheme, maxPathLength: Int = 52) -> AttributedString {
        let palette = SyntaxPalette.forScheme(scheme)
        var out = AttributedString()

        // 1. Timestamp HH:mm:ss.SSS
        var ts = AttributedString(formatTimestamp(row.time) + "  ")
        ts.foregroundColor = palette.logTimestamp
        out += ts

        // 2. Method (fixed-width monospaced column)
        let paddedMethod = row.method.uppercased().padding(toLength: 7, withPad: " ", startingAt: 0)
        var methodFrag = AttributedString(paddedMethod + " ")
        methodFrag.foregroundColor = TorwaechterTheme.methodColor(row.method, scheme: scheme)
        methodFrag.font = .system(size: 11.5, design: .monospaced).bold()
        out += methodFrag

        // 3. Status code / failure marker
        let statusStr = statusToken(for: row).padding(toLength: 3, withPad: " ", startingAt: 0)
        var statusFrag = AttributedString(statusStr + "  ")
        statusFrag.foregroundColor = TorwaechterTheme.statusColor(row.status, tier: row.visibilityTier, scheme: scheme)
        statusFrag.font = .system(size: 11.5, design: .monospaced).bold()
        out += statusFrag

        // 4. Host + truncated path
        var hostFrag = AttributedString(row.host)
        hostFrag.foregroundColor = palette.consoleDefaultFg
        hostFrag.font = .system(size: 11.5, design: .monospaced).weight(.semibold)
        out += hostFrag

        let path = truncatedPath(row.path, maxLength: maxPathLength)
        if !path.isEmpty {
            var pathFrag = AttributedString(path)
            pathFrag.foregroundColor = palette.logURL
            out += pathFrag
        }

        // 5. Directional bytes (↑/↓)
        var bytesFrag = AttributedString("  ↑\(ByteFormatter.format(row.requestBytes)) ↓\(ByteFormatter.format(row.responseBytes))")
        bytesFrag.foregroundColor = palette.consoleDimFg
        out += bytesFrag

        // 6. Latency
        var latFrag = AttributedString("  \(row.duration)ms")
        latFrag.foregroundColor = TorwaechterTheme.latencyColor(ms: row.duration, scheme: scheme)
        latFrag.font = .system(size: 11.5, design: .monospaced).weight(.medium)
        out += latFrag

        // 7. Privacy category / finding or TLS/tunnel failure marker
        if let tag = tagText(for: row) {
            var tagFrag = AttributedString("  \(tag)")
            if row.visibilityTier == .tlsFailed || row.visibilityTier == .tunnelError {
                tagFrag.foregroundColor = palette.logError
                tagFrag.font = .system(size: 11.5, design: .monospaced).bold()
            } else if !row.findings.isEmpty {
                tagFrag.foregroundColor = TorwaechterTheme.categoryColor(row.primaryCategory, scheme: scheme)
                tagFrag.font = .system(size: 11.5, design: .monospaced).weight(.semibold)
            } else {
                tagFrag.foregroundColor = palette.consoleDimFg
            }
            out += tagFrag
        }

        return out
    }
}
