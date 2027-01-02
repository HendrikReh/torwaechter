import AppKit
import Darwin
import SwiftUI

// MARK: - About Metadata & Technical Details

struct AboutRow: Identifiable, Sendable, Equatable {
    let id: String
    let label: String
    let value: String

    init(label: String, value: String) {
        self.id = label
        self.label = label
        self.value = value
    }
}

struct AboutLink: Identifiable, Sendable, Equatable {
    let id: String
    let label: String
    let text: String
    let url: URL
    let bundledResource: String?
}

enum AboutInfo {
    static let appName = "Torwächter"
    static let fallbackVersion = "0.4.0"
    static let tagline = "Local, consent-based HTTP and HTTPS privacy inspector for macOS apps you control."
    static let copyright = "Copyright © 2026 Hendrik Reh"
    static let terms = "Licensed under the Apache License, Version 2.0, without warranty."
    static let builtWith = "Rust, SwiftUI, hyper 1.13.1, rustls 0.23.49, rusqlite 0.44.0 (SQLCipher) and wasmi 0.46.0"
    static let thanks = "Made with open source: hyper, rustls, rcgen, rusqlite/SQLCipher and wasmi."

    static let links: [AboutLink] = [
        AboutLink(
            id: "website",
            label: "Website",
            text: "hendrikreh.github.io/torwaechter",
            url: URL(string: "https://hendrikreh.github.io/torwaechter/")!,
            bundledResource: nil
        ),
        AboutLink(
            id: "source",
            label: "Source",
            text: "github.com/HendrikReh/torwaechter",
            url: URL(string: "https://github.com/HendrikReh/torwaechter")!,
            bundledResource: nil
        ),
        AboutLink(
            id: "license",
            label: "License",
            text: "Apache License 2.0",
            url: URL(string: "https://github.com/HendrikReh/torwaechter/blob/master/LICENSE")!,
            bundledResource: "LICENSE"
        ),
        AboutLink(
            id: "docs",
            label: "Documentation",
            text: "User guide and reference",
            url: URL(string: "https://hendrikreh.github.io/torwaechter/guide.html")!,
            bundledResource: "README.md"
        )
    ]

    static var appVersion: String {
        if let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
           !short.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return short
        }
        return fallbackVersion
    }

    static func parseSourceCommit(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 40,
              trimmed.unicodeScalars.allSatisfy({
                  ($0.value >= 48 && $0.value <= 57) ||
                  ($0.value >= 65 && $0.value <= 70) ||
                  ($0.value >= 97 && $0.value <= 102)
              }) else {
            return nil
        }
        return String(trimmed.prefix(12))
    }

    static var sourceCommit: String? {
        parseSourceCommit(Bundle.main.infoDictionary?["TorwaechterSourceCommit"] as? String)
    }

    static func systemDescription() -> String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        let version = v.patchVersion > 0
            ? "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
            : "\(v.majorVersion).\(v.minorVersion)"
        #if arch(arm64)
        let arch = "Apple silicon"
        #elseif arch(x86_64)
        let arch = "Intel"
        #else
        let arch = "macOS"
        #endif
        return "macOS \(version), \(arch)"
    }

    static func hardwareDescription() -> String {
        var size = 0
        guard sysctlbyname("machdep.cpu.brand_string", nil, &size, nil, 0) == 0, size > 1 else {
            return "Metal"
        }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname("machdep.cpu.brand_string", &buffer, &size, nil, 0) == 0 else {
            return "Metal"
        }
        let brand = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if brand.hasPrefix("Apple") {
            return "\(brand), Metal"
        }
        return brand.isEmpty ? "Metal" : "\(brand), Metal"
    }

    static func abbreviatedPath(_ path: String, homeDirectory: String = NSHomeDirectory()) -> String {
        if path == homeDirectory { return "~" }
        if path.hasPrefix(homeDirectory + "/") {
            return "~" + path.dropFirst(homeDirectory.count)
        }
        return path
    }

    /// Works without the CLI engine, because the version matters most when something else does not work.
    static func rows(
        cliVersion: String?,
        sourceCommit: String? = AboutInfo.sourceCommit,
        dataFolder: String = Engine.directory.path
    ) -> [AboutRow] {
        var items: [AboutRow] = [
            AboutRow(label: "System", value: systemDescription()),
            AboutRow(label: "Hardware", value: hardwareDescription())
        ]
        if let sourceCommit {
            items.append(AboutRow(label: "Source commit", value: sourceCommit))
        }
        items.append(AboutRow(label: "CLI engine", value: cliVersion ?? "Not available"))
        items.append(AboutRow(label: "Built with", value: builtWith))
        items.append(AboutRow(label: "Data folder", value: abbreviatedPath(dataFolder)))
        return items
    }

    static func formattedDetails(version: String = appVersion, rows: [AboutRow]) -> String {
        var lines = ["\(appName) \(version)"]
        for row in rows {
            lines.append("\(row.label): \(row.value)")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func packagedResourceURL(named filename: String, bundleURL: URL = Bundle.main.bundleURL) -> URL? {
        guard bundleURL.pathExtension == "app" else { return nil }
        let file = bundleURL.appending(path: "Contents/Resources/\(filename)")
        return FileManager.default.isReadableFile(atPath: file.path) ? file : nil
    }

    @MainActor static func open(_ link: AboutLink) {
        if let resource = link.bundledResource,
           let localFile = packagedResourceURL(named: resource) {
            NSWorkspace.shared.open(localFile)
            return
        }
        NSWorkspace.shared.open(link.url)
    }

    static func probeCLIVersion() -> String? {
        guard let data = try? Engine.runCLI(["--version"]) else { return nil }
        let text = String(decoding: data, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }
}

// MARK: - Vector Torwächter Emblem (Matches branding/torwaechter-logo.svg)

struct TorwaechterLogoMark: View {
    var size: CGFloat = 72

    var body: some View {
        Canvas { context, canvasSize in
            let scale = min(canvasSize.width, canvasSize.height) / 120.0
            context.scaleBy(x: scale, y: scale)

            let bg = Path(roundedRect: CGRect(x: 0, y: 0, width: 120, height: 120), cornerRadius: 26)
            context.fill(bg, with: .color(Color(red: 0x0b / 255, green: 0x22 / 255, blue: 0x33 / 255)))

            // Outer gate archway
            var outerArch = Path()
            outerArch.move(to: CGPoint(x: 26, y: 96))
            outerArch.addLine(to: CGPoint(x: 26, y: 56))
            outerArch.addArc(
                center: CGPoint(x: 60, y: 56),
                radius: 34,
                startAngle: .degrees(180),
                endAngle: .degrees(0),
                clockwise: false
            )
            outerArch.addLine(to: CGPoint(x: 94, y: 96))
            context.fill(outerArch, with: .color(Color(red: 0x15 / 255, green: 0x40 / 255, blue: 0x5f / 255)))
            context.stroke(
                outerArch,
                with: .color(Color(red: 0x4a / 255, green: 0xa8 / 255, blue: 0xe0 / 255)),
                style: StrokeStyle(lineWidth: 5, lineCap: .round, lineJoin: .round)
            )

            // Left lit gate pillar
            var leftPillar = Path()
            leftPillar.move(to: CGPoint(x: 26, y: 96))
            leftPillar.addLine(to: CGPoint(x: 26, y: 56))
            leftPillar.addArc(
                center: CGPoint(x: 60, y: 56),
                radius: 34,
                startAngle: .degrees(180),
                endAngle: .degrees(270),
                clockwise: false
            )
            leftPillar.addLine(to: CGPoint(x: 60, y: 96))
            leftPillar.closeSubpath()
            context.fill(leftPillar, with: .color(Color(red: 0x8b / 255, green: 0xd3 / 255, blue: 0xff / 255).opacity(0.22)))

            var leftEdge = Path()
            leftEdge.move(to: CGPoint(x: 26, y: 96))
            leftEdge.addLine(to: CGPoint(x: 26, y: 56))
            leftEdge.addArc(
                center: CGPoint(x: 60, y: 56),
                radius: 34,
                startAngle: .degrees(180),
                endAngle: .degrees(270),
                clockwise: false
            )
            context.stroke(
                leftEdge,
                with: .color(Color(red: 0x8b / 255, green: 0xd3 / 255, blue: 0xff / 255)),
                style: StrokeStyle(lineWidth: 5, lineCap: .round)
            )

            // Inner portal
            var innerPortal = Path()
            innerPortal.move(to: CGPoint(x: 44, y: 96))
            innerPortal.addLine(to: CGPoint(x: 44, y: 60))
            innerPortal.addArc(
                center: CGPoint(x: 60, y: 60),
                radius: 16,
                startAngle: .degrees(180),
                endAngle: .degrees(0),
                clockwise: false
            )
            innerPortal.addLine(to: CGPoint(x: 76, y: 96))
            innerPortal.closeSubpath()
            context.fill(innerPortal, with: .color(Color(red: 0x0b / 255, green: 0x22 / 255, blue: 0x33 / 255)))
            context.stroke(
                innerPortal,
                with: .color(Color(red: 0x8b / 255, green: 0xd3 / 255, blue: 0xff / 255)),
                style: StrokeStyle(lineWidth: 4, lineJoin: .round)
            )

            // Inspection checkpoint beam
            var beam = Path()
            beam.move(to: CGPoint(x: 18, y: 68))
            beam.addLine(to: CGPoint(x: 44, y: 68))
            beam.move(to: CGPoint(x: 76, y: 68))
            beam.addLine(to: CGPoint(x: 102, y: 68))
            context.stroke(
                beam,
                with: .color(Color(red: 0xf3 / 255, green: 0xf9 / 255, blue: 0xfd / 255)),
                style: StrokeStyle(lineWidth: 4.5, lineCap: .round)
            )

            // Amber inspection lens
            let outerLens = Path(ellipseIn: CGRect(x: 50, y: 58, width: 20, height: 20))
            context.fill(outerLens, with: .color(Color(red: 0x0b / 255, green: 0x22 / 255, blue: 0x33 / 255)))
            context.stroke(
                outerLens,
                with: .color(Color(red: 0xff / 255, green: 0xb4 / 255, blue: 0x54 / 255)),
                style: StrokeStyle(lineWidth: 5)
            )
            let innerLens = Path(ellipseIn: CGRect(x: 56.5, y: 64.5, width: 7, height: 7))
            context.fill(innerLens, with: .color(Color(red: 0xff / 255, green: 0xb4 / 255, blue: 0x54 / 255)))

            // Ground threshold
            var threshold = Path()
            threshold.move(to: CGPoint(x: 20, y: 96))
            threshold.addLine(to: CGPoint(x: 100, y: 96))
            context.stroke(
                threshold,
                with: .color(Color(red: 0xf3 / 255, green: 0xf9 / 255, blue: 0xfd / 255)),
                style: StrokeStyle(lineWidth: 5, lineCap: .round)
            )
        }
        .frame(width: size, height: size)
        .accessibilityLabel(AboutInfo.appName)
    }
}

// MARK: - About Dialog View

struct AboutView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var cliVersion: String?
    @State private var probedCLI = false
    @State private var copied = false

    private var rows: [AboutRow] {
        AboutInfo.rows(cliVersion: probedCLI ? cliVersion : "Checking…")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Header: Emblem + Title, Version & Tagline
            HStack(alignment: .center, spacing: 16) {
                TorwaechterLogoMark(size: 72)
                VStack(alignment: .leading, spacing: 3) {
                    Text(AboutInfo.appName)
                        .font(.title2.bold())
                    Text("Version \(AboutInfo.appVersion)")
                        .font(.subheadline.weight(.semibold))
                    Text(AboutInfo.tagline)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }

            // Technical Details & Links Panel
            VStack(alignment: .leading, spacing: 6) {
                ForEach(rows) { row in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(row.label)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .frame(width: 112, alignment: .leading)
                        Text(row.value)
                            .font(.callout)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                Divider()
                    .padding(.vertical, 4)

                ForEach(AboutInfo.links) { link in
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(link.label)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .frame(width: 112, alignment: .leading)
                        Button(link.text) {
                            AboutInfo.open(link)
                        }
                        .buttonStyle(.link)
                        .font(.callout)
                        Spacer(minLength: 0)
                    }
                }
            }
            .padding(14)
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(.separator.opacity(0.6), lineWidth: 1)
            )

            // Copyright, Terms & Open-Source Thanks
            VStack(alignment: .leading, spacing: 4) {
                Text(AboutInfo.copyright)
                    .font(.callout.weight(.semibold))
                Text(AboutInfo.terms)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(AboutInfo.thanks)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            // Footer Actions
            HStack {
                Button {
                    let details = AboutInfo.formattedDetails(rows: rows)
                    ScopedLauncher.copyToPasteboard(details)
                    copied = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copied = false
                    }
                } label: {
                    Label(copied ? "Copied" : "Copy details", systemImage: copied ? "checkmark" : "doc.on.doc")
                }
                .help("Copy the technical details, for example for a problem report")

                Spacer()

                Button("Close") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 580)
        .task {
            let detected = await Task.detached(priority: .utility) {
                AboutInfo.probeCLIVersion()
            }.value
            cliVersion = detected
            probedCLI = true
        }
    }
}
