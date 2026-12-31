import Foundation
import SwiftUI

struct Row: Identifiable, Sendable {
    let id, session, host, method, path, coverage, details: String
    let status, duration: Int
    static func decode(_ data: Data) throws -> [Row] {
        var seen = [String:Int]()
        return try data.split(separator: 10).map { line in
            guard let obj = try JSONSerialization.jsonObject(with: Data(line)) as? [String:Any],
                  let session = obj["session"] as? String, let host = obj["host"] as? String,
                  let time = obj["time"] as? Int, let method = obj["method"] as? String else {
                throw CocoaError(.fileReadCorruptFile)
            }
            let key = "\(session)-\(time)-\(host)-\(method)"
            seen[key, default: 0] += 1
            let detail = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted,.sortedKeys,.withoutEscapingSlashes])
            return Row(id: "\(key)-\(seen[key]!)", session: session, host: host, method: method,
                       path: obj["path"] as? String ?? "", coverage: obj["coverage"] as? String ?? "",
                       details: String(decoding: detail, as: UTF8.self),
                       status: obj["status"] as? Int ?? 0, duration: obj["duration_ms"] as? Int ?? 0)
        }
    }
}

enum Engine {
    static var executable: URL {
        let local = Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent("torwaechter-cli")
        if FileManager.default.isExecutableFile(atPath: local.path) { return local }
        return URL(filePath: FileManager.default.currentDirectoryPath).appending(path: "target/debug/torwaechter")
    }
    static var directory: URL {
        URL.applicationSupportDirectory.appending(path: "Torwaechter", directoryHint: .isDirectory)
    }
    static var db: URL { directory.appending(path: "sessions.db") }
    static func command(_ args: [String]) -> Process {
        let p = Process()
        p.executableURL = executable
        p.arguments = ["--db",db.path] + args
        return p
    }
    static func read(_ args: [String]) throws -> Data {
        let p = command(args)
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        try p.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else {
            throw NSError(domain:"Torwaechter", code:1, userInfo:[NSLocalizedDescriptionKey:String(decoding:data.prefix(500),as:UTF8.self)])
        }
        return data
    }
}

enum AppearanceMode: String, CaseIterable, Sendable {
    case system, light, dark

    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    var title: String {
        switch self {
        case .system: "System"
        case .light: "Light"
        case .dark: "Dark"
        }
    }

    var systemImage: String {
        switch self {
        case .system: "circle.lefthalf.filled"
        case .light: "sun.max"
        case .dark: "moon"
        }
    }

    func toggled(from active: ColorScheme) -> AppearanceMode {
        switch self {
        case .light: .dark
        case .dark: .light
        case .system: active == .dark ? .light : .dark
        }
    }
}

@MainActor final class Recorder: ObservableObject {
    @Published var rows: [Row] = []
    @Published var running = false
    @Published var paused = false
    @Published var message = "Ready"
    @Published var filter = ""
    @Published var error = ""
    @Published var profile = UserDefaults.standard.string(forKey:"defaultProfile") ?? "audit"
    @Published var appLabel = ""
    @Published var rootURL: URL?
    @Published var expires: Date?
    func loadProfile(for label:String) {
        let defaults=UserDefaults.standard
        profile = defaults.string(forKey:"profile."+label) ?? defaults.string(forKey:"defaultProfile") ?? "audit"
        redactions=defaults.string(forKey:"redact."+label) ?? defaults.string(forKey:"defaultRedact") ?? ""
        include=defaults.string(forKey:"include."+label) ?? defaults.string(forKey:"defaultInclude") ?? ""
    }
    func rememberProfile() {
        let defaults=UserDefaults.standard
        defaults.set(profile,forKey:appLabel.isEmpty ? "defaultProfile":"profile."+appLabel)
        defaults.set(redactions,forKey:appLabel.isEmpty ? "defaultRedact":"redact."+appLabel)
        defaults.set(include,forKey:appLabel.isEmpty ? "defaultInclude":"include."+appLabel)
    }
    func clearPublicRoot() {
        if let rootURL { try? FileManager.default.removeItem(at: rootURL) }
        rootURL=nil
        expires=nil
    }
    @Published var redactions = ""
    @Published var include = ""
    @Published var hosts = ""
    @Published var port = "8877"
    @Published var selected: String?
    @Published var session: String?
    @Published var saved = UserDefaults.standard.stringArray(forKey:"filters") ?? []
    @Published var appearance = AppearanceMode(rawValue: UserDefaults.standard.string(forKey:"appearance") ?? "") ?? .system {
        didSet { UserDefaults.standard.set(appearance.rawValue, forKey:"appearance") }
    }
    func toggleAppearance(current: ColorScheme) {
        appearance = appearance.toggled(from: current)
    }
    var current: Row? { rows.first { $0.id == selected } }
    private var child: Process?
    private var reading = false
    private var lastQuery: String?
    private var lastWrite: Date?
    func start() {
        guard child == nil else { return }
        do {
            try FileManager.default.createDirectory(at: Engine.directory, withIntermediateDirectories: true, attributes: [.posixPermissions:0o700])
            clearPublicRoot()
            var args = ["record","--port",port,"--profile",profile]
            if !redactions.isEmpty { args += ["--redact",redactions] }
            if profile == "custom" && !include.isEmpty { args += ["--include",include] }
            if !hosts.isEmpty {
                let root = Engine.directory.appending(path: UUID().uuidString + ".pem")
                rootURL=root
                expires=Date().addingTimeInterval(86400)
                args += ["--inspect",hosts,"--ca-out",root.path]
                message = "Client trust file  \(root.path)"
            } else { message = "HTTPS tunnels only" }
            let p = Engine.command(args)
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
                let data = handle.availableData
                if data.isEmpty { handle.readabilityHandler = nil; return }
                let line = String(decoding:data,as:UTF8.self)
                Task { @MainActor in
                    if let obj = try? JSONSerialization.jsonObject(with:data) as? [String:Any],
                       let port = obj["port"] as? Int {
                        self?.port = String(port)
                        self?.running = true
                    } else { self?.error = line }
                }
            }
            p.terminationHandler = { [weak self] process in
                Task { @MainActor in
                    self?.clearPublicRoot()
                    self?.child = nil
                    self?.running = false
                    self?.message = process.terminationStatus == 0 ? "Stopped" : "Recording failed"
                    await self?.reload()
                }
            }
            self.error = ""
            try p.run()
            child = p
        } catch { self.error = error.localizedDescription }
    }
    func stop() { if child?.isRunning == true { child?.interrupt() } }
    func shutdown() { stop(); child?.waitUntilExit(); clearPublicRoot() }
    func reload() async {
        guard !reading, !paused, FileManager.default.fileExists(atPath:Engine.db.path) else { return }
        let modified = try? Engine.db.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
        if lastQuery == filter && modified == lastWrite { return }
        reading = true
        defer { reading = false }
        let query = filter
        do {
            let result = try await Task.detached {
                try Row.decode(Engine.read(["list","--limit","250","--filter",query]))
            }.value
            if query == filter { rows = result; lastQuery=query; lastWrite=modified }
        } catch { self.error = error.localizedDescription }
    }
    func save() {
        guard !filter.isEmpty, !saved.contains(filter) else { return }
        saved.append(filter)
        UserDefaults.standard.set(saved, forKey:"filters")
    }
}
