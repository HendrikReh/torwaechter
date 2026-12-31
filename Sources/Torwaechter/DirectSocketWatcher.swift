import Darwin
import Foundation

// MARK: - Privilege-Free Direct Socket Bypass Models

struct ProcessNode: Sendable, Equatable {
    let pid: pid_t
    let ppid: pid_t
    let name: String
    let path: String
}

enum SocketAddressKind: Sendable, Equatable {
    case loopback
    case unspecified
    case external
}

struct ObservedSocket: Sendable, Equatable {
    let pid: pid_t
    let remotePort: UInt16
    let isTCP: Bool
    let addressKind: SocketAddressKind
}

struct DirectSocketSummary: Sendable, Equatable {
    static let pollingDisclaimer =
        "Polled every 2s via read-only libproc; short-lived sockets between polls can be missed."

    let appName: String
    let matchedPIDCount: Int
    let totalExternal: Int
    let port443Count: Int
    let port53Count: Int
    let otherPortCount: Int
    let sampledAt: Date

    var badgeText: String {
        if totalExternal == 0 {
            return "Direct (unproxied) sockets: 0"
        }
        var parts = ["443: \(port443Count)", "53: \(port53Count)"]
        if otherPortCount > 0 {
            parts.append("other: \(otherPortCount)")
        }
        return "Direct (unproxied) sockets: \(totalExternal) (\(parts.joined(separator: ", ")))"
    }
}

// MARK: - Pure Process-Tree & Socket Analyzer (Unit-Testable)

enum DirectSocketAnalyzer {
    /// Extracts the owning `.app` bundle name from a macOS executable path, if any.
    static func appBundleName(from path: String) -> String? {
        guard let range = path.range(of: ".app/") else {
            if path.hasSuffix(".app") {
                return URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            }
            return nil
        }
        let prefix = String(path[..<range.lowerBound])
        let name = URL(fileURLWithPath: prefix).lastPathComponent
        return name.isEmpty ? nil : name
    }

    /// Normalizes a process node to a friendly app label matching `rust-core` conventions.
    static func normalizedAppName(for node: ProcessNode, processMap: [pid_t: ProcessNode]) -> String {
        var cursor: ProcessNode? = node
        var depth = 0
        while let current = cursor, depth < 16 {
            if let bundle = appBundleName(from: current.path) {
                return bundle
            }
            if current.ppid <= 1 || current.ppid == current.pid { break }
            cursor = processMap[current.ppid]
            depth += 1
        }
        let leaf = (node.path.isEmpty ? node.name : URL(fileURLWithPath: node.path).lastPathComponent)
        if leaf.caseInsensitiveCompare("claude") == .orderedSame {
            return "Claude Code"
        }
        return leaf
    }

    /// Returns all PIDs belonging to `appName`'s process tree (root matches + all descendants),
    /// excluding any PIDs in `excludingPIDs`.
    static func matchingProcessTreePIDs(
        appName: String,
        processes: [ProcessNode],
        excludingPIDs: Set<pid_t> = []
    ) -> Set<pid_t> {
        let needle = appName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !needle.isEmpty else { return [] }

        var byPID: [pid_t: ProcessNode] = [:]
        var childrenByPPID: [pid_t: [pid_t]] = [:]
        for proc in processes {
            byPID[proc.pid] = proc
            childrenByPPID[proc.ppid, default: []].append(proc.pid)
        }

        var roots: Set<pid_t> = []
        for proc in processes where !excludingPIDs.contains(proc.pid) {
            let normApp = normalizedAppName(for: proc, processMap: byPID).lowercased()
            let leaf = URL(fileURLWithPath: proc.path.isEmpty ? proc.name : proc.path)
                .lastPathComponent
                .lowercased()
            let bundle = appBundleName(from: proc.path)?.lowercased()

            let matched: Bool = {
                if normApp == needle { return true }
                if let bundle, bundle == needle { return true }
                if needle == "claude code" {
                    return bundle == nil && (leaf == "claude" || proc.name.lowercased() == "claude")
                }
                if bundle == nil && normApp == leaf {
                    return leaf == needle || proc.name.lowercased() == needle
                }
                return false
            }()

            if matched {
                roots.insert(proc.pid)
            }
        }

        // BFS to include all descendants of matched root processes.
        var result = roots
        var queue = Array(roots)
        while let current = queue.popLast() {
            for child in childrenByPPID[current] ?? [] where !excludingPIDs.contains(child) {
                if result.insert(child).inserted {
                    queue.append(child)
                }
            }
        }
        return result
    }

    static func classifyIPv4(_ addrBigEndian: UInt32) -> SocketAddressKind {
        let hostOrder = UInt32(bigEndian: addrBigEndian)
        if hostOrder == 0 { return .unspecified }
        // 127.0.0.0/8 loopback
        if (hostOrder & 0xFF00_0000) == 0x7F00_0000 { return .loopback }
        return .external
    }

    static func classifyIPv6(_ addr: in6_addr) -> SocketAddressKind {
        var copy = addr
        let bytes = withUnsafeBytes(of: &copy) { Array($0) }
        guard bytes.count == 16 else { return .external }
        let allZero = bytes.allSatisfy { $0 == 0 }
        if allZero { return .unspecified }
        // ::1 loopback
        if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 {
            return .loopback
        }
        // ::ffff:127.x.x.x IPv4-mapped loopback
        if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF {
            if bytes[12] == 127 { return .loopback }
            if bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 && bytes[15] == 0 {
                return .unspecified
            }
        }
        return .external
    }

    static func summarize(
        appName: String,
        matchedPIDs: Set<pid_t>,
        sockets: [ObservedSocket],
        sampledAt: Date = Date()
    ) -> DirectSocketSummary {
        var p443 = 0
        var p53 = 0
        var other = 0
        for sock in sockets {
            guard matchedPIDs.contains(sock.pid),
                  sock.addressKind == .external,
                  sock.remotePort > 0 else { continue }
            switch sock.remotePort {
            case 443: p443 += 1
            case 53: p53 += 1
            default: other += 1
            }
        }
        return DirectSocketSummary(
            appName: appName,
            matchedPIDCount: matchedPIDs.count,
            totalExternal: p443 + p53 + other,
            port443Count: p443,
            port53Count: p53,
            otherPortCount: other,
            sampledAt: sampledAt
        )
    }
}

// MARK: - Live macOS libproc Scanner (Read-Only, Zero Privileges)

enum DirectSocketWatcher {
    /// Scans currently active external TCP/UDP sockets owned by `appName`'s process tree
    /// using read-only `libproc` APIs (`proc_listallpids`, `proc_pidinfo`, `proc_pidfdinfo`, `proc_pidpath`).
    /// Never opens `/dev/bpf`, never performs DNS lookups, never requires root/admin privileges.
    static func scan(appName: String, excludingPIDs: Set<pid_t> = [getpid()]) -> DirectSocketSummary {
        let processes = listProcesses()
        let matchedPIDs = DirectSocketAnalyzer.matchingProcessTreePIDs(
            appName: appName,
            processes: processes,
            excludingPIDs: excludingPIDs
        )
        var observed: [ObservedSocket] = []
        for pid in matchedPIDs {
            observed.append(contentsOf: externalSockets(for: pid))
        }
        return DirectSocketAnalyzer.summarize(
            appName: appName,
            matchedPIDs: matchedPIDs,
            sockets: observed
        )
    }

    private static func listProcesses() -> [ProcessNode] {
        let estimated = proc_listallpids(nil, 0)
        guard estimated > 0 else { return [] }
        let capacity = Int(estimated) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesWritten = pids.withUnsafeMutableBytes { buf in
            proc_listallpids(buf.baseAddress, Int32(buf.count))
        }
        guard bytesWritten > 0 else { return [] }
        let count = Int(bytesWritten) / MemoryLayout<pid_t>.stride

        var nodes: [ProcessNode] = []
        nodes.reserveCapacity(count)
        for pid in pids.prefix(count) where pid > 0 {
            var bsd = proc_bsdinfo()
            let bsdSize = Int32(MemoryLayout<proc_bsdinfo>.stride)
            let got = withUnsafeMutableBytes(of: &bsd) { buf in
                proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, buf.baseAddress, bsdSize)
            }
            guard got == bsdSize else { continue }

            let name = withUnsafeBytes(of: bsd.pbi_name) { raw -> String in
                let bytes = raw.prefix { $0 != 0 }
                return String(decoding: bytes, as: UTF8.self)
            }
            var pathBuf = [CChar](repeating: 0, count: 4096)
            let pathLen = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
            let path: String = pathLen > 0 ? pathBuf.withUnsafeBufferPointer { ptr in
                String(decoding: ptr.prefix(Int(pathLen)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
            } : ""

            nodes.append(ProcessNode(
                pid: pid,
                ppid: pid_t(bsd.pbi_ppid),
                name: name,
                path: path
            ))
        }
        return nodes
    }

    private static func externalSockets(for pid: pid_t) -> [ObservedSocket] {
        let requiredBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard requiredBytes > 0 else { return [] }
        let fdStride = MemoryLayout<proc_fdinfo>.stride
        let count = Int(requiredBytes) / fdStride + 16
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: count)
        let actualBytes = fds.withUnsafeMutableBytes { buf in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf.baseAddress, Int32(buf.count))
        }
        guard actualBytes > 0 else { return [] }
        let actualCount = Int(actualBytes) / fdStride

        var sockets: [ObservedSocket] = []
        let sockInfoSize = Int32(MemoryLayout<socket_fdinfo>.stride)

        for fd in fds.prefix(actualCount) where fd.proc_fdtype == PROX_FDTYPE_SOCKET {
            var info = socket_fdinfo()
            let got = withUnsafeMutableBytes(of: &info) { buf in
                proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, buf.baseAddress, sockInfoSize)
            }
            guard got == sockInfoSize else { continue }

            let family = info.psi.soi_family
            guard family == AF_INET || family == AF_INET6 else { continue }

            let kind = info.psi.soi_kind
            let isTCP: Bool
            let inInfo: in_sockinfo
            if kind == SOCKINFO_TCP {
                isTCP = true
                inInfo = info.psi.soi_proto.pri_tcp.tcpsi_ini
            } else if kind == SOCKINFO_IN {
                isTCP = false
                inInfo = info.psi.soi_proto.pri_in
            } else {
                continue
            }

            // Network byte order port -> host order UInt16
            let rawPort = UInt16(truncatingIfNeeded: inInfo.insi_fport)
            let remotePort = UInt16(bigEndian: rawPort)
            guard remotePort > 0 else { continue }

            let addrKind: SocketAddressKind
            if (inInfo.insi_vflag & UInt8(INI_IPV4)) != 0 || family == AF_INET {
                addrKind = DirectSocketAnalyzer.classifyIPv4(inInfo.insi_faddr.ina_46.i46a_addr4.s_addr)
            } else if (inInfo.insi_vflag & UInt8(INI_IPV6)) != 0 || family == AF_INET6 {
                addrKind = DirectSocketAnalyzer.classifyIPv6(inInfo.insi_faddr.ina_6)
            } else {
                continue
            }

            if addrKind == .external {
                sockets.append(ObservedSocket(
                    pid: pid,
                    remotePort: remotePort,
                    isTCP: isTCP,
                    addressKind: addrKind
                ))
            }
        }
        return sockets
    }
}
