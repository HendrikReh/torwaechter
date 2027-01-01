//! Local macOS `libproc` process and socket inspection.
//!
//! Single source of truth for:
//! - Loopback proxy client attribution (`lookup`)
//! - Privilege-free direct (unproxied) socket scanning for an app's process tree (`scan_direct_sockets`)
//!
//! Fail-open: returns `None` or zeroed summaries on non-macOS platforms or when
//! a short-lived peer has already exited. Never panics.
use crate::policy::ClientInfo;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

/// Snapshot of a local process used for app-tree grouping.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ProcessNode {
    pub pid: i32,
    pub ppid: i32,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SocketAddressKind {
    Loopback,
    Unspecified,
    External,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ObservedSocket {
    pub pid: i32,
    pub remote_port: u16,
    pub is_tcp: bool,
    pub address_kind: SocketAddressKind,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct DirectSocketSummary {
    pub app_name: String,
    pub matched_pid_count: usize,
    pub total_external: usize,
    pub port_443_count: usize,
    pub port_53_count: usize,
    pub other_port_count: usize,
}

impl DirectSocketSummary {
    pub fn empty(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            matched_pid_count: 0,
            total_external: 0,
            port_443_count: 0,
            port_53_count: 0,
            other_port_count: 0,
        }
    }
}

/// Extract the outermost `<Name>` from a path containing `/<Name>.app/`.
fn app_bundle_name(path: &str) -> Option<&str> {
    let mut parts = path.split('/').peekable();
    while let Some(segment) = parts.next() {
        // Only match directory segments (`/<Name>.app/`), never the leaf file.
        if parts.peek().is_none() {
            break;
        }
        if segment.len() > 4 && segment[segment.len() - 4..].eq_ignore_ascii_case(".app") {
            let name = &segment[..segment.len() - 4];
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    None
}

fn executable_basename(path: &str) -> Option<&str> {
    let base = path.rsplit('/').next()?;
    if base.is_empty() { None } else { Some(base) }
}

/// Normalize the display application name from the process ancestry paths
/// (leaf first, ancestors after) and leaf executable basename.
fn normalize_app(ancestry_paths: &[&str], leaf_process: &str) -> String {
    for path in ancestry_paths {
        if let Some(bundle) = app_bundle_name(path) {
            return bundle.to_owned();
        }
    }
    if leaf_process.eq_ignore_ascii_case("claude") {
        "Claude Code".to_owned()
    } else {
        leaf_process.to_owned()
    }
}

/// Normalize a `ProcessNode` to a friendly app label by walking up its parent chain.
fn normalized_app_name(node: &ProcessNode, by_pid: &HashMap<i32, &ProcessNode>) -> String {
    let mut paths = Vec::new();
    let mut cursor = Some(node);
    for _ in 0..32 {
        let Some(current) = cursor else {
            break;
        };
        if !current.path.is_empty() {
            paths.push(current.path.as_str());
        }
        if current.ppid <= 1 || current.ppid == current.pid {
            break;
        }
        cursor = by_pid.get(&current.ppid).copied();
    }
    let leaf = executable_basename(&node.path).unwrap_or(node.name.as_str());
    normalize_app(&paths, leaf)
}

/// Return all PIDs belonging to `app_name`'s process tree (root matches + descendants),
/// excluding any PIDs in `excluding_pids`.
pub fn matching_process_tree_pids(
    app_name: &str,
    processes: &[ProcessNode],
    excluding_pids: &HashSet<i32>,
) -> HashSet<i32> {
    let needle = app_name.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return HashSet::new();
    }

    let mut by_pid: HashMap<i32, &ProcessNode> = HashMap::with_capacity(processes.len());
    let mut children_by_ppid: HashMap<i32, Vec<i32>> = HashMap::new();
    for proc in processes {
        by_pid.insert(proc.pid, proc);
        children_by_ppid
            .entry(proc.ppid)
            .or_default()
            .push(proc.pid);
    }

    let mut roots = HashSet::new();
    for proc in processes {
        if excluding_pids.contains(&proc.pid) {
            continue;
        }
        let norm_app = normalized_app_name(proc, &by_pid).to_ascii_lowercase();
        let leaf = executable_basename(&proc.path)
            .unwrap_or(proc.name.as_str())
            .to_ascii_lowercase();
        let bundle = app_bundle_name(&proc.path).map(str::to_ascii_lowercase);

        let matched = if norm_app == needle || bundle.as_deref() == Some(needle.as_str()) {
            true
        } else if needle == "claude code" {
            bundle.is_none() && (leaf == "claude" || proc.name.eq_ignore_ascii_case("claude"))
        } else if bundle.is_none() && norm_app == leaf {
            leaf == needle || proc.name.eq_ignore_ascii_case(&needle)
        } else {
            false
        };

        if matched {
            roots.insert(proc.pid);
        }
    }

    let mut result = roots.clone();
    let mut queue: Vec<i32> = roots.into_iter().collect();
    while let Some(current) = queue.pop() {
        if let Some(children) = children_by_ppid.get(&current) {
            for &child in children {
                if !excluding_pids.contains(&child) && result.insert(child) {
                    queue.push(child);
                }
            }
        }
    }
    result
}

pub fn classify_ipv4(octets: [u8; 4]) -> SocketAddressKind {
    let ip = Ipv4Addr::from(octets);
    if ip.is_unspecified() {
        SocketAddressKind::Unspecified
    } else if ip.is_loopback() {
        SocketAddressKind::Loopback
    } else {
        SocketAddressKind::External
    }
}

pub fn classify_ipv6(octets: [u8; 16]) -> SocketAddressKind {
    let ip = Ipv6Addr::from(octets);
    if ip.is_unspecified() {
        return SocketAddressKind::Unspecified;
    }
    if ip.is_loopback() {
        return SocketAddressKind::Loopback;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_ipv4(v4.octets());
    }
    SocketAddressKind::External
}

pub fn summarize_direct_sockets(
    app_name: &str,
    matched_pids: &HashSet<i32>,
    sockets: &[ObservedSocket],
) -> DirectSocketSummary {
    let mut port_443_count = 0usize;
    let mut port_53_count = 0usize;
    let mut other_port_count = 0usize;
    for sock in sockets {
        if !matched_pids.contains(&sock.pid)
            || sock.address_kind != SocketAddressKind::External
            || sock.remote_port == 0
        {
            continue;
        }
        match sock.remote_port {
            443 => port_443_count += 1,
            53 => port_53_count += 1,
            _ => other_port_count += 1,
        }
    }
    DirectSocketSummary {
        app_name: app_name.to_owned(),
        matched_pid_count: matched_pids.len(),
        total_external: port_443_count + port_53_count + other_port_count,
        port_443_count,
        port_53_count,
        other_port_count,
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{
        DirectSocketSummary, ObservedSocket, ProcessNode, SocketAddressKind, app_bundle_name,
        classify_ipv4, classify_ipv6, executable_basename, matching_process_tree_pids,
        normalize_app, summarize_direct_sockets,
    };
    use crate::policy::ClientInfo;
    use std::collections::HashSet;
    use std::ffi::{CStr, c_int, c_void};
    use std::net::SocketAddr;

    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_PIDTBSDINFO: c_int = 3;
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 30;
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    // Verified against macOS SDK <sys/proc_info.h> on 64-bit Darwin.
    const BSD_INFO_SIZE: usize = 136;
    const BSD_OFF_PPID: usize = 16;
    const BSD_OFF_COMM: usize = 48;
    const BSD_OFF_NAME: usize = 64;
    const MAXCOMLEN: usize = 16;

    // In socket_fdinfo, pri_in and pri_tcp.tcpsi_ini share identical offsets.
    const SOCK_FDINFO_SIZE: usize = 792;
    const SOCK_OFF_FAMILY: usize = 184;
    const SOCK_OFF_KIND: usize = 256;
    const SOCK_OFF_FPORT: usize = 264;
    const SOCK_OFF_LPORT: usize = 268;
    const SOCK_OFF_VFLAG: usize = 288;
    const SOCK_OFF_FADDR6: usize = 296;
    const SOCK_OFF_FADDR4: usize = 308;
    const SOCK_OFF_LADDR4: usize = 324;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    #[repr(C, align(8))]
    struct RawBsdInfo([u8; BSD_INFO_SIZE]);

    #[repr(C, align(8))]
    struct RawSocketFdInfo([u8; SOCK_FDINFO_SIZE]);

    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidfdinfo(
            pid: c_int,
            fd: c_int,
            flavor: c_int,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    }

    fn read_i32(buf: &[u8], off: usize) -> i32 {
        i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
    }

    fn read_u32(buf: &[u8], off: usize) -> u32 {
        u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
    }

    fn read_cstr(slice: &[u8]) -> Option<String> {
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        if nul == 0 {
            return None;
        }
        if nul < slice.len() {
            CStr::from_bytes_with_nul(&slice[..=nul])
                .ok()
                .and_then(|s| s.to_str().ok())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            std::str::from_utf8(&slice[..nul])
                .ok()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        }
    }

    fn list_all_pids() -> Vec<i32> {
        let est = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        if est <= 0 {
            return Vec::new();
        }
        let mut pids = vec![0i32; (est as usize).saturating_add(64)];
        let Some(pid_bytes) = pids
            .len()
            .checked_mul(std::mem::size_of::<i32>())
            .and_then(|n| i32::try_from(n).ok())
        else {
            return Vec::new();
        };
        let count = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), pid_bytes) };
        if count <= 0 {
            return Vec::new();
        }
        pids.truncate((count as usize).min(pids.len()));
        pids.retain(|&pid| pid > 0);
        pids
    }

    fn pid_fds(pid: i32, fds: &mut Vec<ProcFdInfo>) -> usize {
        let fd_size = std::mem::size_of::<ProcFdInfo>();
        let Ok(buf_bytes) = i32::try_from(fds.len() * fd_size) else {
            return 0;
        };
        let mut ret =
            unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), buf_bytes) };
        if ret <= 0 {
            return 0;
        }
        if ret >= buf_bytes {
            let needed = unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
            if needed > buf_bytes {
                let slots = (needed as usize / fd_size).saturating_add(32);
                if slots <= 65_536 {
                    fds.resize(slots, ProcFdInfo::default());
                    if let Ok(resized_bytes) = i32::try_from(fds.len() * fd_size) {
                        ret = unsafe {
                            proc_pidinfo(
                                pid,
                                PROC_PIDLISTFDS,
                                0,
                                fds.as_mut_ptr().cast(),
                                resized_bytes,
                            )
                        };
                    }
                }
            }
        }
        if ret <= 0 {
            0
        } else {
            (ret as usize / fd_size).min(fds.len())
        }
    }

    fn pid_socket_info(pid: i32, fd: i32, sock: &mut RawSocketFdInfo) -> bool {
        let sret = unsafe {
            proc_pidfdinfo(
                pid,
                fd,
                PROC_PIDFDSOCKETINFO,
                sock.0.as_mut_ptr().cast(),
                SOCK_FDINFO_SIZE as c_int,
            )
        };
        sret as usize == SOCK_FDINFO_SIZE
    }

    fn pid_path(pid: i32) -> Option<String> {
        let mut buf = [0u8; PROC_PIDPATHINFO_MAXSIZE];
        let len = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if len <= 0 {
            return None;
        }
        let n = (len as usize).min(buf.len());
        std::str::from_utf8(&buf[..n])
            .ok()
            .map(|s| s.trim_end_matches('\0').to_owned())
            .filter(|s| !s.is_empty())
    }

    fn pid_bsdinfo(pid: i32) -> Option<RawBsdInfo> {
        let mut info = RawBsdInfo([0u8; BSD_INFO_SIZE]);
        let ret = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDTBSDINFO,
                0,
                info.0.as_mut_ptr().cast(),
                BSD_INFO_SIZE as c_int,
            )
        };
        if ret as usize == BSD_INFO_SIZE {
            Some(info)
        } else {
            None
        }
    }

    fn bsd_ppid(info: &RawBsdInfo) -> i32 {
        read_u32(&info.0, BSD_OFF_PPID) as i32
    }

    fn bsd_process_name(info: &RawBsdInfo) -> Option<String> {
        read_cstr(&info.0[BSD_OFF_NAME..BSD_OFF_NAME + 2 * MAXCOMLEN])
            .or_else(|| read_cstr(&info.0[BSD_OFF_COMM..BSD_OFF_COMM + MAXCOMLEN]))
    }

    fn describe_pid(pid: i32) -> Option<ClientInfo> {
        let leaf_path = pid_path(pid);
        let leaf_bsd = pid_bsdinfo(pid);
        let process = leaf_path
            .as_deref()
            .and_then(executable_basename)
            .map(str::to_owned)
            .or_else(|| leaf_bsd.as_ref().and_then(bsd_process_name))?;

        let mut app_from_bundle = leaf_path
            .as_deref()
            .and_then(app_bundle_name)
            .map(str::to_owned);

        if app_from_bundle.is_none() {
            let mut cur_pid = pid;
            let mut cur_bsd = leaf_bsd;
            for _ in 0..32 {
                let Some(bsd) = cur_bsd else {
                    break;
                };
                let ppid = bsd_ppid(&bsd);
                if ppid <= 1 || ppid == cur_pid {
                    break;
                }
                if let Some(path) = pid_path(ppid)
                    && let Some(bundle) = app_bundle_name(&path)
                {
                    app_from_bundle = Some(bundle.to_owned());
                    break;
                }
                cur_pid = ppid;
                cur_bsd = pid_bsdinfo(ppid);
            }
        }

        let app = match app_from_bundle {
            Some(bundle) => bundle,
            None => normalize_app(&[], &process),
        };

        Some(ClientInfo {
            app,
            process,
            pid: u32::try_from(pid).ok()?,
        })
    }

    fn socket_matches(
        raw: &RawSocketFdInfo,
        client_ip: [u8; 4],
        client_port: u16,
        proxy_ip: [u8; 4],
        proxy_port: u16,
    ) -> bool {
        let family = read_i32(&raw.0, SOCK_OFF_FAMILY);
        if family != AF_INET && family != AF_INET6 {
            return false;
        }
        if read_i32(&raw.0, SOCK_OFF_KIND) != SOCKINFO_TCP {
            return false;
        }
        if (raw.0[SOCK_OFF_VFLAG] & INI_IPV4) == 0 {
            return false;
        }
        let fport = u16::from_be(read_i32(&raw.0, SOCK_OFF_FPORT) as u16);
        let lport = u16::from_be(read_i32(&raw.0, SOCK_OFF_LPORT) as u16);
        if lport != client_port || fport != proxy_port {
            return false;
        }
        let faddr = &raw.0[SOCK_OFF_FADDR4..SOCK_OFF_FADDR4 + 4];
        let laddr = &raw.0[SOCK_OFF_LADDR4..SOCK_OFF_LADDR4 + 4];
        faddr == proxy_ip && laddr == client_ip
    }

    fn observed_external_socket(pid: i32, raw: &RawSocketFdInfo) -> Option<ObservedSocket> {
        let family = read_i32(&raw.0, SOCK_OFF_FAMILY);
        if family != AF_INET && family != AF_INET6 {
            return None;
        }
        let kind = read_i32(&raw.0, SOCK_OFF_KIND);
        let is_tcp = match kind {
            SOCKINFO_TCP => true,
            SOCKINFO_IN => false,
            _ => return None,
        };
        let remote_port = u16::from_be(read_i32(&raw.0, SOCK_OFF_FPORT) as u16);
        if remote_port == 0 {
            return None;
        }
        let vflag = raw.0[SOCK_OFF_VFLAG];
        let address_kind = if (vflag & INI_IPV4) != 0 || family == AF_INET {
            let octets: [u8; 4] = raw.0[SOCK_OFF_FADDR4..SOCK_OFF_FADDR4 + 4]
                .try_into()
                .ok()?;
            classify_ipv4(octets)
        } else if (vflag & INI_IPV6) != 0 || family == AF_INET6 {
            let octets: [u8; 16] = raw.0[SOCK_OFF_FADDR6..SOCK_OFF_FADDR6 + 16]
                .try_into()
                .ok()?;
            classify_ipv6(octets)
        } else {
            return None;
        };
        if address_kind != SocketAddressKind::External {
            return None;
        }
        Some(ObservedSocket {
            pid,
            remote_port,
            is_tcp,
            address_kind,
        })
    }

    pub fn lookup(peer: SocketAddr, proxy_port: u16) -> Option<ClientInfo> {
        let SocketAddr::V4(v4) = peer else {
            return None;
        };
        if !v4.ip().is_loopback() {
            return None;
        }
        let client_ip = v4.ip().octets();
        let client_port = v4.port();
        let proxy_ip = [127u8, 0, 0, 1];

        let pids = list_all_pids();
        let mut fds = vec![ProcFdInfo::default(); 256];
        let mut sock = RawSocketFdInfo([0u8; SOCK_FDINFO_SIZE]);

        for pid in pids {
            let fd_count = pid_fds(pid, &mut fds);
            for fd in &fds[..fd_count] {
                if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                    continue;
                }
                if pid_socket_info(pid, fd.proc_fd, &mut sock)
                    && socket_matches(&sock, client_ip, client_port, proxy_ip, proxy_port)
                {
                    return describe_pid(pid);
                }
            }
        }
        None
    }

    pub fn scan_direct_sockets(app_name: &str, excluding_pids: &[i32]) -> DirectSocketSummary {
        if app_name.trim().is_empty() {
            return DirectSocketSummary::empty(app_name);
        }
        let pids = list_all_pids();
        let mut processes = Vec::with_capacity(pids.len());
        for pid in pids {
            let Some(bsd) = pid_bsdinfo(pid) else {
                continue;
            };
            let name = bsd_process_name(&bsd).unwrap_or_default();
            let path = pid_path(pid).unwrap_or_default();
            processes.push(ProcessNode {
                pid,
                ppid: bsd_ppid(&bsd),
                name,
                path,
            });
        }

        let mut excluded: HashSet<i32> = excluding_pids.iter().copied().collect();
        excluded.insert(std::process::id() as i32);

        let matched = matching_process_tree_pids(app_name, &processes, &excluded);
        let mut fds = vec![ProcFdInfo::default(); 256];
        let mut sock = RawSocketFdInfo([0u8; SOCK_FDINFO_SIZE]);
        let mut observed = Vec::new();

        for &pid in &matched {
            let fd_count = pid_fds(pid, &mut fds);
            for fd in &fds[..fd_count] {
                if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                    continue;
                }
                if pid_socket_info(pid, fd.proc_fd, &mut sock)
                    && let Some(ext) = observed_external_socket(pid, &sock)
                {
                    observed.push(ext);
                }
            }
        }

        summarize_direct_sockets(app_name, &matched, &observed)
    }
}

#[cfg(target_os = "macos")]
pub fn lookup(peer: SocketAddr, proxy_port: u16) -> Option<ClientInfo> {
    macos::lookup(peer, proxy_port)
}

#[cfg(not(target_os = "macos"))]
pub fn lookup(_peer: SocketAddr, _proxy_port: u16) -> Option<ClientInfo> {
    None
}

#[cfg(target_os = "macos")]
pub fn scan_direct_sockets(app_name: &str, excluding_pids: &[i32]) -> DirectSocketSummary {
    macos::scan_direct_sockets(app_name, excluding_pids)
}

#[cfg(not(target_os = "macos"))]
pub fn scan_direct_sockets(app_name: &str, _excluding_pids: &[i32]) -> DirectSocketSummary {
    DirectSocketSummary::empty(app_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_name_picks_outermost_app() {
        assert_eq!(
            app_bundle_name("/Applications/Claude.app/Contents/MacOS/Claude"),
            Some("Claude")
        );
        assert_eq!(
            app_bundle_name(
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)"
            ),
            Some("Claude")
        );
        assert_eq!(app_bundle_name("/usr/local/bin/claude"), None);
        assert_eq!(app_bundle_name("/usr/local/bin/tool.app"), None);
    }

    #[test]
    fn normalize_app_handles_bundles_claude_code_and_cli() {
        assert_eq!(
            normalize_app(
                &[
                    "/Users/u/Library/Application Support/Claude/claude-code/2.0/claude",
                    "/Applications/Claude.app/Contents/MacOS/Claude",
                ],
                "claude"
            ),
            "Claude"
        );
        assert_eq!(
            normalize_app(&["/Users/u/.local/bin/claude", "/bin/zsh"], "claude"),
            "Claude Code"
        );
        assert_eq!(normalize_app(&["/usr/bin/curl"], "curl"), "curl");
    }

    #[test]
    fn direct_socket_process_tree_and_loopback_filtering() {
        let processes = vec![
            ProcessNode {
                pid: 1,
                ppid: 0,
                name: "launchd".into(),
                path: "/sbin/launchd".into(),
            },
            ProcessNode {
                pid: 100,
                ppid: 1,
                name: "Claude".into(),
                path: "/Applications/Claude.app/Contents/MacOS/Claude".into(),
            },
            ProcessNode {
                pid: 101,
                ppid: 100,
                name: "Claude Helper".into(),
                path: "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper".into(),
            },
            ProcessNode {
                pid: 102,
                ppid: 101,
                name: "node".into(),
                path: "/usr/local/bin/node".into(),
            },
            ProcessNode {
                pid: 200,
                ppid: 1,
                name: "claude".into(),
                path: "/usr/local/bin/claude".into(),
            },
            ProcessNode {
                pid: 201,
                ppid: 200,
                name: "git".into(),
                path: "/usr/bin/git".into(),
            },
            ProcessNode {
                pid: 300,
                ppid: 1,
                name: "Safari".into(),
                path: "/Applications/Safari.app/Contents/MacOS/Safari".into(),
            },
        ];

        let empty = HashSet::new();
        let claude_code_tree = matching_process_tree_pids("Claude Code", &processes, &empty);
        assert_eq!(claude_code_tree, HashSet::from([200, 201]));

        let claude_desktop_tree = matching_process_tree_pids("Claude", &processes, &empty);
        assert_eq!(claude_desktop_tree, HashSet::from([100, 101, 102]));

        let excluded = HashSet::from([201]);
        assert_eq!(
            matching_process_tree_pids("Claude Code", &processes, &excluded),
            HashSet::from([200])
        );

        assert_eq!(classify_ipv4([127, 0, 0, 1]), SocketAddressKind::Loopback);
        assert_eq!(classify_ipv4([0, 0, 0, 0]), SocketAddressKind::Unspecified);
        assert_eq!(classify_ipv4([1, 1, 1, 1]), SocketAddressKind::External);

        let mut loopback6 = [0u8; 16];
        loopback6[15] = 1;
        assert_eq!(classify_ipv6(loopback6), SocketAddressKind::Loopback);
        assert_eq!(classify_ipv6([0u8; 16]), SocketAddressKind::Unspecified);

        let mapped_loopback6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
        assert_eq!(classify_ipv6(mapped_loopback6), SocketAddressKind::Loopback);

        let mapped_external6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 1, 1, 1];
        assert_eq!(classify_ipv6(mapped_external6), SocketAddressKind::External);

        let sockets = vec![
            ObservedSocket {
                pid: 200,
                remote_port: 8877,
                is_tcp: true,
                address_kind: SocketAddressKind::Loopback,
            },
            ObservedSocket {
                pid: 200,
                remote_port: 443,
                is_tcp: true,
                address_kind: SocketAddressKind::External,
            },
            ObservedSocket {
                pid: 201,
                remote_port: 443,
                is_tcp: true,
                address_kind: SocketAddressKind::External,
            },
            ObservedSocket {
                pid: 201,
                remote_port: 53,
                is_tcp: false,
                address_kind: SocketAddressKind::External,
            },
            ObservedSocket {
                pid: 300,
                remote_port: 443,
                is_tcp: true,
                address_kind: SocketAddressKind::External,
            },
        ];

        let summary = summarize_direct_sockets("Claude Code", &claude_code_tree, &sockets);
        assert_eq!(summary.matched_pid_count, 2);
        assert_eq!(summary.total_external, 3);
        assert_eq!(summary.port_443_count, 2);
        assert_eq!(summary.port_53_count, 1);
        assert_eq!(summary.other_port_count, 0);
    }
}
