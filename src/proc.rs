//! Local loopback client process attribution via macOS `libproc`.
//! Fail-open: returns `None` on non-macOS platforms or when a short-lived peer
//! has already exited. Never panics.
use crate::policy::ClientInfo;
use std::net::SocketAddr;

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

#[cfg(target_os = "macos")]
mod macos {
    use super::{app_bundle_name, executable_basename, normalize_app};
    use crate::policy::ClientInfo;
    use std::ffi::{CStr, c_int, c_void};
    use std::net::SocketAddr;

    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_PIDTBSDINFO: c_int = 3;
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const SOCKINFO_TCP: i32 = 2;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 30;
    const INI_IPV4: u8 = 0x1;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    // Verified against macOS SDK <sys/proc_info.h> on 64-bit Darwin.
    const BSD_INFO_SIZE: usize = 136;
    const BSD_OFF_PPID: usize = 16;
    const BSD_OFF_COMM: usize = 48;
    const BSD_OFF_NAME: usize = 64;
    const MAXCOMLEN: usize = 16;

    const SOCK_FDINFO_SIZE: usize = 792;
    const SOCK_OFF_FAMILY: usize = 184;
    const SOCK_OFF_KIND: usize = 256;
    const SOCK_OFF_FPORT: usize = 264;
    const SOCK_OFF_LPORT: usize = 268;
    const SOCK_OFF_VFLAG: usize = 288;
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

        let est = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        if est <= 0 {
            return None;
        }
        let mut pids = vec![0i32; (est as usize).saturating_add(64)];
        let pid_bytes = i32::try_from(pids.len().checked_mul(std::mem::size_of::<i32>())?).ok()?;
        let count = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), pid_bytes) };
        if count <= 0 {
            return None;
        }
        let count = (count as usize).min(pids.len());

        let fd_size = std::mem::size_of::<ProcFdInfo>();
        let mut fds = vec![ProcFdInfo::default(); 256];
        let mut sock = RawSocketFdInfo([0u8; SOCK_FDINFO_SIZE]);

        for &pid in &pids[..count] {
            if pid <= 0 {
                continue;
            }
            let Ok(buf_bytes) = i32::try_from(fds.len() * fd_size) else {
                continue;
            };
            let mut ret = unsafe {
                proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), buf_bytes)
            };
            if ret <= 0 {
                continue;
            }
            if ret >= buf_bytes {
                let needed =
                    unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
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
                continue;
            }
            let fd_count = (ret as usize / fd_size).min(fds.len());
            for fd in &fds[..fd_count] {
                if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                    continue;
                }
                let sret = unsafe {
                    proc_pidfdinfo(
                        pid,
                        fd.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        sock.0.as_mut_ptr().cast(),
                        SOCK_FDINFO_SIZE as c_int,
                    )
                };
                if sret as usize == SOCK_FDINFO_SIZE
                    && socket_matches(&sock, client_ip, client_port, proxy_ip, proxy_port)
                {
                    return describe_pid(pid);
                }
            }
        }
        None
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
}
