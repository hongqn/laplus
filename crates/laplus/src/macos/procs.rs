//! Process ancestry: which agent session a process belongs to.
//!
//! An agent session is the nearest ancestor (or the process itself) whose
//! executable basename is an agent name. The executable is the path the
//! process was started with (what `ps -o comm` shows), not the resolved file:
//! `~/.local/bin/claude` is a symlink to a versioned binary like `2.1.329`.
//! Parentage is kept by the kernel, so a process cannot place itself under
//! another session after the fact.

use std::ffi::{CStr, c_int, c_void};
use std::path::{Path, PathBuf};

use laplus_core::Session;

/// Parent pid and start time (µs since epoch) of `pid`.
fn bsd_info(pid: u32) -> Option<(u32, u64)> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = size_of::<libc::proc_bsdinfo>() as c_int;
    // SAFETY: the buffer is `size` bytes and the kernel writes at most that.
    let n = unsafe {
        libc::proc_pidinfo(
            pid as c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if n != size {
        return None;
    }
    // SAFETY: fully written by the kernel (n == size); zero-initialized anyway.
    let info = unsafe { info.assume_init() };
    Some((
        info.pbi_ppid,
        info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
    ))
}

/// Executable path and argv of `pid` (`KERN_PROCARGS2`). Only works for
/// processes of the same user.
fn procargs(pid: u32) -> Option<(String, Vec<String>)> {
    let mut argmax: c_int = 0;
    let mut size = size_of::<c_int>();
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: mib has 2 entries; argmax/size describe a writable c_int.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            (&raw mut argmax).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || argmax <= 0 {
        return None;
    }
    let mut buf = vec![0u8; argmax as usize];
    let mut size = buf.len();
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as c_int];
    // SAFETY: buf has `size` writable bytes; the kernel updates `size` to what it wrote.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    parse_procargs(&buf[..size])
}

/// Layout: `int argc; exec_path\0; \0 padding; argv[0]\0 ... argv[argc-1]\0; env...`.
fn parse_procargs(buf: &[u8]) -> Option<(String, Vec<String>)> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let mut rest = &buf[4..];
    let exe = CStr::from_bytes_until_nul(rest).ok()?;
    rest = &rest[exe.to_bytes().len()..];
    let exe = exe.to_string_lossy().into_owned();
    let mut args = vec![];
    while args.len() < argc.max(0) as usize {
        let start = rest.iter().position(|&b| b != 0)?;
        rest = &rest[start..];
        let arg = CStr::from_bytes_until_nul(rest).ok()?;
        rest = &rest[arg.to_bytes().len()..];
        args.push(arg.to_string_lossy().into_owned());
    }
    Some((exe, args))
}

/// Current directory of `pid`.
pub fn cwd(pid: u32) -> Option<PathBuf> {
    let mut info = std::mem::MaybeUninit::<libc::proc_vnodepathinfo>::zeroed();
    let size = size_of::<libc::proc_vnodepathinfo>() as c_int;
    // SAFETY: the buffer is `size` bytes and the kernel writes at most that.
    let n = unsafe {
        libc::proc_pidinfo(
            pid as c_int,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if n != size {
        return None;
    }
    // SAFETY: fully written by the kernel; vip_path is a nul-terminated C string
    // within a zero-initialized buffer.
    let info = unsafe { info.assume_init() };
    // SAFETY: `vip_path` is `[[c_char; 32]; 32]`: 1024 bytes, alignment 1, so
    // it can be viewed as `[u8; 1024]`; the reference borrows `info`.
    let raw: &[u8; 1024] = unsafe { &*(&raw const info.pvi_cdir.vip_path).cast() };
    let path = CStr::from_bytes_until_nul(raw)
        .ok()?
        .to_string_lossy()
        .into_owned();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// The agent session `pid` runs in: the nearest process at or above `pid`
/// whose executable basename is in `agent_names`.
pub fn find_session(pid: u32, agent_names: &[String]) -> Option<Session> {
    let mut pid = pid;
    let mut seen = vec![];
    while pid > 1 && !seen.contains(&pid) {
        seen.push(pid);
        let (ppid, start_us) = bsd_info(pid)?;
        if let Some((exe, _)) = procargs(pid) {
            let base = Path::new(&exe)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if agent_names.contains(&base) {
                return Some(Session {
                    pid,
                    start_us,
                    host: String::new(),
                });
            }
        }
        pid = ppid;
    }
    None
}

/// Whether the session's process is still the one that started the session.
pub fn alive(s: &Session) -> bool {
    bsd_info(s.pid).is_some_and(|(_, start)| start == s.start_us)
}

/// Short label for prompts: `<cwd basename> · <session id prefix or pid>`.
pub fn describe(s: &Session) -> String {
    let id = procargs(s.pid)
        .and_then(|(_, args)| {
            args.iter()
                .position(|a| a == "--session-id")
                .and_then(|i| args.get(i + 1).cloned())
        })
        .map_or_else(|| s.pid.to_string(), |id| id.chars().take(8).collect());
    let place = cwd(s.pid)
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "?".into());
    format!("{place} · {id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_procargs_layout() {
        let mut buf = 2i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/bin/claude\0\0\0\0claude\0--session-id\0X=1\0");
        let (exe, args) = parse_procargs(&buf).unwrap();
        assert_eq!(exe, "/bin/claude");
        assert_eq!(args, vec!["claude", "--session-id"]);
    }

    #[test]
    fn reads_own_process() {
        let me = std::process::id();
        let (exe, args) = procargs(me).unwrap();
        assert_eq!(Path::new(&exe), std::env::current_exe().unwrap());
        assert!(!args.is_empty());
        assert_eq!(cwd(me).unwrap(), std::env::current_dir().unwrap());
        let (_, start) = bsd_info(me).unwrap();
        assert!(alive(&Session {
            pid: me,
            start_us: start,
            host: String::new(),
        }));
        assert!(!alive(&Session {
            pid: me,
            start_us: start + 1,
            host: String::new(),
        }));
    }

    #[test]
    fn finds_nearest_matching_ancestor() {
        let me = std::process::id();
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(find_session(me, &[name]).map(|s| s.pid), Some(me));
        assert_eq!(find_session(me, &["no-such-agent".into()]), None);
    }
}
