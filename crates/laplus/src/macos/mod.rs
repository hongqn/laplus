//! Thin wrappers over macOS system interfaces. The only place in laplus with
//! `unsafe` code; everything outside this module is safe Rust.

pub mod procs;
pub mod touchid;

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::Duration;

/// The pid of the process on the other end of a unix socket (`LOCAL_PEERPID`).
/// Read by the kernel at connect time, so a client cannot claim another pid.
pub fn peer_pid(stream: &UnixStream) -> Option<u32> {
    let mut pid: libc::pid_t = 0;
    let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: valid fd, and `pid`/`len` describe a writable buffer of the right size.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut len,
        )
    };
    (rc == 0 && pid > 0).then_some(pid as u32)
}

/// Whether the other end of `stream` has closed it: the caller gave up (its
/// call was cancelled or timed out). Looks without consuming anything.
pub fn peer_closed(stream: &UnixStream) -> bool {
    let mut byte = 0u8;
    // SAFETY: valid fd; `byte` is a writable 1-byte buffer; MSG_PEEK leaves the
    // data in the socket and MSG_DONTWAIT keeps the call from blocking.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            (&raw mut byte).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    // 0: orderly close. -1 with EAGAIN: open, nothing to read. Other errors
    // (e.g. ECONNRESET) also mean nobody is listening any more.
    n == 0 || (n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock)
}

/// Make this process a session leader, so 1Password sees one stable session
/// for every `op` the daemon runs. No-op if it already is one.
pub fn become_session_leader() {
    // SAFETY: getsid/getpid/setsid have no memory-safety preconditions.
    unsafe {
        if libc::getsid(0) != libc::getpid() {
            libc::setsid();
        }
    }
}

unsafe extern "C" {
    /// libsystem's (private, but used by Terminal and Chromium) switch that makes
    /// a spawned process responsible for itself instead of its parent.
    fn responsibility_spawnattrs_setdisclaim(
        attrs: *mut libc::posix_spawnattr_t,
        disclaim: libc::c_int,
    ) -> libc::c_int;
}

/// Replace this process with `program args...`, disclaiming responsibility so
/// that the new image is its own "responsible process". macOS checks access to
/// another app's data (1Password's group container, which op reads to find the
/// desktop app) against the responsible process: for a launchd-started daemon
/// that is laplus, ad-hoc signed and refused; disclaimed, it is op, signed by
/// 1Password and allowed. Returns only on failure.
pub fn exec_disclaimed(program: &str, args: &[String]) -> std::io::Error {
    use std::ffi::CString;
    let strings: Result<Vec<CString>, _> = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(CString::new)
        .collect();
    let Ok(strings) = strings else {
        return std::io::Error::other("argument contains a NUL byte");
    };
    let mut argv: Vec<*mut libc::c_char> = strings.iter().map(|s| s.as_ptr().cast_mut()).collect();
    argv.push(std::ptr::null_mut());
    let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
    // SAFETY: `attr` is initialised before use and destroyed after; `argv` is a
    // NULL-terminated array of pointers into `strings`, which outlive the call;
    // `_NSGetEnviron` returns this process's environment, valid here.
    unsafe {
        let rc = libc::posix_spawnattr_init(&raw mut attr);
        if rc != 0 {
            return std::io::Error::from_raw_os_error(rc);
        }
        libc::posix_spawnattr_setflags(&raw mut attr, libc::POSIX_SPAWN_SETEXEC as libc::c_short);
        responsibility_spawnattrs_setdisclaim(&raw mut attr, 1);
        let mut pid: libc::pid_t = 0;
        let rc = libc::posix_spawn(
            &raw mut pid,
            strings[0].as_ptr(),
            std::ptr::null(),
            &raw const attr,
            argv.as_ptr(),
            *libc::_NSGetEnviron(),
        );
        libc::posix_spawnattr_destroy(&raw mut attr);
        std::io::Error::from_raw_os_error(rc)
    }
}

/// SIGKILL the process group `pgid` (a child started with `process_group(0)`).
pub fn kill_group(pgid: u32) {
    // SAFETY: killpg has no memory-safety preconditions.
    unsafe {
        libc::killpg(pgid as libc::pid_t, libc::SIGKILL);
    }
}

/// The pid of this process.
pub fn own_pid() -> u32 {
    std::process::id()
}

/// This host's name up to the first dot (`gethostname`), or `localhost`.
pub fn short_host_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is writable for its full length, which is passed.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..end]);
    match name.split('.').next() {
        Some(short) if rc == 0 && !short.is_empty() => short.to_owned(),
        _ => "localhost".into(),
    }
}

/// Nobody touched keyboard or mouse for this long: the owner is away.
/// The same rule psycommux uses to decide when to push to the phone.
pub const AWAY_IDLE: Duration = Duration::from_secs(120);

/// Whether the owner is away from the Mac: screen locked, or idle for
/// [`AWAY_IDLE`]. Approval then goes to the phone instead of Touch ID.
pub fn owner_away() -> bool {
    screen_locked() || idle_time().is_some_and(|t| t >= AWAY_IDLE)
}

/// Time since the last keyboard or mouse input (`HIDIdleTime`).
pub fn idle_time() -> Option<Duration> {
    let out = crate::child::run(
        Command::new("/usr/sbin/ioreg").args(["-c", "IOHIDSystem", "-d", "4"]),
        None,
        Duration::from_secs(5),
    )
    .ok()??;
    parse_idle(&String::from_utf8_lossy(&out.stdout))
}

fn parse_idle(ioreg: &str) -> Option<Duration> {
    ioreg
        .lines()
        .find(|l| l.contains("\"HIDIdleTime\""))
        .and_then(|l| l.rsplit('=').next())
        .and_then(|n| n.trim().parse::<u64>().ok())
        .map(Duration::from_nanos)
}

/// Whether the screen is locked (the owner is away from the Mac).
pub fn screen_locked() -> bool {
    let out = crate::child::run(
        Command::new("/usr/sbin/ioreg").args(["-n", "Root", "-d1", "-a"]),
        None,
        Duration::from_secs(5),
    );
    let Ok(Some(out)) = out else { return false };
    let text = String::from_utf8_lossy(&out.stdout);
    text.find("CGSSessionScreenIsLocked").is_some_and(|i| {
        text[i..]
            .chars()
            .take(80)
            .collect::<String>()
            .contains("<true/>")
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    /// macOS sets close-on-exec on a new socket only after creating it, so a
    /// child another test spawns in that moment keeps a copy of `b`, and
    /// dropping `b` would not close the connection. The peer closes it with
    /// `shutdown`, which ends it for every copy, as a caller's exit does; the
    /// child below holds a copy on purpose, as such a child would.
    #[test]
    fn sees_when_the_peer_closes() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut holder = Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::os::fd::OwnedFd::from(b.try_clone().unwrap()))
            .spawn()
            .unwrap();
        assert!(!peer_closed(&a), "open, nothing sent");
        (&b).write_all(b"x").unwrap();
        assert!(!peer_closed(&a), "open, data waiting");
        b.shutdown(std::net::Shutdown::Both).unwrap();
        let closed = peer_closed(&a) || {
            // data still queued: read it, then the close shows
            let mut buf = [0u8; 1];
            (&a).read_exact(&mut buf).unwrap();
            peer_closed(&a)
        };
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert!(closed);
    }

    #[test]
    fn parses_hid_idle_time() {
        let text = "  |   \"HIDIdleTime\" = 2500000000\n";
        assert_eq!(parse_idle(text), Some(Duration::from_millis(2500)));
        assert_eq!(parse_idle("nothing"), None);
        assert!(idle_time().is_some(), "ioreg should report HIDIdleTime");
    }
}
