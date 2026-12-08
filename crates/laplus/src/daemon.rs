//! The daemon: one long-lived process that 1Password authorizes once. It
//! accepts shim connections on two unix sockets and hands each request to the
//! [`Gate`]:
//! - the local socket: the caller's agent session comes from the peer pid;
//! - the remote socket, reached only through a forward from another host
//!   (Rex): the shim there names its session in [`Request::origin`]. The
//!   daemon cannot check that claim; see the README's Limits.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use laplus_core::wire::{Call, Request, Response};
use laplus_core::{Gate, Session};

use crate::config::Config;
use crate::host::{self, SystemHost};
use crate::macos;

/// Longest request line accepted (an `op inject` template on stdin included).
const MAX_REQUEST: u64 = 16 << 20;

/// A bound socket, ready to serve.
#[derive(Debug)]
pub struct Server {
    listener: UnixListener,
    path: PathBuf,
    remote: bool,
}

impl Server {
    /// Bind `path`, replacing a stale socket. The directory is made private (0700)
    /// and the socket owner-only (0600).
    pub fn bind(path: &Path) -> io::Result<Self> {
        Self::bind_as(path, false)
    }

    /// Bind the socket for shims on other hosts (see the module docs).
    pub fn bind_remote(path: &Path) -> io::Result<Self> {
        Self::bind_as(path, true)
    }

    fn bind_as(path: &Path, remote: bool) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            remote,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serve forever, one thread per connection.
    pub fn run(self, gate: Arc<Gate<SystemHost>>) {
        let remote = self.remote;
        for stream in self.listener.incoming() {
            let Ok(stream) = stream else { continue };
            let gate = Arc::clone(&gate);
            thread::spawn(move || {
                let _ = serve_one(stream, &gate, remote);
            });
        }
    }
}

fn serve_one(stream: UnixStream, gate: &Gate<SystemHost>, remote: bool) -> io::Result<()> {
    let Some(pid) = macos::peer_pid(&stream) else {
        return Ok(());
    }; // peer gone (e.g. `laplus status`)
    let mut line = String::new();
    BufReader::new((&stream).take(MAX_REQUEST)).read_line(&mut line)?;
    if line.is_empty() {
        return Ok(());
    }
    let resp = match serde_json::from_str::<Request>(&line) {
        Err(e) => Response::error(2, format!("laplus: bad request: {e}")),
        Ok(Request {
            call: Call::Health, ..
        }) => health(gate),
        Ok(req) => match session_of(req, pid, gate, remote) {
            Err(resp) => resp,
            Ok((session, req)) => catch_unwind(AssertUnwindSafe(|| {
                // The shim closes the connection when its call is cancelled or
                // times out: an approved write must not run after that.
                gate.handle_while(session, &req, &|| !macos::peer_closed(&stream))
            }))
            .unwrap_or_else(|_| {
                Response::error(1, "laplus: internal error (see ~/.laplus/laplus.log)")
            }),
        },
    };
    let mut out = serde_json::to_vec(&resp).map_err(io::Error::other)?;
    out.push(b'\n');
    (&stream).write_all(&out)
}

/// Answer `laplus doctor`: run `op whoami` the way every request runs op.
/// Only the exit code and the first stderr line go back: whoami's stdout names
/// the account, and doctor may run outside any agent session.
fn health(gate: &Gate<SystemHost>) -> Response {
    let out = gate.keepalive(|s| s.is_remote() || macos::procs::alive(s));
    let first = String::from_utf8_lossy(&out.stderr)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    Response {
        rc: out.rc,
        stderr: first.into_bytes(),
        ..Response::ok()
    }
}

/// The caller's session: from the peer pid on the local socket, from the
/// request's checked origin on the remote one. An origin on the local socket is
/// refused, so a local caller cannot pose as another session.
fn session_of(
    mut req: Request,
    pid: u32,
    gate: &Gate<SystemHost>,
    remote: bool,
) -> Result<(Session, Request), Response> {
    if !remote {
        if req.origin.is_some() {
            return Err(Response::error(
                2,
                "laplus: origin is only accepted on the remote socket",
            ));
        }
        return match macos::procs::find_session(pid, &gate.host().config().agent_names) {
            Some(session) => Ok((session, req)),
            None => Err(Response::error(
                126,
                "laplus: caller is not inside an agent session; use op directly",
            )),
        };
    }
    let origin = req
        .origin
        .take()
        .ok_or_else(|| Response::error(2, "laplus: a remote request must name its origin"))?
        .checked()
        .map_err(|e| Response::error(2, format!("laplus: bad origin: {e}")))?;
    let session = Session {
        pid: origin.pid,
        start_us: origin.start_us,
        host: origin.host.clone(),
    };
    req.origin = Some(origin);
    Ok((session, req))
}

/// `laplus serve`: run the daemon with Touch ID approval.
pub fn main(cfg: Config) -> io::Result<()> {
    macos::become_session_leader();
    let server = Server::bind(&cfg.socket())?;
    let remote = Server::bind_remote(&cfg.remote_socket())?;
    let keepalive = cfg.keepalive;
    let approver = host::owner_approver(&cfg);
    let gate = Arc::new(
        Gate::new(SystemHost::new(cfg.clone(), approver), cfg.grant_ttl)
            .with_approval_budget(cfg.approval_budget),
    );
    if !keepalive.is_zero() {
        let gate = Arc::clone(&gate);
        thread::spawn(move || {
            loop {
                thread::sleep(keepalive);
                // A remote session's process cannot be checked from here; its
                // grants end with their TTL.
                let out = gate.keepalive(|s| s.is_remote() || macos::procs::alive(s));
                if out.rc != 0 {
                    // The daemon lost 1Password's authorization (12 h cap, app locked):
                    // the next op needs the owner at the Mac.
                    eprintln!(
                        "laplus: keepalive op whoami failed (rc {}): {}",
                        out.rc,
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
            }
        });
    }
    eprintln!(
        "laplus: listening on {} and {} (remote)",
        server.path().display(),
        remote.path().display()
    );
    {
        let gate = Arc::clone(&gate);
        thread::spawn(move || remote.run(gate));
    }
    server.run(gate);
    Ok(())
}

/// `laplus status`: is the daemon reachable?
pub fn status(cfg: &Config) -> bool {
    let sock = cfg.socket();
    println!(
        "socket: {} {}",
        sock.display(),
        if sock.exists() { "exists" } else { "missing" }
    );
    match UnixStream::connect(&sock) {
        Ok(_) => {
            println!("daemon: running");
            true
        }
        Err(e) => {
            println!("daemon: not reachable: {e}");
            false
        }
    }
}
