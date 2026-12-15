//! `laplus doctor`: is laplus working end to end, right now?
//!
//! Each check is one thing that has broken in practice while the tests were
//! green: the daemon not running, `op` failing inside the daemon (1Password
//! locked, authorization lapsed, macOS refusing access after an update),
//! agents not reaching the shim (PATH, `brew upgrade` relinking `op`), and the
//! phone channel being down. `cargo xtask install` runs it last.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{env, fs};

use laplus_core::wire::{Call, Request, Response};

use crate::config::Config;

/// One check: what it says when it passes, or what is wrong and the fix.
type Check = Result<String, String>;

/// Run every check, print the results, and say whether all passed.
pub fn main(cfg: &Config) -> bool {
    let checks: Vec<(&str, Check)> = vec![
        ("daemon", daemon(cfg)),
        ("1Password through the daemon", op_health(cfg)),
        ("agents reach the shim", shim_on_path()),
        ("Homebrew's op", homebrew_op()),
        ("away approver", away_approver(cfg)),
    ];
    let mut ok = true;
    for (name, check) in checks {
        match check {
            Ok(msg) => println!("✓ {name}: {msg}"),
            Err(msg) => {
                ok = false;
                println!("✗ {name}: {msg}");
            }
        }
    }
    ok
}

fn daemon(cfg: &Config) -> Check {
    UnixStream::connect(cfg.socket())
        .map(|_| format!("listening on {}", cfg.socket().display()))
        .map_err(|e| {
            format!(
                "{} not reachable ({e}); start it: launchctl kickstart -k gui/$(id -u)/local.laplus",
                cfg.socket().display()
            )
        })
}

fn op_health(cfg: &Config) -> Check {
    let req = Request {
        cwd: "/".into(),
        reason: String::new(),
        env: Default::default(),
        origin: None,
        call: Call::Health,
    };
    let resp = ask(&cfg.socket(), &req, cfg.op_timeout + Duration::from_secs(5))
        .map_err(|e| format!("no answer from the daemon: {e}"))?;
    if resp.rc == 0 {
        return Ok("op whoami works".into());
    }
    Err(format!(
        "op whoami failed (rc {}): {}. At the Mac: unlock 1Password, then run `op vault list` \
         in an agent session and allow laplus in 1Password's dialog",
        resp.rc,
        resp.stderr_text().trim()
    ))
}

fn ask(socket: &Path, req: &Request, timeout: Duration) -> std::io::Result<Response> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    let mut line = serde_json::to_vec(req).map_err(std::io::Error::other)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut answer = String::new();
    BufReader::new(&stream).read_line(&mut answer)?;
    serde_json::from_str(&answer).map_err(std::io::Error::other)
}

/// The installed laplus binary, as every `op` link should resolve to it.
fn laplus_binary() -> Option<PathBuf> {
    env::current_exe().ok()?.canonicalize().ok()
}

fn shim_on_path() -> Check {
    let laplus = laplus_binary().ok_or("cannot find the laplus binary")?;
    let path = env::var_os("PATH").unwrap_or_default();
    let first = env::split_paths(&path)
        .map(|d| d.join("op"))
        .find(|p| p.is_file())
        .ok_or("no `op` on PATH")?;
    if first.canonicalize().ok().as_ref() == Some(&laplus) {
        Ok(format!("`op` on PATH is {}", first.display()))
    } else {
        Err(format!(
            "`op` on PATH is {}, not laplus; put ~/.local/laplus/bin first on PATH",
            first.display()
        ))
    }
}

fn homebrew_op() -> Check {
    let op = Path::new("/opt/homebrew/bin/op");
    if !op.exists() {
        return Ok("not installed".into());
    }
    let laplus = laplus_binary().ok_or("cannot find the laplus binary")?;
    if op.canonicalize().ok() == Some(laplus) {
        Ok("links to laplus".into())
    } else {
        Err(format!(
            "{} is the real op (after `brew upgrade`?): sessions without the shim on PATH \
             bypass laplus; run `cargo xtask install`",
            op.display()
        ))
    }
}

fn away_approver(cfg: &Config) -> Check {
    let path = &cfg.away_approver;
    let meta = fs::metadata(path)
        .map_err(|e| format!("{} missing ({e}): no approval while away", path.display()))?;
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("{} is not executable", path.display()));
    }
    let script = fs::read_to_string(path).unwrap_or_default();
    if script.contains("phone ask") {
        return phone(cfg);
    }
    // The psycommux adapter: psycommux must be running to reach the phone.
    if !script.contains("psycommux") {
        return Ok(format!("{} (not psycommux; not checked)", path.display()));
    }
    let dir = PathBuf::from(env::var("HOME").unwrap_or_default()).join(".psycommux");
    let live = fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("secret-"))
        })
        .find(|p| UnixStream::connect(p).is_ok());
    match live {
        Some(sock) => Ok(format!("psycommux is up ({})", sock.display())),
        None => Err(
            "psycommux is not running: start it from a cmux terminal and keep that terminal open"
                .into(),
        ),
    }
}

/// laplus's own phone app: the service runs, a phone is paired, and it gets
/// push notifications.
fn phone(cfg: &Config) -> Check {
    let status = crate::phone::call(&cfg.phone_socket(), &serde_json::json!({"op": "status"}))
        .map_err(|e| {
            format!("{e}; start it: launchctl kickstart -k gui/$(id -u)/local.laplus.phone")
        })?;
    let url = status["url"].as_str().unwrap_or_default();
    match (
        status["phones"].as_u64().unwrap_or(0),
        status["push_subscriptions"].as_u64().unwrap_or(0),
    ) {
        (0, _) => Err(format!(
            "laplus phone at {url}: no phone paired; run `laplus phone pair`"
        )),
        (_, 0) => Err(format!(
            "laplus phone at {url}: paired, but notifications are off; turn them on in the app"
        )),
        (p, n) => Ok(format!(
            "laplus phone at {url}: {p} phone(s) paired, {n} push subscription(s)"
        )),
    }
}
