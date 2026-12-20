//! `laplus phone`: laplus's own phone approver, a Home Screen web app (PWA)
//! with Web Push, so the owner approves from their phone while away from the
//! Mac. A separate process from the daemon (its own launch agent): the
//! daemon, which holds 1Password's authorization, opens no network port.
//!
//! - `laplus phone serve`: the service. HTTP on 127.0.0.1 (put HTTPS in front
//!   with `tailscale serve`), and `~/.laplus/phone.sock` for the commands below.
//! - `laplus phone ask`: the away approver (see [`crate::away`]): reads the
//!   request on stdin, asks the phone, exits 0 approved, 1 declined.
//! - `laplus phone pair`: a one-time code that pairs a phone and registers its
//!   passkey. Every approval is that passkey's signature (Face ID on the
//!   phone) over a challenge made for that request: see [`laplus_core::phone`].
//! - `laplus phone status`, `laplus phone reset` (forget every phone).

pub mod push;
pub mod server;
pub mod store;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::config::Config;

pub(crate) const B64: base64::engine::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

const USAGE: &str = "\
usage: laplus phone [serve|pair|status|reset|ask]
  serve    run the phone service (its launch agent runs this)
  pair     show a one-time code that pairs a phone (with Face ID) for approvals
  status   the service's address, paired phones and push subscriptions
  reset    forget every paired phone
  ask      the away approver: the request as JSON on stdin; exit 0 approved, 1 declined";

/// `n` random bytes from the kernel.
pub fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    if let Err(e) = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)) {
        // Without randomness nothing here is safe: stop rather than go on.
        panic!("laplus phone: no randomness: {e}");
    }
    buf
}

/// A new private (0600) file holding `bytes`, in the temporary directory.
pub fn private_temp(tag: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let name: [u8; 9] = random();
    let path = std::env::temp_dir().join(format!("laplus-{tag}-{}", hex(&name)));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| e.to_string())?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    Ok(path)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn main(cfg: &Config, args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("serve") => match server::serve(cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("laplus phone: {e}");
                ExitCode::FAILURE
            }
        },
        Some("ask") => ask(&cfg.phone_socket()),
        Some("pair") => pair(cfg),
        Some("status") => command(cfg, "status"),
        Some("reset") => command(cfg, "reset"),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// One JSON line to the service, one back.
pub fn call(socket: &Path, msg: &serde_json::Value) -> Result<serde_json::Value, String> {
    let stream = UnixStream::connect(socket).map_err(|e| {
        format!(
            "the phone service is not running ({}: {e}); see `laplus phone status`",
            socket.display()
        )
    })?;
    (&stream)
        .write_all(format!("{msg}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(&stream)
        .take(1 << 20)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&line).map_err(|_| "the phone service closed the request".to_owned())
}

/// The away approver: the daemon's request (see [`crate::away`]) on stdin.
/// Killing this process withdraws the request from the phone.
fn ask(socket: &Path) -> ExitCode {
    let mut input = String::new();
    if std::io::stdin()
        .take(1 << 20)
        .read_to_string(&mut input)
        .is_err()
    {
        eprintln!("laplus phone: cannot read the request");
        return ExitCode::from(2);
    }
    let Ok(request) = serde_json::from_str::<serde_json::Value>(&input) else {
        eprintln!("laplus phone: the request is not JSON");
        return ExitCode::from(2);
    };
    match call(
        socket,
        &serde_json::json!({"op": "ask", "request": request}),
    ) {
        Ok(r) if r["ok"] == true => ExitCode::SUCCESS,
        Ok(r) if r["declined"] == true => {
            eprintln!("{}", r["why"].as_str().unwrap_or("declined on the phone"));
            ExitCode::from(1)
        }
        Ok(r) => {
            eprintln!(
                "{}",
                r["why"].as_str().unwrap_or("the phone service failed")
            );
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn pair(cfg: &Config) -> ExitCode {
    let r = match call(&cfg.phone_socket(), &serde_json::json!({"op": "pair"})) {
        Ok(r) if r["ok"] == true => r,
        Ok(r) => {
            eprintln!(
                "laplus phone: {}",
                r["why"].as_str().unwrap_or("cannot pair")
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("laplus phone: {e}");
            return ExitCode::FAILURE;
        }
    };
    let url = r["url"].as_str().unwrap_or_default();
    let code = r["code"].as_str().unwrap_or_default();
    let qr_url = pair_qr_url(url, code);
    if let Ok(qr) = qrcode::QrCode::new(qr_url.as_bytes()) {
        let art = qr
            .render::<qrcode::render::unicode::Dense1x2>()
            .quiet_zone(true)
            .build();
        println!("{art}");
    }
    println!(
        "On the phone: scan the code above (opens {url} with the code ready to copy/fill),\n\
         Share → Add to Home Screen, open laplus from the Home Screen, and pair within {} minutes:\n\n    {code}\n\n\
         The phone then registers a passkey: every approval asks for its Face ID.",
        server::PAIRING_TTL.as_secs() / 60
    );
    ExitCode::SUCCESS
}

/// URL put in the pairing QR code: the code lives in the `#` fragment so it
/// never travels in HTTP requests or server logs.
fn pair_qr_url(url: &str, code: &str) -> String {
    let base = url.trim_end_matches('/');
    format!("{base}/#code={code}")
}

fn command(cfg: &Config, op: &str) -> ExitCode {
    match call(&cfg.phone_socket(), &serde_json::json!({"op": op})) {
        Ok(r) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&r).unwrap_or_else(|_| r.to_string())
            );
            if r["ok"] == true {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("laplus phone: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::pair_qr_url;

    #[test]
    fn pair_qr_puts_code_in_fragment() {
        assert_eq!(
            pair_qr_url("https://mac.ts.net:8789", "ABCD-EFGH"),
            "https://mac.ts.net:8789/#code=ABCD-EFGH"
        );
        assert_eq!(
            pair_qr_url("https://mac.ts.net:8789/", "ABCD-EFGH"),
            "https://mac.ts.net:8789/#code=ABCD-EFGH"
        );
    }
}
