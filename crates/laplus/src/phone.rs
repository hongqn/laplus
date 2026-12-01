//! Approval on the phone, through a running psycommux.
//!
//! laplus speaks psycommux's `secret` request protocol: one JSON line
//! `{"label", "workspace_id", "surface_id"}` on psycommux's 0600 unix socket;
//! psycommux pushes the request to the phone and answers with
//! `{"ok": true, "value": ...}` or `{"ok": false, "error": ...}`. The owner
//! approves by answering `y`; anything else, or declining, is a denial.
//! Closing the connection withdraws the request.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use laplus_core::{Answer, Prompt};

/// psycommux accepts labels up to this many characters.
const LABEL_LIMIT: usize = 200;

/// Ask the owner on the phone and wait up to `timeout`.
pub fn ask(prompt: &Prompt, socket: &Path, timeout: Duration) -> Answer {
    match request(prompt, socket, timeout) {
        Ok(Some(value)) if approves(&value) => Answer::yes(),
        // Never echo the value: the owner may have typed something private by mistake.
        Ok(Some(_)) => Answer::no("not approved on the phone (approve by answering y)"),
        Ok(None) => Answer::no("declined on the phone"),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Answer::no(format!(
                "no answer on the phone within {}s",
                timeout.as_secs()
            ))
        }
        Err(e) => Answer::no(format!(
            "the owner is away and phone approval failed: {e} (is psycommux running? {})",
            socket.display()
        )),
    }
}

/// The answer typed on the phone, or `None` if declined there.
fn request(prompt: &Prompt, socket: &Path, timeout: Duration) -> io::Result<Option<String>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    let ask = serde_json::json!({
        "label": prompt.brief(LABEL_LIMIT),
        "workspace_id": prompt.workspace,
        "surface_id": prompt.surface,
    });
    stream.write_all(format!("{ask}\n").as_bytes())?;
    let mut line = String::new();
    if BufReader::new(&stream).read_line(&mut line)? == 0 {
        return Err(io::Error::other("psycommux closed the request"));
    }
    let reply: serde_json::Value = serde_json::from_str(line.trim()).map_err(io::Error::other)?;
    if reply.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        let value = reply.get("value").and_then(serde_json::Value::as_str);
        Ok(Some(value.unwrap_or_default().to_owned()))
    } else {
        Ok(None)
    }
}

/// Whether a typed answer means "approve".
fn approves(value: &str) -> bool {
    matches!(
        value.trim().to_lowercase().as_str(),
        "y" | "yes" | "ok" | "是" | "批准" | "同意"
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::thread;

    use laplus_core::Action;

    use super::*;

    fn prompt() -> Prompt {
        Prompt {
            action: Action::Read,
            targets: vec!["op://V/I".into()],
            session: "proj · 1234".into(),
            cwd: "/".into(),
            reason: String::new(),
            command: "op read op://V/I/f".into(),
            workspace: "ws".into(),
            surface: "sf".into(),
        }
    }

    /// A fake psycommux that answers one request with `reply` and hands back
    /// what it was asked.
    fn fake(reply: &'static str) -> (std::path::PathBuf, thread::JoinHandle<String>) {
        let path = std::env::temp_dir().join(format!(
            "lpl-phone-{}-{}.sock",
            std::process::id(),
            reply.len()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&s).read_line(&mut line).unwrap();
            if !reply.is_empty() {
                s.write_all(reply.as_bytes()).unwrap();
            } else {
                thread::sleep(Duration::from_millis(500));
            }
            line
        });
        (path, handle)
    }

    #[test]
    fn y_approves_and_request_carries_label_and_location() {
        let (path, h) = fake("{\"ok\":true,\"value\":\" Y \"}\n");
        assert_eq!(ask(&prompt(), &path, Duration::from_secs(5)), Answer::yes());
        let sent: serde_json::Value = serde_json::from_str(&h.join().unwrap()).unwrap();
        assert!(sent["label"].as_str().unwrap().contains("op://V/I"));
        assert_eq!(
            (sent["workspace_id"].as_str(), sent["surface_id"].as_str()),
            (Some("ws"), Some("sf"))
        );
    }

    #[test]
    fn other_answers_and_declines_deny_without_echoing() {
        let (path, _h) = fake("{\"ok\":true,\"value\":\"hunter2\"}\n");
        let a = ask(&prompt(), &path, Duration::from_secs(5));
        assert!(!a.ok && !a.why.contains("hunter2"), "{a:?}");
        let (path, _h) = fake("{\"ok\":false,\"error\":\"declined on the phone\"}\n");
        assert!(!ask(&prompt(), &path, Duration::from_secs(5)).ok);
    }

    #[test]
    fn timeout_and_missing_psycommux_deny() {
        let (path, _h) = fake("");
        let a = ask(&prompt(), &path, Duration::from_millis(100));
        assert!(!a.ok && a.why.contains("no answer"), "{a:?}");
        let a = ask(
            &prompt(),
            Path::new("/nonexistent/sock"),
            Duration::from_secs(1),
        );
        assert!(!a.ok && a.why.contains("psycommux"), "{a:?}");
    }
}
