//! Approval while the owner is away from the Mac, through a program of the
//! owner's choice (`LAPLUS_AWAY_APPROVER`) that reaches their phone.
//!
//! laplus knows nothing about the channel. The contract:
//! - stdin: one JSON object, [`request`]: `brief` (one line, at most 200
//!   characters), `text` (the full dialog text), the same in layers for a
//!   sheet: `headline` ("laplus: read"), `targets`, `reason` (empty when the
//!   agent gave none) and `details` (lines: session, command), and `action`
//!   (`read`/`write`), `session`, `command`, `workspace`, `surface` (cmux
//!   ids, may be empty) and `timeout` (seconds). No secret values.
//! - exit 0: approved; exit 1: declined (the first stderr line may say why);
//!   anything else: the channel failed.
//! - after `timeout` the program is killed, which must withdraw the request.
//!
//! `adapters/psycommux.sh` is the adapter for psycommux's `confirm`.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use laplus_core::{Action, Answer, Prompt};

use crate::child;

/// Longest `brief` sent.
const BRIEF_LIMIT: usize = 200;

/// The JSON the approver reads on stdin.
pub fn request(prompt: &Prompt, timeout: Duration) -> serde_json::Value {
    serde_json::json!({
        "brief": prompt.brief(BRIEF_LIMIT),
        "text": prompt.text(600),
        "headline": prompt.headline(),
        "details": prompt.details(),
        "action": match prompt.action {
            Action::Read => "read",
            Action::Write => "write",
        },
        "targets": prompt.targets,
        "session": prompt.session,
        "reason": prompt.reason,
        "command": prompt.command,
        "workspace": prompt.workspace,
        "surface": prompt.surface,
        "timeout": timeout.as_secs(),
    })
}

/// Ask the away owner through `approver`, waiting up to `timeout`.
pub fn ask(prompt: &Prompt, approver: &Path, timeout: Duration) -> Answer {
    let input = request(prompt, timeout).to_string();
    match child::run(&mut Command::new(approver), Some(input.as_bytes()), timeout) {
        Ok(Some(out)) => {
            let why = String::from_utf8_lossy(&out.stderr)
                .lines()
                .next()
                .unwrap_or_default()
                .trim()
                .chars()
                .take(200)
                .collect::<String>();
            match out.status.code() {
                Some(0) => Answer::yes(),
                // The approver's own words, if it says why.
                Some(1) if why.is_empty() => Answer::no("declined on the phone"),
                Some(1) => Answer::no(why),
                _ => Answer::no(format!(
                    "the owner is away and {} failed ({}): {why}",
                    approver.display(),
                    out.status
                )),
            }
        }
        Ok(None) => Answer::no(format!(
            "no answer on the phone within {}s",
            timeout.as_secs()
        )),
        Err(e) => Answer::no(format!(
            "the owner is away and {} cannot run: {e}",
            approver.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    fn prompt() -> Prompt {
        Prompt {
            action: Action::Read,
            targets: vec!["op://V/I".into()],
            session: "proj · 1234".into(),
            cwd: "/".into(),
            reason: "deploy".into(),
            command: "op read op://V/I/f".into(),
            workspace: "ws".into(),
            surface: "sf".into(),
        }
    }

    /// A script approver; `body` sees the request in `$in`.
    fn approver(name: &str, body: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("lpl-away-{}-{name}", std::process::id()));
        std::fs::write(&path, format!("#!/bin/sh\nin=$(cat)\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn exit_codes_decide() {
        let t = Duration::from_secs(5);
        let yes = approver("yes", "exit 0");
        assert_eq!(ask(&prompt(), &yes, t), Answer::yes());
        let no = approver("no", "echo 'tapped Decline' >&2; exit 1");
        let a = ask(&prompt(), &no, t);
        assert!(!a.ok && a.why.contains("tapped Decline"), "{a:?}");
        let broken = approver("broken", "echo 'cannot reach psycommux' >&2; exit 2");
        let a = ask(&prompt(), &broken, t);
        assert!(!a.ok && a.why.contains("cannot reach psycommux"), "{a:?}");
        let a = ask(&prompt(), Path::new("/nonexistent/approver"), t);
        assert!(!a.ok && a.why.contains("cannot run"), "{a:?}");
    }

    #[test]
    fn approver_reads_the_request_on_stdin() {
        let out = std::env::temp_dir().join(format!("lpl-away-{}-seen", std::process::id()));
        let spy = approver("spy", &format!("printf '%s' \"$in\" > {}", out.display()));
        ask(&prompt(), &spy, Duration::from_secs(5));
        let seen: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert!(seen["brief"].as_str().unwrap().contains("op://V/I"));
        assert_eq!(seen["action"], "read");
        assert_eq!(seen["reason"], "deploy");
        assert_eq!(seen["workspace"], "ws");
        assert_eq!(seen["timeout"], 5);
    }

    #[test]
    fn unanswered_is_killed_and_denied() {
        let slow = approver("slow", "sleep 5");
        let t = std::time::Instant::now();
        let a = ask(&prompt(), &slow, Duration::from_millis(200));
        assert!(!a.ok && a.why.contains("no answer"), "{a:?}");
        assert!(t.elapsed() < Duration::from_secs(3));
    }
}
