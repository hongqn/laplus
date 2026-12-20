//! [`SystemHost`]: the real [`Host`] the daemon runs the gate with.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use laplus_core::{Answer, AuditEntry, Host, ItemInfo, OpOutput, Prompt, Session};

use crate::config::Config;
use crate::{away, child, macos};

/// Caller variables passed on to `op`. Everything else comes from the daemon.
const PASS_ENV: &[&str] = &[
    "OP_ACCOUNT",
    "OP_FORMAT",
    "OP_ISO_TIMESTAMPS",
    "OP_CACHE",
    "OP_CONFIG_DIR",
];

/// Longest wait for an item's title before a prompt (`op item list` takes
/// about 1.5 s); past it the prompt shows the ID.
const TITLE_TIMEOUT: Duration = Duration::from_secs(8);

/// Decides a [`Prompt`]. The daemon uses [`owner_approver`]; tests use fakes.
/// Gets the prompt and the time the owner has to answer it.
pub type Approver = Box<dyn Fn(&Prompt, Duration) -> Answer + Send + Sync>;

pub struct SystemHost {
    cfg: Config,
    approver: Approver,
}

impl std::fmt::Debug for SystemHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemHost")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl SystemHost {
    /// `op argv...` as the daemon runs it: through `laplus exec-op`, so op is
    /// its own responsible process (macOS lets 1Password-signed op read
    /// 1Password's app data, not laplus), with the daemon's environment minus
    /// proxies plus the caller's [`PASS_ENV`] variables.
    fn op_command(
        &self,
        argv: &[String],
        cwd: &str,
        caller_env: &BTreeMap<String, String>,
    ) -> Command {
        let mut cmd = Command::new(&self.cfg.launcher);
        cmd.arg("exec-op")
            .arg(&self.cfg.real_op)
            .args(argv)
            .env_clear();
        // Proxies are dropped: op talks to the local app, and a proxy only gets in the way.
        cmd.envs(std::env::vars().filter(|(k, _)| !k.to_lowercase().contains("proxy")));
        cmd.envs(
            caller_env
                .iter()
                .filter(|(k, _)| PASS_ENV.contains(&k.as_str())),
        );
        if Path::new(cwd).is_dir() {
            cmd.current_dir(cwd);
        }
        cmd
    }

    pub fn new(cfg: Config, approver: Approver) -> Self {
        Self { cfg, approver }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }
}

impl Host for SystemHost {
    fn now(&self) -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    }

    fn ask(&self, prompt: &Prompt, within: Duration) -> Answer {
        (self.approver)(prompt, within)
    }

    fn describe(&self, session: &Session) -> String {
        macos::procs::describe(session)
    }

    fn run_op(
        &self,
        argv: &[String],
        cwd: &str,
        stdin: Option<&[u8]>,
        caller_env: &BTreeMap<String, String>,
    ) -> OpOutput {
        let mut cmd = self.op_command(argv, cwd, caller_env);
        match child::run(&mut cmd, stdin, self.cfg.op_timeout) {
            Ok(Some(out)) => OpOutput {
                rc: out.status.code().unwrap_or(1),
                stdout: laplus_core::Secret::new(out.stdout),
                stderr: out.stderr,
            },
            Ok(None) => OpOutput {
                rc: 124,
                stderr: b"laplus: op timed out (1Password locked or waiting for approval?)\n"
                    .to_vec(),
                ..OpOutput::default()
            },
            Err(e) => OpOutput {
                rc: 127,
                stderr: format!("laplus: cannot run {}: {e}\n", self.cfg.launcher.display())
                    .into_bytes(),
                ..OpOutput::default()
            },
        }
    }

    fn item_info(&self, vault: &str, id: &str) -> Option<ItemInfo> {
        let mut argv: Vec<String> = ["item", "list", "--format", "json"]
            .map(String::from)
            .into();
        if !vault.is_empty() {
            argv.extend(["--vault".into(), vault.into()]);
        }
        let mut cmd = self.op_command(&argv, "/", &BTreeMap::new());
        let out = child::run(&mut cmd, None, TITLE_TIMEOUT).ok()??;
        parse_item_info(&out.stdout, id)
    }

    fn read_file(&self, path: &Path) -> io::Result<String> {
        fs::read_to_string(path)
    }

    fn write_file(
        &self,
        path: &Path,
        contents: &[u8],
        mode: u32,
        overwrite: bool,
    ) -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).mode(mode);
        if overwrite {
            opts.create(true).truncate(true);
        } else {
            opts.create_new(true);
        }
        let mut f = opts.open(path)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(contents)
    }

    fn audit(&self, entry: &AuditEntry) {
        let path = self.cfg.audit_log();
        let line = match serde_json::to_string(entry) {
            Ok(l) => l + "\n",
            Err(_) => return,
        };
        let _ = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| f.write_all(line.as_bytes()));
    }
}

/// Ask the owner where they are: with Touch ID at the Mac, through the away
/// approver (their phone) when they are away (screen locked or idle for 2 minutes). A
/// Touch ID dialog nobody answers falls back to the phone, for an owner who
/// just walked away.
pub fn owner_approver(cfg: &Config) -> Approver {
    let cfg = cfg.clone();
    Box::new(move |prompt: &Prompt, within: Duration| {
        let deadline = Instant::now() + within;
        if macos::owner_away() {
            return away::ask(prompt, &cfg.away_approver, cfg.away_timeout.min(within));
        }
        if let Some(answer) = touchid(prompt, cfg.touchid_timeout.min(within)) {
            return answer;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left < MIN_AWAY_TIME {
            return Answer::no(format!("no answer within {}s", within.as_secs()));
        }
        away::ask(prompt, &cfg.away_approver, cfg.away_timeout.min(left))
    })
}

/// Less time than this left after Touch ID: not worth a phone request.
const MIN_AWAY_TIME: Duration = Duration::from_secs(10);

/// The Touch ID dialog, run as a child. `None` if nobody answered in time.
fn touchid(prompt: &Prompt, timeout: Duration) -> Option<Answer> {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            return Some(Answer::no(format!(
                "cannot find the laplus executable: {e}"
            )));
        }
    };
    match child::run(
        Command::new(exe).arg("touchid").arg(prompt.text(600)),
        None,
        timeout,
    ) {
        Ok(Some(out)) if out.status.success() => Some(Answer::yes()),
        Ok(Some(out)) => {
            let msg = String::from_utf8_lossy(&[out.stdout, out.stderr].concat())
                .trim()
                .to_owned();
            Some(Answer::no(if msg.is_empty() {
                "denied".into()
            } else {
                msg
            }))
        }
        Ok(None) => None,
        Err(e) => Some(Answer::no(format!("cannot show the Touch ID dialog: {e}"))),
    }
}

/// Extract title and vault name for `id` from `op item list --format json`.
fn parse_item_info(json: &[u8], id: &str) -> Option<ItemInfo> {
    let items: Vec<serde_json::Value> = serde_json::from_slice(json).ok()?;
    let item = items.iter().find(|i| i["id"].as_str() == Some(id))?;
    let title = item["title"].as_str()?.to_owned();
    let vault = item["vault"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    Some(ItemInfo { title, vault })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_title_and_vault_name_from_item_list() {
        let json = br#"[
            {"id": "aaa", "title": "Cloudflare", "vault": {"id": "v1", "name": "SA"}},
            {"id": "bbb", "title": "NoVault"}
        ]"#;
        assert_eq!(
            parse_item_info(json, "aaa"),
            Some(ItemInfo {
                title: "Cloudflare".into(),
                vault: "SA".into(),
            })
        );
        assert_eq!(
            parse_item_info(json, "bbb"),
            Some(ItemInfo {
                title: "NoVault".into(),
                vault: String::new(),
            })
        );
        assert_eq!(parse_item_info(json, "missing"), None);
    }
}
