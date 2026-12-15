//! Settings, all from environment variables with defaults. Read once at startup.

use std::env;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    /// The real 1Password CLI. `LAPLUS_REAL_OP`, default [`find_real_op`].
    pub real_op: PathBuf,
    /// The laplus executable. The daemon starts op through `laplus exec-op`
    /// (see [`crate::macos::exec_disclaimed`]). Default: the running executable.
    pub launcher: PathBuf,
    /// Socket, audit log and daemon log live here. `LAPLUS_STATE_DIR`, default `~/.laplus`.
    pub state_dir: PathBuf,
    /// Executable basenames that start an agent session. `LAPLUS_AGENT_NAMES` (comma-separated).
    pub agent_names: Vec<String>,
    /// How long a read grant lasts. `LAPLUS_GRANT_TTL` (seconds).
    pub grant_ttl: Duration,
    /// Interval of the `op whoami` keepalive; 0 turns it off. `LAPLUS_KEEPALIVE` (seconds).
    pub keepalive: Duration,
    /// Limit for one `op` run. `LAPLUS_OP_TIMEOUT` (seconds). A locked
    /// 1Password makes op wait here until someone unlocks it at the Mac.
    pub op_timeout: Duration,
    /// The whole approval of one request (title lookup, Touch ID, phone),
    /// from its arrival. `LAPLUS_APPROVAL_BUDGET` (seconds). Budget plus
    /// `op_timeout` stays under an agent's 2-minute Bash timeout, so the agent
    /// always gets laplus's answer (checked in `spec/Approval.tla`).
    pub approval_budget: Duration,
    /// Limit for the Touch ID dialog before falling back to the phone.
    /// `LAPLUS_TOUCHID_TIMEOUT` (seconds).
    pub touchid_timeout: Duration,
    /// The program that asks the owner on their phone while they are away
    /// (see [`crate::away`]). `LAPLUS_AWAY_APPROVER`, default
    /// `~/.local/laplus/bin/away-approver`.
    pub away_approver: PathBuf,
    /// Limit for one approval while away. `LAPLUS_AWAY_TIMEOUT` (seconds).
    /// The approval budget may cut it shorter.
    pub away_timeout: Duration,
    /// This host's name in a remote caller's prompts. `LAPLUS_HOST`, default
    /// the short host name.
    pub host_name: String,
    /// The phone service's local HTTP port (127.0.0.1). `LAPLUS_PHONE_PORT`.
    pub phone_port: u16,
    /// The phone app's address, `https://…`. `LAPLUS_PHONE_URL`, default this
    /// Mac's Tailscale name on [`PHONE_PUBLIC_PORT`].
    pub phone_url: Option<String>,
}

/// The HTTPS port `tailscale serve` puts in front of the phone service.
pub const PHONE_PUBLIC_PORT: u16 = 8789;

/// Default executable basenames that start an agent session when
/// `LAPLUS_AGENT_NAMES` is unset.
pub const DEFAULT_AGENT_NAMES: &[&str] = &["claude", "agy"];

/// Parse `LAPLUS_AGENT_NAMES`, falling back to [`DEFAULT_AGENT_NAMES`].
fn parse_agent_names(raw: Option<String>) -> Vec<String> {
    raw.map_or_else(
        || {
            DEFAULT_AGENT_NAMES
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        },
        |v| v.split(',').map(str::to_owned).collect(),
    )
}

impl Config {
    pub fn from_env() -> Self {
        let home = env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
        Self {
            real_op: var("LAPLUS_REAL_OP").map_or_else(find_real_op, PathBuf::from),
            launcher: env::current_exe().unwrap_or_else(|_| PathBuf::from("laplus")),
            state_dir: var("LAPLUS_STATE_DIR").map_or_else(|| home.join(".laplus"), PathBuf::from),
            agent_names: parse_agent_names(var("LAPLUS_AGENT_NAMES")),
            grant_ttl: secs("LAPLUS_GRANT_TTL", 12 * 3600),
            keepalive: secs("LAPLUS_KEEPALIVE", 300),
            op_timeout: secs("LAPLUS_OP_TIMEOUT", 20),
            approval_budget: secs("LAPLUS_APPROVAL_BUDGET", 90),
            touchid_timeout: secs("LAPLUS_TOUCHID_TIMEOUT", 60),
            away_approver: var("LAPLUS_AWAY_APPROVER").map_or_else(
                || home.join(".local/laplus/bin/away-approver"),
                PathBuf::from,
            ),
            away_timeout: secs("LAPLUS_AWAY_TIMEOUT", 100),
            host_name: var("LAPLUS_HOST").unwrap_or_else(crate::macos::short_host_name),
            phone_port: var("LAPLUS_PHONE_PORT")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8790),
            phone_url: var("LAPLUS_PHONE_URL"),
        }
    }

    /// The daemon's socket for shims on this Mac.
    pub fn socket(&self) -> PathBuf {
        self.state_dir.join("laplus.sock")
    }

    /// The daemon's socket for shims on other hosts, reached through a forward
    /// (`rex forward new -R '~/.laplus/upstream.sock':~/.laplus/remote.sock`).
    pub fn remote_socket(&self) -> PathBuf {
        self.state_dir.join("remote.sock")
    }

    /// On a host without a daemon: the forwarded end of the Mac's remote socket.
    pub fn upstream_socket(&self) -> PathBuf {
        self.state_dir.join("upstream.sock")
    }

    /// `laplus phone` commands reach the phone service here.
    pub fn phone_socket(&self) -> PathBuf {
        self.state_dir.join("phone.sock")
    }

    /// The phone service's keys, paired phones and push subscriptions.
    pub fn phone_store(&self) -> PathBuf {
        self.state_dir.join("phone.json")
    }

    pub fn audit_log(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn secs(name: &str, default: u64) -> Duration {
    Duration::from_secs(var(name).and_then(|v| v.parse().ok()).unwrap_or(default))
}

/// The real `op`: the first of `/opt/homebrew/bin/op` and `/usr/local/bin/op`
/// that is not laplus itself, else the newest Homebrew cask install. laplus
/// may be linked as `/opt/homebrew/bin/op`, so that agents whose PATH lacks the
/// shim directory still go through it; this keeps the shim from running itself.
pub fn find_real_op() -> PathBuf {
    let me = env::current_exe().and_then(std::fs::canonicalize).ok();
    let is_real = |p: &std::path::Path| {
        std::fs::canonicalize(p)
            .is_ok_and(|c| Some(&c) != me.as_ref() && c.file_name().is_some_and(|n| n == "op"))
    };
    for p in ["/opt/homebrew/bin/op", "/usr/local/bin/op"] {
        if is_real(p.as_ref()) {
            return p.into();
        }
    }
    newest_cask_op(std::path::Path::new("/opt/homebrew/Caskroom/1password-cli"))
        .unwrap_or_else(|| "/opt/homebrew/bin/op".into())
}

/// `<caskroom>/<version>/op` with the highest version.
fn newest_cask_op(caskroom: &std::path::Path) -> Option<PathBuf> {
    let version = |p: &PathBuf| -> Vec<u64> {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.split('.').filter_map(|x| x.parse().ok()).collect())
            .unwrap_or_default()
    };
    std::fs::read_dir(caskroom)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|d| d.join("op").is_file())
        .max_by_key(version)
        .map(|d| d.join("op"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_cask_version_wins() {
        let dir = std::env::temp_dir().join(format!("lpl-cask-{}", std::process::id()));
        for v in ["2.9.0", "2.34.1", "2.40.0"] {
            std::fs::create_dir_all(dir.join(v)).unwrap();
            std::fs::write(dir.join(v).join("op"), "").unwrap();
        }
        std::fs::create_dir_all(dir.join("3.0.0")).unwrap(); // no op inside
        assert_eq!(newest_cask_op(&dir), Some(dir.join("2.40.0/op")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_op_is_never_this_binary() {
        let me = std::fs::canonicalize(env::current_exe().unwrap()).unwrap();
        assert_ne!(std::fs::canonicalize(find_real_op()).ok(), Some(me));
    }

    #[test]
    fn default_agent_names_cover_claude_and_agy() {
        assert_eq!(parse_agent_names(None), vec!["claude", "agy"]);
        assert_eq!(
            parse_agent_names(Some("foo,bar".into())),
            vec!["foo", "bar"]
        );
    }
}
