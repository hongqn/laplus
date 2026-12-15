//! `laplus` binary. Invoked as `op` (through a symlink) it is the shim;
//! otherwise it takes a subcommand.

use std::env;
use std::path::Path;
use std::process::ExitCode;

use laplus::config::Config;
use laplus::macos::touchid;
use laplus::{daemon, shim};

const USAGE: &str = "\
usage: laplus [serve|status|doctor|check-away|guide|phone]
  serve        run the daemon (default; launchd runs this)
  status       check that the daemon is reachable
  doctor       check everything laplus needs, end to end (op, PATH, phone)
  check-away   send a test request through the away approver (approve it)
  guide        what laplus is and how coding agents work with it
  phone        approve from your phone: pair it, run the phone service (`laplus phone`)
Invoked as `op` (symlink), laplus is the op shim.";

fn main() -> ExitCode {
    let mut args = env::args();
    let argv0 = args.next().unwrap_or_default();
    let args: Vec<String> = args.collect();
    let cfg = Config::from_env();
    if Path::new(&argv0).file_name().is_some_and(|n| n == "op") {
        return shim::main(&cfg, args);
    }
    match args.first().map(String::as_str) {
        None | Some("serve") => match daemon::main(cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("laplus: {e}");
                ExitCode::FAILURE
            }
        },
        Some("doctor") => {
            if laplus::doctor::main(&cfg) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("status") => {
            if daemon::status(&cfg) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("check-away") => {
            let prompt = laplus_core::Prompt {
                action: laplus_core::Action::Read,
                targets: vec!["op://test/laplus-check-away".into()],
                session: "laplus check-away".into(),
                cwd: String::new(),
                reason: "test away approval: approving it reads nothing".into(),
                command: "laplus check-away".into(),
                workspace: env::var("CMUX_WORKSPACE_ID").unwrap_or_default(),
                surface: env::var("CMUX_SURFACE_ID").unwrap_or_default(),
            };
            eprintln!(
                "waiting for the answer through {}...",
                cfg.away_approver.display()
            );
            let answer = laplus::away::ask(&prompt, &cfg.away_approver, cfg.away_timeout);
            if answer.ok {
                println!("approved on the phone");
                ExitCode::SUCCESS
            } else {
                println!("not approved: {}", answer.why);
                ExitCode::from(1)
            }
        }
        // Internal: the daemon starts op through this; see `exec_disclaimed`.
        Some("exec-op") if args.len() > 1 => {
            let err = laplus::macos::exec_disclaimed(&args[1], &args[2..]);
            eprintln!("laplus: cannot run {}: {err}", args[1]);
            ExitCode::from(127)
        }
        // Internal: the forward launch agent runs this so macOS attributes the
        // background item to `laplus` (not `sh`) while picking an active Rex session.
        Some("forward") if args.len() == 3 => forward(&cfg, &args[1], &args[2]),
        // Internal: the daemon runs this as a child to show one dialog.
        Some("touchid") => match touchid::authenticate(&args[1..].join(" ")) {
            Ok(()) => {
                println!("approved");
                ExitCode::SUCCESS
            }
            Err(touchid::Failure::Denied(why)) => {
                println!("denied: {why}");
                ExitCode::from(1)
            }
            Err(touchid::Failure::Unavailable(why)) => {
                println!("unavailable: {why}");
                ExitCode::from(3)
            }
        },
        Some("phone") => laplus::phone::main(&cfg, &args[1..]),
        Some("guide") => {
            print!("{}", include_str!("guide.txt"));
            ExitCode::SUCCESS
        }
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("laplus: unknown command {other:?}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn forward(cfg: &Config, rex: &str, host: &str) -> ExitCode {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    let out = match Command::new(rex)
        .args(["-S", host, "ls", "-q", "--short=false"])
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            eprintln!("laplus forward: {rex}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !out.status.success() {
        eprintln!(
            "laplus forward: {rex} -S {host} ls failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        return ExitCode::FAILURE;
    }
    let Some(session) = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
    else {
        eprintln!("laplus forward: no Rex session on {host}");
        return ExitCode::FAILURE;
    };
    let spec = format!("~/.laplus/upstream.sock:{}", cfg.remote_socket().display());
    let err = Command::new(rex)
        .args(["-S", host, "forward", "new", "-s", &session, "-R", &spec])
        .exec();
    eprintln!("laplus forward: cannot exec {rex}: {err}");
    ExitCode::from(127)
}
