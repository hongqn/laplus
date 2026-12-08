//! Repository automation. Run from anywhere in the repo:
//!
//! - `cargo xtask fmt`: format the workspace with this toolchain's rustfmt.
//! - `cargo xtask verify`: format check, clippy (warnings are errors), all tests.
//!   The one command that says whether a change is done.
//! - `cargo xtask install`: verify, build release, install the binary and the
//!   `op` shim into `~/.local/laplus/bin`, and (re)load the launch agent.
//! - `cargo xtask install-remote <host>`: install the shim on a Rex host (the
//!   same CPU and macOS) and a launch agent here that keeps the forward from
//!   its `~/.laplus/upstream.sock` to this Mac's daemon up.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::{env, fs, thread, time::Duration};

type Result<T = ()> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let task = env::args().nth(1).unwrap_or_default();
    let result = match (task.as_str(), env::args().nth(2)) {
        ("fmt", _) => run(&cargo_sub("fmt"), &["fmt", "--all"]),
        ("verify", _) => verify(),
        ("install", _) => install(),
        ("install-remote", Some(host)) => install_remote(&host),
        _ => Err("usage: cargo xtask <fmt|verify|install|install-remote HOST>".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_owned)
        .unwrap_or_default()
}

fn run(program: &str, args: &[&str]) -> Result {
    eprintln!("== {program} {}", args.join(" "));
    let status = Command::new(program)
        .args(args)
        .current_dir(root())
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} {} failed", args.join(" ")))
    }
}

/// `cargo <sub>` with the same toolchain that runs xtask. A plain `cargo clippy`
/// may pick `cargo-clippy` of another toolchain from `~/.cargo/bin` (rustup)
/// even when `cargo` itself is a different (e.g. Homebrew) install.
fn cargo_sub(sub: &str) -> String {
    let cargo = PathBuf::from(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    let sibling = cargo.with_file_name(format!("cargo-{sub}"));
    if sibling.is_file() {
        sibling.to_string_lossy().into_owned()
    } else {
        cargo.to_string_lossy().into_owned()
    }
}

fn cargo() -> String {
    env::var("CARGO").unwrap_or_else(|_| "cargo".into())
}

fn verify() -> Result {
    run(&cargo_sub("fmt"), &["fmt", "--all", "--check"])?;
    run(
        &cargo_sub("clippy"),
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--quiet",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run(&cargo(), &["test", "--workspace", "--quiet"])
}

fn install() -> Result {
    let home = PathBuf::from(env::var("HOME").map_err(|_| "HOME is not set")?);
    let bin = home.join(".local/laplus/bin");
    let state = home.join(".laplus");
    let plist = home.join("Library/LaunchAgents/local.laplus.plist");
    let uid = String::from_utf8(
        Command::new("id")
            .arg("-u")
            .output()
            .map_err(|e| e.to_string())?
            .stdout,
    )
    .map_err(|e| e.to_string())?
    .trim()
    .to_owned();

    verify()?;
    run(
        &cargo(),
        &["build", "--release", "--package", "laplus", "--quiet"],
    )?;

    eprintln!("== install into {}", bin.display());
    fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
    fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    set_mode(&state, 0o700)?;
    // Copy then rename: the running daemon keeps its old file until restarted.
    let staged = bin.join(".laplus.new");
    fs::copy(root().join("target/release/laplus"), &staged).map_err(|e| e.to_string())?;
    fs::rename(&staged, bin.join("laplus")).map_err(|e| e.to_string())?;
    let op = bin.join("op");
    let _ = fs::remove_file(&op);
    std::os::unix::fs::symlink("laplus", &op).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(bin.join("laplus-touchid")); // Swift helper of the Python version
    link_homebrew_op(&bin.join("laplus"))?;
    install_away_approver(&bin.join("away-approver"))?;

    eprintln!("== launch agent {}", plist.display());
    let template = fs::read_to_string(root().join("launchd/local.laplus.plist.in"))
        .map_err(|e| e.to_string())?;
    let rendered = template
        .replace("@LAPLUS_BIN@", &bin.join("laplus").to_string_lossy())
        .replace("@HOME@", &home.to_string_lossy());
    fs::write(&plist, rendered).map_err(|e| e.to_string())?;
    let domain = format!("gui/{uid}");
    let service = format!("{domain}/local.laplus");
    let _ = Command::new("launchctl")
        .args(["bootout", &service])
        .status();
    // bootout returns before the old job is gone; bootstrapping too early fails
    // with "5: Input/output error".
    wait_until("the old launch agent to unload", || {
        !quiet(Command::new("launchctl").args(["print", &service]))
    })?;
    run(
        "launchctl",
        &["bootstrap", &domain, &plist.to_string_lossy()],
    )?;
    let laplus = bin.join("laplus");
    wait_until("the daemon to answer", || {
        quiet(Command::new(&laplus).arg("status"))
    })?;
    run(&laplus.to_string_lossy(), &["status"])?;

    let path = env::var("PATH").unwrap_or_default();
    if !path.split(':').any(|p| Path::new(p) == bin) {
        eprintln!(
            "\nPut the shim first on PATH (new shells, including Claude Code sessions, pick it up):"
        );
        eprintln!("  echo 'export PATH=\"$HOME/.local/laplus/bin:$PATH\"' >> ~/.zshrc");
    }
    Ok(())
}

/// The approver used while the owner is away: kept if one is installed (it
/// is the owner's choice of channel), else the psycommux adapter, with
/// psycommux found from `$PSYCOMMUX` or PATH.
fn install_away_approver(path: &Path) -> Result {
    if path.exists() {
        eprintln!("== keeping {}", path.display());
        return Ok(());
    }
    let psycommux = env::var("PSYCOMMUX").or_else(|_| which("psycommux"));
    let Ok(psycommux) = psycommux else {
        eprintln!(
            "== no away approver: set PSYCOMMUX=/path/to/psycommux and re-run, or install your own \
             as {} (see crates/laplus/src/away.rs)",
            path.display()
        );
        return Ok(());
    };
    eprintln!("== away approver {} -> {psycommux}", path.display());
    let script = fs::read_to_string(root().join("adapters/psycommux.sh"))
        .map_err(|e| e.to_string())?
        .replace("@PSYCOMMUX@", &psycommux);
    fs::write(path, script).map_err(|e| e.to_string())?;
    set_mode(path, 0o755)
}

/// The shim on `host` (a Rex host label), and the forward to it from here.
///
/// On the host: `~/.local/laplus/bin/laplus`, `op` next to it, and
/// `~/.local/bin/op` (on agents' PATH) linked to it unless a real file is there.
/// There is no daemon and no 1Password there: the shim sends every request
/// through `~/.laplus/upstream.sock` to this Mac's daemon.
fn install_remote(host: &str) -> Result {
    let home = PathBuf::from(env::var("HOME").map_err(|_| "HOME is not set")?);
    if !home.join(".laplus/remote.sock").exists() {
        return Err("no ~/.laplus/remote.sock here: run `cargo xtask install` first".into());
    }
    let rex = which("rex")?;
    verify()?;
    run(
        &cargo(),
        &["build", "--release", "--package", "laplus", "--quiet"],
    )?;

    eprintln!("== shim on {host}");
    on_host(
        &rex,
        host,
        "mkdir -p ~/.local/laplus/bin ~/.local/bin ~/.laplus && chmod 700 ~/.laplus",
    )?;
    let binary = root().join("target/release/laplus");
    run(
        &rex,
        &[
            "cp",
            &binary.to_string_lossy(),
            &format!("{host}:.local/laplus/bin/laplus"),
        ],
    )?;
    on_host(
        &rex,
        host,
        "cd ~/.local/laplus/bin && ln -sfn laplus op && \
         { [ ! -e ~/.local/bin/op ] || [ -L ~/.local/bin/op ]; } && \
         ln -sfn ~/.local/laplus/bin/laplus ~/.local/bin/op && \
         ~/.local/laplus/bin/laplus --help >/dev/null",
    )?;

    let label = format!("local.laplus.forward.{host}");
    let plist = home.join(format!("Library/LaunchAgents/{label}.plist"));
    eprintln!("== forward {}", plist.display());
    let template = fs::read_to_string(root().join("launchd/local.laplus.forward.plist.in"))
        .map_err(|e| e.to_string())?;
    let rendered = template
        .replace("@REX@", &rex)
        .replace("@HOST@", host)
        .replace("@HOME@", &home.to_string_lossy());
    fs::write(&plist, rendered).map_err(|e| e.to_string())?;
    let domain = format!("gui/{}", uid()?);
    let service = format!("{domain}/{label}");
    let _ = Command::new("launchctl")
        .args(["bootout", &service])
        .status();
    wait_until("the old forward to unload", || {
        !quiet(Command::new("launchctl").args(["print", &service]))
    })?;
    run(
        "launchctl",
        &["bootstrap", &domain, &plist.to_string_lossy()],
    )?;
    wait_until(&format!("the socket on {host}"), || {
        on_host(&rex, host, "test -S ~/.laplus/upstream.sock").is_ok()
    })?;
    eprintln!("== done: agents on {host} now reach this Mac's laplus");
    Ok(())
}

/// Run a shell command on a Rex host and wait for it; its output stays there.
fn on_host(rex: &str, host: &str, script: &str) -> Result {
    let status = Command::new(rex)
        .args(["-S", host, "run", "--wait", "--focus=false", "--"])
        .args(["sh", "-c", script])
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("{rex}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("on {host}: `{script}` failed"))
    }
}

fn which(program: &str) -> Result<String> {
    let out = Command::new("/usr/bin/which")
        .arg(program)
        .output()
        .map_err(|e| e.to_string())?;
    let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() && !path.is_empty() {
        Ok(path)
    } else {
        Err(format!("{program} is not on PATH"))
    }
}

fn uid() -> Result<String> {
    let out = Command::new("id")
        .arg("-u")
        .output()
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Point Homebrew's `op` symlink at laplus, so agents whose PATH lacks the
/// shim directory (sessions started before it was added) still go through it.
/// laplus finds the real op in the Caskroom by itself. `brew upgrade` puts the
/// symlink back; re-run install then. Undo: `brew link --overwrite --cask 1password-cli`
/// or re-point the symlink at `/opt/homebrew/Caskroom/1password-cli/<version>/op`.
fn link_homebrew_op(laplus: &Path) -> Result {
    let op = Path::new("/opt/homebrew/bin/op");
    let Ok(target) = fs::read_link(op) else {
        return Ok(()); // no Homebrew op, or not a symlink: leave it alone
    };
    if target == laplus {
        return Ok(());
    }
    if !target
        .to_string_lossy()
        .contains("/Caskroom/1password-cli/")
    {
        eprintln!(
            "== leaving {} alone (points at {})",
            op.display(),
            target.display()
        );
        return Ok(());
    }
    eprintln!(
        "== link {} -> {} (was {})",
        op.display(),
        laplus.display(),
        target.display()
    );
    let staged = op.with_file_name(".op.laplus");
    let _ = fs::remove_file(&staged);
    std::os::unix::fs::symlink(laplus, &staged).map_err(|e| e.to_string())?;
    fs::rename(&staged, op).map_err(|e| e.to_string())
}

/// Whether a command succeeds, with its output discarded.
fn quiet(cmd: &mut Command) -> bool {
    cmd.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Poll `done` every 200 ms for up to 10 s.
fn wait_until(what: &str, mut done: impl FnMut() -> bool) -> Result {
    for _ in 0..50 {
        if done() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    Err(format!("timed out waiting for {what}"))
}

fn set_mode(path: &Path, mode: u32) -> Result {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}
