//! Repository automation. Run from anywhere in the repo:
//!
//! - `cargo xtask fmt`: format the workspace with this toolchain's rustfmt.
//! - `cargo xtask verify`: format check, clippy (warnings are errors), all tests.
//!   The one command that says whether a change is done.
//! - `cargo xtask hooks`: use the repo's git hooks (`.githooks/pre-commit`:
//!   gitleaks, then verify).
//! - `cargo xtask mutants`: mutation testing of laplus-core (cargo-mutants);
//!   fails if a mutant survives.
//! - `cargo xtask kani`: Kani proofs in laplus-core (`#[cfg(kani)]`).
//! - `cargo xtask model`: model-check `spec/Approval.tla` with TLC (needs Java
//!   and `tla2tools.jar`, see `tla_jar`).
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
        ("model", _) => model(),
        ("hooks", _) => run("git", &["config", "core.hooksPath", ".githooks"]),
        ("mutants", _) => mutants(),
        ("kani", _) => kani(),
        ("install-remote", Some(host)) => install_remote(&host),
        _ => Err(
            "usage: cargo xtask <fmt|verify|hooks|mutants|kani|model|install|install-remote HOST>"
                .into(),
        ),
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

/// PATH with this toolchain's `cargo` first, for tools that run `cargo`
/// themselves (cargo-mutants, cargo-kani); `~/.cargo/bin` may hold another.
fn toolchain_path() -> String {
    let cargo_dir = PathBuf::from(cargo())
        .parent()
        .map(Path::to_owned)
        .unwrap_or_default();
    let home = env::var("HOME").unwrap_or_default();
    format!(
        "{}:{home}/.cargo/bin:{}",
        cargo_dir.display(),
        env::var("PATH").unwrap_or_default()
    )
}

/// Mutation testing of the decision logic. A surviving mutant is a change to
/// a decision that no test notices: pin it down with a test.
fn mutants() -> Result {
    let status = Command::new("cargo")
        .args([
            "mutants",
            "--package",
            "laplus-core",
            "--test-package",
            "laplus-core",
            "--output",
        ])
        .arg(env::temp_dir().join("laplus-mutants"))
        .env("PATH", toolchain_path())
        .current_dir(root())
        .status()
        .map_err(|e| format!("cargo mutants (cargo install --locked cargo-mutants): {e}"))?;
    // Exit 3: no mutant missed, some timed out. A timeout is a mutant that made
    // a loop endless (`i += n` into `i -= n`): the tests noticed by hanging.
    match status.code() {
        Some(0) => Ok(()),
        Some(3) => {
            println!("mutants: none missed; the timeouts above are endless loops the tests caught");
            Ok(())
        }
        _ => Err("mutants survived (or cargo-mutants failed); see the list above".into()),
    }
}

/// Kani proofs: exhaustive within their bounds, where property tests sample.
fn kani() -> Result {
    let status = Command::new("cargo")
        .args(["kani", "--output-format", "terse"])
        .env("PATH", toolchain_path())
        .current_dir(root().join("crates/laplus-core"))
        .status()
        .map_err(|e| format!("cargo kani (cargo install --locked kani-verifier): {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("a Kani proof failed".into())
    }
}

/// `tla2tools.jar`: `$TLA2TOOLS`, else `~/.local/share/tla/tla2tools.jar`.
fn tla_jar() -> Result<PathBuf> {
    let jar = env::var_os("TLA2TOOLS").map_or_else(
        || {
            PathBuf::from(env::var("HOME").unwrap_or_default())
                .join(".local/share/tla/tla2tools.jar")
        },
        PathBuf::from,
    );
    if jar.is_file() {
        Ok(jar)
    } else {
        Err(format!(
            "{} not found: download it from https://github.com/tlaplus/tlaplus/releases",
            jar.display()
        ))
    }
}

/// TLC on the approval model: `Fixed.cfg` (what the code does) must hold, and
/// `Current.cfg` (laplus before the fix) must still fail, which shows the
/// model can see the bugs it guards against.
fn model() -> Result {
    let jar = tla_jar()?;
    let spec = root().join("spec");
    let tlc = |cfg: &str| -> Result<bool> {
        let meta = env::temp_dir().join(format!("laplus-tlc-{cfg}-{}", std::process::id()));
        eprintln!("== TLC spec/Approval.tla with {cfg}");
        let out = Command::new("java")
            .args(["-XX:+UseParallelGC", "-cp"])
            .arg(&jar)
            .args([
                "tlc2.TLC",
                "-noGenerateSpecTE",
                "-workers",
                "auto",
                "-config",
                cfg,
                "-metadir",
            ])
            .arg(&meta)
            .arg("Approval.tla")
            .current_dir(&spec)
            .output()
            .map_err(|e| format!("java: {e}"))?;
        let _ = fs::remove_dir_all(&meta);
        let text = String::from_utf8_lossy(&out.stdout);
        if text.contains("No error has been found") {
            return Ok(true);
        }
        if text.contains("is violated") {
            return Ok(false);
        }
        Err(format!("TLC failed on {cfg}:\n{text}"))
    };
    if !tlc("Fixed.cfg")? {
        return Err(
            "spec/Fixed.cfg: an invariant is violated (run TLC by hand for the trace)".into(),
        );
    }
    if tlc("Current.cfg")? {
        return Err(
            "spec/Current.cfg no longer finds the old bugs: the model lost its teeth".into(),
        );
    }
    eprintln!("== model: Fixed.cfg holds; Current.cfg still finds the old bugs");
    Ok(())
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
    install_away_approver(&bin.join("away-approver"), &bin.join("laplus"))?;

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
    install_phone_service(&bin.join("laplus"), &home, &domain)?;
    let laplus = bin.join("laplus");
    wait_until("the daemon to answer", || {
        quiet(Command::new(&laplus).arg("status"))
    })?;
    run(&laplus.to_string_lossy(), &["status"])?;
    // Installed is not working: say what still needs the owner (1Password
    // locked or not yet authorizing the new daemon, psycommux down, PATH).
    if run(&laplus.to_string_lossy(), &["doctor"]).is_err() {
        eprintln!("\nInstalled, but laplus is not fully working yet: see the ✗ lines above.");
    }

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
/// is the owner's choice of channel), else the psycommux adapter when
/// `$PSYCOMMUX` names psycommux, else laplus's own phone app.
fn install_away_approver(path: &Path, laplus: &Path) -> Result {
    if path.exists() {
        eprintln!("== keeping {}", path.display());
        return Ok(());
    }
    let Ok(psycommux) = env::var("PSYCOMMUX") else {
        eprintln!("== away approver {} -> laplus phone", path.display());
        let script = fs::read_to_string(root().join("adapters/laplus-phone.sh"))
            .map_err(|e| e.to_string())?
            .replace("@LAPLUS@", &laplus.to_string_lossy());
        fs::write(path, script).map_err(|e| e.to_string())?;
        return set_mode(path, 0o755);
    };
    eprintln!("== away approver {} -> {psycommux}", path.display());
    let script = fs::read_to_string(root().join("adapters/psycommux.sh"))
        .map_err(|e| e.to_string())?
        .replace("@PSYCOMMUX@", &psycommux);
    fs::write(path, script).map_err(|e| e.to_string())?;
    set_mode(path, 0o755)
}

/// The phone service's launch agent (`laplus phone serve`), restarted so it
/// runs the new binary. It holds no 1Password authorization: restarting it
/// costs nothing.
fn install_phone_service(laplus: &Path, home: &Path, domain: &str) -> Result {
    let plist = home.join("Library/LaunchAgents/local.laplus.phone.plist");
    eprintln!("== launch agent {}", plist.display());
    let template = fs::read_to_string(root().join("launchd/local.laplus.phone.plist.in"))
        .map_err(|e| e.to_string())?;
    let rendered = template
        .replace("@LAPLUS_BIN@", &laplus.to_string_lossy())
        .replace("@HOME@", &home.to_string_lossy());
    fs::write(&plist, rendered).map_err(|e| e.to_string())?;
    let service = format!("{domain}/local.laplus.phone");
    let _ = Command::new("launchctl")
        .args(["bootout", &service])
        .status();
    wait_until("the old phone service to unload", || {
        !quiet(Command::new("launchctl").args(["print", &service]))
    })?;
    run(
        "launchctl",
        &["bootstrap", domain, &plist.to_string_lossy()],
    )?;
    eprintln!(
        "== phone app: HTTPS in front of it, once: tailscale serve --bg --https=8789 \
         http://127.0.0.1:8790 ; then pair a phone: laplus phone pair"
    );
    Ok(())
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
    let session = rex_session(&rex, host)?;
    verify()?;
    run(
        &cargo(),
        &["build", "--release", "--package", "laplus", "--quiet"],
    )?;

    eprintln!("== shim on {host}");
    on_host(
        &rex,
        host,
        &session,
        "mkdir -p ~/.local/laplus/bin ~/.local/bin ~/.laplus && chmod 700 ~/.laplus",
    )?;
    let binary = root().join("target/release/laplus");
    run(
        &rex,
        &[
            "cp",
            "-s",
            &session,
            &binary.to_string_lossy(),
            &format!("{host}:.local/laplus/bin/laplus"),
        ],
    )?;
    on_host(
        &rex,
        host,
        &session,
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
        .replace(
            "@LAPLUS_BIN@",
            &home.join(".local/laplus/bin/laplus").to_string_lossy(),
        )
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
        on_host(&rex, host, &session, "test -S ~/.laplus/upstream.sock").is_ok()
    })?;
    eprintln!("== done: agents on {host} now reach this Mac's laplus");
    Ok(())
}

/// First available Rex session ID on `host`. Passing `-s` explicitly avoids
/// Rex's "session target default is ambiguous" error when multiple sessions exist.
fn rex_session(rex: &str, host: &str) -> Result<String> {
    let out = Command::new(rex)
        .args(["-S", host, "ls", "-q", "--short=false"])
        .output()
        .map_err(|e| format!("{rex}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{rex} -S {host} ls failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("no Rex session on {host}; start one with `rex -S {host} new`"))
}

/// Run a shell command on a Rex host and wait for it; its output stays there.
fn on_host(rex: &str, host: &str, session: &str, script: &str) -> Result {
    let status = Command::new(rex)
        .args([
            "-S",
            host,
            "run",
            "-s",
            session,
            "--wait",
            "--focus=false",
            "--",
        ])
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
