//! End to end: the real daemon (in a thread), real shim processes (the built
//! `laplus` binary symlinked as `op`), a fake `op` script and a fake approver.
//! Fake agent sessions run under a tiny C program named `fakeagent`, built with
//! `cc` (a copied /bin/sh is killed by code signing).
#![allow(clippy::unwrap_used)] // tests panic on setup failure by design

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use std::{fs, thread};

use laplus::config::Config;
use laplus::daemon::Server;
use laplus::host::SystemHost;
use laplus_core::{Answer, Gate, Prompt};

const FAKE_OP: &str = r#"#!/bin/sh
case "$1" in
  read) for a; do last="$a"; done; printf 'VALUE[%s]' "$last" ;;
  vault) echo "VAULTS" ;;
  item)
    if [ "$2" = "create" ] && [ -p /dev/stdin ]; then
      body=$(cat)
      if [ -z "$body" ]; then
        echo "invalid JSON in piped input" >&2
        exit 1
      fi
      printf 'CREATED %s\n' "$body"
    else
      echo "OP $*"
    fi
    ;;
  *) echo "OP $*" ;;
esac
"#;

const FAKE_AGENT_C: &str = "#include <stdlib.h>\n#include <sys/wait.h>\n\
int main(int c, char **v) { int s = system(v[2]); return WEXITSTATUS(s); }\n";

struct Env {
    dir: PathBuf,
    cfg: Config,
    asked: Arc<Mutex<Vec<Prompt>>>,
    approve: Arc<AtomicBool>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// A fresh directory with a fake `op`, the shim, a fake agent, and a running daemon.
fn setup(start_daemon: bool) -> Env {
    static N: AtomicUsize = AtomicUsize::new(0);
    // AF_UNIX paths are short: stay under /tmp.
    let dir = PathBuf::from(format!(
        "/tmp/lpl-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("bin")).unwrap();
    write_exe(&dir.join("real-op"), FAKE_OP);
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_laplus"), dir.join("bin/op")).unwrap();
    std::os::unix::fs::symlink(fake_agent(), dir.join("fakeagent")).unwrap();

    let cfg = Config {
        real_op: dir.join("real-op"),
        launcher: env!("CARGO_BIN_EXE_laplus").into(),
        state_dir: dir.join("state"),
        agent_names: vec!["fakeagent".into()],
        grant_ttl: Duration::from_secs(3600),
        keepalive: Duration::ZERO,
        op_timeout: Duration::from_secs(30),
        approval_budget: Duration::from_secs(20),
        touchid_timeout: Duration::from_secs(5),
        away_approver: dir.join("no-approver"),
        away_timeout: Duration::from_secs(5),
        host_name: "mac".into(),
        phone_port: 0,
        phone_url: None,
    };
    let asked = Arc::new(Mutex::new(vec![]));
    let approve = Arc::new(AtomicBool::new(true));
    if start_daemon {
        let (a, ok) = (Arc::clone(&asked), Arc::clone(&approve));
        let approver = Box::new(move |p: &Prompt, _within: Duration| {
            a.lock().unwrap().push(p.clone());
            if ok.load(Ordering::SeqCst) {
                Answer::yes()
            } else {
                Answer::no("denied by test")
            }
        });
        let server = Server::bind(&cfg.socket()).unwrap();
        let remote = Server::bind_remote(&cfg.remote_socket()).unwrap();
        let gate = Arc::new(Gate::new(
            SystemHost::new(cfg.clone(), approver),
            cfg.grant_ttl,
        ));
        let g = Arc::clone(&gate);
        thread::spawn(move || remote.run(g));
        thread::spawn(move || server.run(gate));
    }
    Env {
        dir,
        cfg,
        asked,
        approve,
    }
}

/// The `fakeagent` binary, compiled once per test run. Sessions run it through
/// a symlink named `fakeagent`, which is the executable path the kernel records.
fn fake_agent() -> &'static Path {
    static AGENT: OnceLock<PathBuf> = OnceLock::new();
    AGENT.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fakeagent");
        fs::create_dir_all(&dir).unwrap();
        let (src, tmp, exe) = (
            dir.join("fa.c"),
            dir.join(format!("fa.{}", std::process::id())),
            dir.join("fakeagent"),
        );
        fs::write(&src, FAKE_AGENT_C).unwrap();
        let cc = Command::new("cc")
            .arg("-o")
            .arg(&tmp)
            .arg(&src)
            .status()
            .unwrap();
        assert!(cc.success(), "cc failed");
        fs::rename(&tmp, &exe).unwrap();
        exe
    })
}

fn write_exe(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

impl Env {
    fn cmd(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        let path = format!(
            "{}:{}",
            self.dir.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        c.current_dir(&self.dir)
            .env("PATH", path)
            .env("LAPLUS_STATE_DIR", &self.cfg.state_dir)
            .env("LAPLUS_REAL_OP", &self.cfg.real_op)
            .env("LAPLUS_AGENT_NAMES", "fakeagent")
            .env_remove("OP_SERVICE_ACCOUNT_TOKEN")
            .env_remove("LAPLUS_DISABLE")
            .env_remove("LAPLUS_REASON");
        c
    }

    /// Run a shell script inside one fake agent session; `op` is the shim.
    fn session(&self, script: &str) -> Output {
        self.session_with(script, &[])
    }

    fn session_with(&self, script: &str, vars: &[(&str, &str)]) -> Output {
        let mut c = self.cmd(&self.dir.join("fakeagent"));
        c.args(["-c", script]).envs(vars.iter().copied());
        c.output().unwrap()
    }

    /// Like [`Self::session`], but as on another host ("studio"): a state
    /// directory without a daemon, whose `upstream.sock` leads to the daemon's
    /// remote socket (a symlink stands in for the Rex forward).
    fn remote_session(&self, script: &str) -> Output {
        let rstate = self.dir.join("rstate");
        if !rstate.exists() {
            fs::create_dir_all(&rstate).unwrap();
            std::os::unix::fs::symlink(self.cfg.remote_socket(), rstate.join("upstream.sock"))
                .unwrap();
        }
        let mut c = self.cmd(&self.dir.join("fakeagent"));
        c.args(["-c", script])
            .env("LAPLUS_STATE_DIR", &rstate)
            .env("LAPLUS_HOST", "studio");
        c.output().unwrap()
    }

    fn asked(&self) -> Vec<Prompt> {
        self.asked.lock().unwrap().clone()
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn same_session_same_item_asks_once() {
    let e = setup(true);
    let r =
        e.session("op read op://V/I/a; echo; op read op://V/I/b; echo; op item get I --vault V");
    assert!(r.status.success(), "{}", stderr(&r));
    assert!(stdout(&r).contains("VALUE[op://V/I/a]") && stdout(&r).contains("VALUE[op://V/I/b]"));
    assert_eq!(e.asked().len(), 1);
    let session = &e.asked()[0].session;
    assert!(
        session.starts_with(&format!(
            "{} · ",
            e.dir.file_name().unwrap().to_string_lossy()
        )),
        "{session}"
    );
}

#[test]
fn other_session_asks_again() {
    let e = setup(true);
    e.session("op read op://V/I/a");
    e.session("op read op://V/I/a");
    assert_eq!(e.asked().len(), 2);
}

#[test]
fn denied_read_fails_and_meta_needs_no_approval() {
    let e = setup(true);
    e.approve.store(false, Ordering::SeqCst);
    let r = e.session("op read op://V/I/a");
    assert_eq!(r.status.code(), Some(1));
    assert!(stderr(&r).contains("denied by test") && !stdout(&r).contains("VALUE"));
    let r = e.session("op vault list");
    assert_eq!(stdout(&r), "VAULTS\n");
    assert_eq!(e.asked().len(), 1);
}

#[test]
fn run_resolves_through_daemon() {
    let e = setup(true);
    let r = e.session_with(
        r#"op run -- sh -c 'printf "%s" "$TOKEN"'"#,
        &[("TOKEN", "op://V/I/t"), ("LAPLUS_REASON", "deploy")],
    );
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(stdout(&r), "VALUE[op://V/I/t]");
    assert_eq!(e.asked().len(), 1);
    assert_eq!(e.asked()[0].reason, "deploy");
}

#[test]
fn run_with_env_file() {
    let e = setup(true);
    fs::write(e.dir.join("app.env"), "export K=\"op://V/I/k\"\n").unwrap();
    let r = e.session(r#"op run --env-file app.env -- sh -c 'printf "%s" "$K"'"#);
    assert_eq!(stdout(&r), "VALUE[op://V/I/k]", "{}", stderr(&r));
}

#[test]
fn inject_resolves_template_refs_and_writes_private_file() {
    let e = setup(true);
    fs::write(e.dir.join("tpl"), "A={{ op://V/I/a }}\nB=op://V/J/b\n").unwrap();
    let r = e.session("op inject -i tpl");
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(stdout(&r), "A=VALUE[op://V/I/a]\nB=VALUE[op://V/J/b]\n");
    assert_eq!(e.asked()[0].targets, vec!["V › I › a", "V › J › b"]);

    let r = e.session("echo 'X={{ op://V/I/a }}' | op inject -o out.env");
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(
        fs::read_to_string(e.dir.join("out.env")).unwrap(),
        "X=VALUE[op://V/I/a]\n"
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(e.dir.join("out.env"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(e.asked().len(), 2, "a new session asks again");
}

#[test]
fn item_create_works_with_args_and_with_piped_json() {
    let e = setup(true);
    let r = e.session("op item create --category login --title Foo password=bar");
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(
        stdout(&r),
        "OP item create --category login --title Foo password=bar\n"
    );

    let r = e.session(r#"printf '{"title":"Foo"}' | op item create --vault V"#);
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(stdout(&r), "CREATED {\"title\":\"Foo\"}\n");

    let r = e.remote_session("op item create --category login --title Bar password=baz");
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(
        stdout(&r),
        "OP item create --category login --title Bar password=baz\n"
    );

    let r = e.remote_session(r#"printf '{"title":"Bar"}' | op item create --vault V"#);
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(stdout(&r), "CREATED {\"title\":\"Bar\"}\n");

    assert_eq!(e.asked().len(), 4, "every write asks");
}

#[test]
fn requests_are_audited_without_values() {
    let e = setup(true);
    e.session("op read op://V/I/a; op item edit I password=hunter2");
    let log = fs::read_to_string(e.cfg.audit_log()).unwrap();
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(!log.contains("VALUE[") && !log.contains("hunter2"), "{log}");
}

#[test]
fn outside_agent_session_uses_real_op() {
    let e = setup(true);
    let r = e
        .cmd(&e.dir.join("bin/op"))
        .args(["read", "op://V/I/a"])
        .output()
        .unwrap();
    assert_eq!(stdout(&r), "VALUE[op://V/I/a]");
    assert!(e.asked().is_empty());
}

#[test]
fn daemon_down_falls_back_to_real_op() {
    let e = setup(false);
    fs::create_dir_all(&e.cfg.state_dir).unwrap();
    drop(std::os::unix::net::UnixListener::bind(e.cfg.socket()).unwrap()); // stale socket, nobody listening
    let r = e.session("op read op://V/I/a");
    assert_eq!(stdout(&r), "VALUE[op://V/I/a]", "{}", stderr(&r));
    assert!(stderr(&r).contains("daemon not running"));
}

#[test]
fn disable_switch_bypasses_laplus() {
    let e = setup(true);
    let r = e.session_with("op read op://V/I/a", &[("LAPLUS_DISABLE", "1")]);
    assert_eq!(stdout(&r), "VALUE[op://V/I/a]");
    assert!(e.asked().is_empty());
}

#[test]
fn remote_session_goes_to_the_macs_daemon_under_its_own_name() {
    let e = setup(true);
    let r = e.remote_session("op read op://V/I/a; echo; op read op://V/I/a");
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(stdout(&r), "VALUE[op://V/I/a]\nVALUE[op://V/I/a]");
    assert_eq!(e.asked().len(), 1);
    let session = &e.asked()[0].session;
    assert!(session.starts_with("studio · "), "{session}");
    let log = fs::read_to_string(e.cfg.audit_log()).unwrap();
    assert!(log.contains(r#""session":"studio:"#), "{log}");
}

#[test]
fn remote_run_and_inject_use_files_of_the_remote_host() {
    let e = setup(true);
    fs::write(e.dir.join("app.env"), "K=op://V/I/k\n").unwrap();
    fs::write(e.dir.join("tpl"), "X={{ op://V/I/a }}\n").unwrap();
    let r = e.remote_session(
        r#"op run --env-file app.env -- sh -c 'printf "%s" "$K"' && op inject -i tpl -o out.env"#,
    );
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(stdout(&r), "VALUE[op://V/I/k]");
    assert_eq!(
        fs::read_to_string(e.dir.join("out.env")).unwrap(),
        "X=VALUE[op://V/I/a]\n"
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(e.dir.join("out.env"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let r = e.remote_session("op inject -i tpl -o out.env");
    assert_eq!(r.status.code(), Some(1), "no clobbering without --force");
    assert!(stderr(&r).contains("exists"), "{}", stderr(&r));
}

#[test]
fn remote_file_flags_are_refused() {
    let e = setup(true);
    let r = e.remote_session("op read op://V/I/a --out-file key");
    assert_eq!(r.status.code(), Some(1));
    assert!(stderr(&r).contains("names a file"), "{}", stderr(&r));
    assert!(e.asked().is_empty());
}

#[test]
fn remote_without_the_macs_daemon_fails_instead_of_running_op_here() {
    let e = setup(false);
    let rstate = e.dir.join("rstate");
    fs::create_dir_all(&rstate).unwrap();
    drop(std::os::unix::net::UnixListener::bind(rstate.join("upstream.sock")).unwrap());
    let r = e.remote_session("op read op://V/I/a");
    assert_eq!(r.status.code(), Some(1));
    assert!(!stdout(&r).contains("VALUE"), "{}", stdout(&r));
    assert!(stderr(&r).contains("rex forward"), "{}", stderr(&r));
}

#[test]
fn remote_outside_an_agent_session_is_refused() {
    let e = setup(true);
    let rstate = e.dir.join("rstate");
    fs::create_dir_all(&rstate).unwrap();
    std::os::unix::fs::symlink(e.cfg.remote_socket(), rstate.join("upstream.sock")).unwrap();
    let r = e
        .cmd(&e.dir.join("bin/op"))
        .args(["read", "op://V/I/a"])
        .env("LAPLUS_STATE_DIR", &rstate)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1));
    assert!(!stdout(&r).contains("VALUE"));
}

#[test]
fn local_socket_refuses_a_claimed_origin() {
    use std::io::{BufRead, BufReader, Write};
    let e = setup(true);
    let mut s = std::os::unix::net::UnixStream::connect(e.cfg.socket()).unwrap();
    s.write_all(
        br#"{"cwd":"/","type":"op","argv":["read","op://V/I/a"],"origin":{"host":"x","pid":1,"start_us":1,"label":"l"}}"#,
    )
    .unwrap();
    s.write_all(b"\n").unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    assert!(line.contains(r#""rc":2"#), "{line}");
    assert!(e.asked().is_empty());
}

#[test]
fn psycommux_adapter_passes_brief_timeout_and_location() {
    let e = setup(false);
    let seen = e.dir.join("seen");
    write_exe(
        &e.dir.join("fake-psycommux"),
        &format!(
            "#!/bin/sh\nprintf '%s|' \"$CMUX_WORKSPACE_ID\" \"$@\" > {}\nexit 1\n",
            seen.display()
        ),
    );
    let adapter = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../adapters/psycommux.sh"
    ))
    .unwrap()
    .replace(
        "@PSYCOMMUX@",
        &e.dir.join("fake-psycommux").to_string_lossy(),
    );
    write_exe(&e.dir.join("away-approver"), &adapter);
    let prompt = Prompt {
        action: laplus_core::Action::Read,
        targets: vec!["op://V/I".into()],
        session: "proj · 1".into(),
        cwd: "/".into(),
        reason: String::new(),
        command: "op read op://V/I/f".into(),
        workspace: "ws1".into(),
        surface: String::new(),
    };
    let a = laplus::away::ask(
        &prompt,
        &e.dir.join("away-approver"),
        Duration::from_secs(7),
    );
    assert!(!a.ok, "exit 1 declines");
    let seen = fs::read_to_string(seen).unwrap();
    assert_eq!(
        seen,
        "ws1|confirm|--timeout|7|--headline|laplus: read|--item|op://V/I|--reason|\
         |--detail|Session: proj · 1|--|laplus: read op://V/I, no reason given (session proj · 1)|"
    );

    // Items and reasons are the agent's text: quotes and $(...) arrive as text.
    let pwned = e.dir.join("pwned");
    let evil = format!(
        "x'; touch {}; '$(touch {})`touch {}`",
        pwned.display(),
        pwned.display(),
        pwned.display()
    );
    let prompt = Prompt {
        targets: vec![evil.clone()],
        reason: evil.clone(),
        ..prompt
    };
    laplus::away::ask(
        &prompt,
        &e.dir.join("away-approver"),
        Duration::from_secs(7),
    );
    assert!(!pwned.exists(), "the adapter ran the agent's text");
    let seen = fs::read_to_string(e.dir.join("seen")).unwrap();
    assert!(
        seen.contains(&format!("|--item|{evil}|--reason|{evil}|")),
        "{seen}"
    );
}

/// The note an agent gets without a reason points at `laplus guide`: it must
/// run and say how to give a reason and where laplus comes from.
#[test]
fn guide_explains_laplus_to_an_agent() {
    assert!(laplus_core::NO_REASON_NOTE.contains("`laplus guide`"));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_laplus"))
        .arg("guide")
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    for needed in [
        "LAPLUS_REASON=",
        "https://github.com/hongqn/laplus",
        "laplus status",
        "audit.jsonl",
    ] {
        assert!(text.contains(needed), "guide lacks {needed:?}");
    }
}

/// Without a reason, the agent sees the note on stderr, whether `op` reads
/// or `op run` starts a program; with one, it does not.
#[test]
fn agent_without_a_reason_sees_the_note() {
    let e = setup(true);
    let note = "LAPLUS_REASON=\"what it is for\"";
    let r = e.session("op read op://V/I/a");
    assert!(
        r.status.success() && stderr(&r).contains(note),
        "{}",
        stderr(&r)
    );
    let r = e.session_with(
        r#"op run -- sh -c 'printf "%s" "$T"'"#,
        &[("T", "op://V/I/t")],
    );
    assert_eq!(stdout(&r), "VALUE[op://V/I/t]");
    assert!(stderr(&r).contains(note), "op run: {}", stderr(&r));
    let r = e.session_with("op read op://V/J/a", &[("LAPLUS_REASON", "deploy")]);
    assert!(
        r.status.success() && !stderr(&r).contains(note),
        "{}",
        stderr(&r)
    );
}

/// `laplus phone serve` as its own process: `ask` fails at once without a
/// paired phone, `pair` gives a code, and the page pairs with it over HTTP.
#[test]
fn phone_service_pairs_over_http_and_refuses_without_a_phone() {
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("lpl-phone-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let origin = "https://mac.test:8789";
    let laplus = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_laplus"));
        c.args(args)
            .env("LAPLUS_STATE_DIR", &dir)
            .env("LAPLUS_PHONE_URL", origin)
            .env("LAPLUS_PHONE_PORT", port.to_string());
        c
    };
    let mut server = laplus(&["phone", "serve"])
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if dir.join("phone.sock").exists()
            && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut ask = laplus(&["phone", "ask"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    ask.stdin
        .take()
        .unwrap()
        .write_all(br#"{"headline":"laplus: read","targets":["V > I"],"reason":"","details":[],"brief":"x"}"#)
        .unwrap();
    let out = ask.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("laplus phone pair"),
        "{}",
        stderr(&out)
    );

    let pair = laplus(&["phone", "pair"]).output().unwrap();
    assert!(pair.status.success(), "{}", stderr(&pair));
    let text = stdout(&pair);
    assert!(text.contains(origin), "{text}");
    let code = text
        .split_whitespace()
        .find(|w| w.len() == 9 && w.as_bytes()[4] == b'-')
        .unwrap()
        .to_owned();

    let http = |request: String| {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let page = http("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".into());
    assert!(page.starts_with("HTTP/1.1 200") && page.contains("<title>laplus</title>"));
    assert!(page.contains("Content-Security-Policy"), "{page}");
    let body = format!(r#"{{"code":"{code}"}}"#);
    let post = |origin: &str| {
        http(format!(
            "POST /api/pair HTTP/1.1\r\nHost: x\r\nOrigin: {origin}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ))
    };
    let forged = post("https://evil.example");
    assert!(forged.starts_with("HTTP/1.1 403"), "{forged}");
    let paired = post(origin);
    assert!(paired.starts_with("HTTP/1.1 200"), "{paired}");
    assert!(paired.contains("Set-Cookie: laplus_phone="), "{paired}");

    let status = laplus(&["phone", "status"]).output().unwrap();
    assert!(
        stdout(&status).contains("\"open_requests\": 0"),
        "{}",
        stdout(&status)
    );
    let _ = server.kill();
    let _ = server.wait();
    let _ = fs::remove_dir_all(&dir);
}
