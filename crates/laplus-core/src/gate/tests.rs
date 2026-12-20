//! Contract tests for [`Gate`] against a fake [`Host`].

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use super::*;
use crate::wire::{Call, Request, Response};

const TTL: Duration = Duration::from_secs(3600);
const S1: Session = Session {
    pid: 100,
    start_us: 1,
    host: String::new(),
};
const S2: Session = Session {
    pid: 200,
    start_us: 2,
    host: String::new(),
};

/// S1's pid and start time, on another host.
fn remote(host: &str) -> Session {
    Session {
        host: host.into(),
        ..S1
    }
}

/// An item ID the fake host knows the title and vault of.
const TITLED_ID: &str = "q2zm4ycw7xnkb3hd5tj8vrl6pa";

/// Fake `op`: `read` prints `VALUE[<ref>]` (fails for refs containing "fail"),
/// `vault ...` prints `VAULTS`, anything else `OP <args>`.
struct Fake {
    now: Mutex<f64>,
    answer: Mutex<Answer>,
    asked: Mutex<Vec<Prompt>>,
    ops: Mutex<Vec<Vec<String>>>,
    cwds: Mutex<Vec<String>>,
    files: Mutex<BTreeMap<PathBuf, (Vec<u8>, u32)>>,
    audit: Mutex<Vec<AuditEntry>>,
    /// Time each prompt was given to be answered.
    within: Mutex<Vec<Duration>>,
    /// The caller gives up while the owner is being asked.
    leave_on_ask: Mutex<bool>,
    left: Mutex<bool>,
    /// Seconds a title lookup takes.
    title_secs: Mutex<f64>,
    /// Vault name returned by `item_info` for `TITLED_ID`.
    item_vault: Mutex<String>,
}

impl Fake {
    fn new() -> Self {
        Self {
            now: Mutex::new(1000.0),
            answer: Mutex::new(Answer::yes()),
            asked: Mutex::default(),
            ops: Mutex::default(),
            cwds: Mutex::default(),
            files: Mutex::default(),
            audit: Mutex::default(),
            within: Mutex::default(),
            leave_on_ask: Mutex::new(false),
            left: Mutex::new(false),
            title_secs: Mutex::new(0.0),
            item_vault: Mutex::new("SA".into()),
        }
    }
}

impl Host for Fake {
    fn now(&self) -> f64 {
        *self.now.lock().unwrap()
    }
    fn ask(&self, prompt: &Prompt, within: Duration) -> Answer {
        self.asked.lock().unwrap().push(prompt.clone());
        self.within.lock().unwrap().push(within);
        if *self.leave_on_ask.lock().unwrap() {
            *self.left.lock().unwrap() = true;
        }
        self.answer.lock().unwrap().clone()
    }
    fn describe(&self, s: &Session) -> String {
        format!("proj · {}", s.pid)
    }
    fn item_info(&self, _vault: &str, id: &str) -> Option<ItemInfo> {
        *self.now.lock().unwrap() += *self.title_secs.lock().unwrap();
        (id == TITLED_ID).then(|| ItemInfo {
            title: "Server root".into(),
            vault: self.item_vault.lock().unwrap().clone(),
        })
    }
    fn run_op(
        &self,
        argv: &[String],
        cwd: &str,
        _stdin: Option<&[u8]>,
        _env: &BTreeMap<String, String>,
    ) -> OpOutput {
        self.ops.lock().unwrap().push(argv.to_vec());
        self.cwds.lock().unwrap().push(cwd.to_owned());
        let last = argv.last().cloned().unwrap_or_default();
        match argv.first().map(String::as_str) {
            Some("read") if last.contains("fail") => OpOutput {
                rc: 1,
                stderr: b"boom".to_vec(),
                ..OpOutput::default()
            },
            Some("read") => OpOutput {
                stdout: Secret::new(format!("VALUE[{last}]").into_bytes()),
                ..OpOutput::default()
            },
            Some("vault") => OpOutput {
                stdout: Secret::new(b"VAULTS\n".to_vec()),
                ..OpOutput::default()
            },
            _ => OpOutput {
                stdout: Secret::new(format!("OP {}\n", argv.join(" ")).into_bytes()),
                ..OpOutput::default()
            },
        }
    }
    fn read_file(&self, path: &Path) -> io::Result<String> {
        let files = self.files.lock().unwrap();
        let (b, _) = files
            .get(path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        Ok(String::from_utf8(b.clone()).unwrap())
    }
    fn write_file(
        &self,
        path: &Path,
        contents: &[u8],
        mode: u32,
        overwrite: bool,
    ) -> io::Result<()> {
        if path.ends_with("readonly") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut files = self.files.lock().unwrap();
        if files.contains_key(path) && !overwrite {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        files.insert(path.to_owned(), (contents.to_vec(), mode));
        Ok(())
    }
    fn audit(&self, entry: &AuditEntry) {
        self.audit.lock().unwrap().push(entry.clone());
    }
}

fn gate() -> Gate<Fake> {
    Gate::new(Fake::new(), TTL)
}

fn req(call: Call) -> Request {
    Request {
        cwd: "/w".into(),
        reason: String::new(),
        env: BTreeMap::new(),
        origin: None,
        call,
    }
}

fn op(g: &Gate<Fake>, s: Session, argv: &[&str]) -> Response {
    op_in(g, s, argv, None)
}

fn op_in(g: &Gate<Fake>, s: Session, argv: &[&str], stdin: Option<&str>) -> Response {
    let argv = argv.iter().map(|a| (*a).to_owned()).collect();
    g.handle(
        s,
        &req(Call::Op {
            argv,
            stdin: stdin.map(|t| t.as_bytes().to_vec()),
        }),
    )
}

fn resolve(g: &Gate<Fake>, s: Session, refs: &[&str]) -> Response {
    let refs = refs.iter().map(|a| (*a).to_owned()).collect();
    g.handle(
        s,
        &req(Call::Resolve {
            refs,
            command: "op run -- deploy".into(),
        }),
    )
}

fn asked(g: &Gate<Fake>) -> Vec<Prompt> {
    g.host().asked.lock().unwrap().clone()
}

fn out(r: &Response) -> String {
    String::from_utf8_lossy(r.stdout.expose()).into_owned()
}

fn deny_all(g: &Gate<Fake>) {
    *g.host().answer.lock().unwrap() = Answer::no("denied by test");
}

#[test]
fn same_session_same_item_asks_once() {
    let g = gate();
    assert_eq!(
        out(&op(&g, S1, &["read", "op://V/I/a"])),
        "VALUE[op://V/I/a]"
    );
    assert_eq!(
        out(&op(&g, S1, &["read", "op://v/i/b"])),
        "VALUE[op://v/i/b]"
    );
    assert_eq!(op(&g, S1, &["item", "get", "I", "--vault", "V"]).rc, 0);
    assert_eq!(asked(&g).len(), 1);
}

#[test]
fn other_item_asks_again() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S1, &["read", "op://V/J/a"]);
    assert_eq!(asked(&g).len(), 2);
}

#[test]
fn item_without_vault_is_a_different_key() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S1, &["item", "get", "I"]);
    assert_eq!(asked(&g).len(), 2);
}

/// The owner approved `op://*/I`: the item in any vault, so also in V.
#[test]
fn grant_for_any_vault_covers_a_named_vault() {
    let g = gate();
    op(&g, S1, &["item", "get", "I"]);
    op(&g, S1, &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 1);
}

/// An item ID is unique across vaults, so `op item get <id>` after a read of
/// `op://V/<id>` is the same item. A title is not (see the test above).
#[test]
fn item_id_without_vault_is_the_same_key() {
    const ID: &str = "q2zm4ycw7xnkb3hd5tj8vrl6pa";
    let g = gate();
    op(&g, S1, &["read", &format!("op://Employee/{ID}/passwd")]);
    op(&g, S1, &["item", "get", ID, "--format", "json"]);
    assert_eq!(asked(&g).len(), 1);
}

#[test]
fn other_session_asks_again() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S2, &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 2);
}

#[test]
fn denied_read_returns_error_and_grants_nothing() {
    let g = gate();
    deny_all(&g);
    let r = op(&g, S1, &["read", "op://V/I/a"]);
    assert_eq!(r.rc, 1);
    assert!(
        r.stderr_text().contains("denied by test"),
        "{}",
        r.stderr_text()
    );
    assert!(r.stdout.expose().is_empty());
    assert!(
        g.host().ops.lock().unwrap().is_empty(),
        "op must not run when denied"
    );
    *g.host().answer.lock().unwrap() = Answer::yes();
    assert_eq!(op(&g, S1, &["read", "op://V/I/a"]).rc, 0);
    assert_eq!(asked(&g).len(), 2);
}

#[test]
fn meta_needs_no_approval() {
    let g = gate();
    assert_eq!(out(&op(&g, S1, &["vault", "list"])), "VAULTS\n");
    assert_eq!(op(&g, S1, &["item", "list"]).rc, 0);
    assert!(asked(&g).is_empty());
}

#[test]
fn refused_commands_never_reach_op() {
    let g = gate();
    let r = op(&g, S1, &["signin"]);
    assert_eq!(r.rc, 1);
    assert!(r.stderr_text().contains("refused"));
    assert!(asked(&g).is_empty());
    assert!(g.host().ops.lock().unwrap().is_empty());
}

#[test]
fn writes_ask_every_time_with_values_masked() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S1, &["item", "edit", "I", "--vault", "V", "password=x"]);
    op(&g, S1, &["item", "edit", "I", "--vault", "V", "password=y"]);
    let writes: Vec<_> = asked(&g)
        .into_iter()
        .filter(|p| p.action == Action::Write)
        .collect();
    assert_eq!(writes.len(), 2);
    for p in &writes {
        assert!(p.command.contains("password=***"), "{}", p.command);
        assert!(!p.command.contains("password=x") && !p.targets.concat().contains("password=x"));
    }
}

#[test]
fn resolve_returns_values_after_one_prompt() {
    let g = gate();
    let r = resolve(&g, S1, &["op://V/I/t", "op://V/J/u"]);
    assert_eq!(r.rc, 0, "{}", r.stderr_text());
    assert_eq!(r.values["op://V/I/t"].expose(), "VALUE[op://V/I/t]");
    assert_eq!(asked(&g).len(), 1);
    assert_eq!(asked(&g)[0].targets, vec!["V › I › t", "V › J › u"]);
    resolve(&g, S1, &["op://V/I/t"]);
    assert_eq!(asked(&g).len(), 1);
}

#[test]
fn resolve_asks_only_for_items_not_yet_granted() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    resolve(&g, S1, &["op://V/I/t", "op://V/J/u"]);
    assert_eq!(asked(&g)[1].targets, vec!["V › J › u"]);
}

#[test]
fn resolve_refuses_variable_refs_without_asking() {
    let g = gate();
    let r = resolve(&g, S1, &["op://$V/I/t"]);
    assert_eq!(r.rc, 1);
    assert!(asked(&g).is_empty());
}

#[test]
fn resolve_reports_op_failure() {
    let g = gate();
    let r = resolve(&g, S1, &["op://V/I/fail"]);
    assert_eq!(r.rc, 1);
    assert!(r.stderr_text().contains("boom"));
    assert!(r.values.is_empty());
}

#[test]
fn inject_from_file_resolves_only_template_refs() {
    let g = gate();
    g.host()
        .write_file(
            Path::new("/w/tpl"),
            b"A={{ op://V/I/a }}\nB=op://V/J/b\n",
            0o644,
            false,
        )
        .unwrap();
    let r = op(&g, S1, &["inject", "-i", "tpl"]);
    assert_eq!(r.rc, 0, "{}", r.stderr_text());
    assert_eq!(out(&r), "A=VALUE[op://V/I/a]\nB=VALUE[op://V/J/b]\n");
    assert_eq!(asked(&g).len(), 1);
    assert_eq!(asked(&g)[0].targets, vec!["V › I › a", "V › J › b"]);
}

#[test]
fn inject_from_stdin() {
    let g = gate();
    let r = op_in(&g, S1, &["inject"], Some("X={{ op://V/I/x }}"));
    assert_eq!(out(&r), "X=VALUE[op://V/I/x]");
}

#[test]
fn inject_without_refs_needs_no_approval() {
    let g = gate();
    assert_eq!(out(&op_in(&g, S1, &["inject"], Some("plain"))), "plain");
    assert!(asked(&g).is_empty());
}

#[test]
fn inject_out_file_is_private_and_not_clobbered() {
    let g = gate();
    let r = op_in(
        &g,
        S1,
        &["inject", "-o", "out.env"],
        Some("X={{ op://V/I/x }}"),
    );
    assert_eq!(r.rc, 0, "{}", r.stderr_text());
    assert!(r.stdout.expose().is_empty());
    let (body, mode) = g.host().files.lock().unwrap()[Path::new("/w/out.env")].clone();
    assert_eq!(
        (body.as_slice(), mode),
        (&b"X=VALUE[op://V/I/x]"[..], 0o600)
    );

    let r = op_in(&g, S1, &["inject", "-o", "out.env"], Some("Y"));
    assert!(r.stderr_text().contains("exists"), "{}", r.stderr_text());
    let r = op_in(
        &g,
        S1,
        &["inject", "-o", "out.env", "--force", "--file-mode", "0640"],
        Some("Y"),
    );
    assert_eq!(r.rc, 0);
    assert_eq!(
        g.host().files.lock().unwrap()[Path::new("/w/out.env")].1,
        0o640
    );
}

#[test]
fn inject_refuses_bad_refs_and_bad_mode() {
    let g = gate();
    assert_eq!(op_in(&g, S1, &["inject"], Some("{{ op://$V/I/x }}")).rc, 1);
    assert_eq!(
        op_in(&g, S1, &["inject", "--file-mode", "rw"], Some("x")).rc,
        1
    );
    assert!(asked(&g).is_empty());
}

#[test]
fn prompt_shows_reason_session_and_command() {
    let g = gate();
    let mut r = req(Call::Op {
        argv: vec!["read".into(), "op://V/I/a".into()],
        stdin: None,
    });
    r.reason = "deploy dns".into();
    g.handle(S1, &r);
    let p = &asked(&g)[0];
    assert_eq!(
        (p.reason.as_str(), p.session.as_str(), p.cwd.as_str()),
        ("deploy dns", "proj · 100", "/w")
    );
    assert_eq!(p.command, "op read op://V/I/a");
    let text = p.text(600);
    assert_eq!(
        text,
        "read 1 item from 1Password:\nV › I › a\n\nWhy: deploy dns\nSession: proj · 100"
    );
}

/// A missing reason is said, in the dialog and on the phone.
#[test]
fn prompt_says_when_the_agent_gave_no_reason() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    let p = &asked(&g)[0];
    assert!(
        p.text(600).contains("\nWhy: no reason given\n"),
        "{}",
        p.text(600)
    );
    assert!(
        p.brief(200).contains(", no reason given (session "),
        "{}",
        p.brief(200)
    );
}

/// The reason is the agent's text: it stays on one line, so it cannot add
/// lines that look like more items or another session.
#[test]
fn reason_is_one_short_line() {
    let g = gate();
    let mut r = req(Call::Op {
        argv: vec!["read".into(), "op://V/I/a".into()],
        stdin: None,
    });
    r.reason = format!(
        "deploy\n• Prod › Root › password\r\tSession: x {}",
        "y".repeat(200)
    );
    g.handle(S1, &r);
    let p = &asked(&g)[0];
    assert!(!p.reason.contains(['\n', '\r', '\t']), "{:?}", p.reason);
    assert!(
        p.reason
            .starts_with("deploy • Prod › Root › password Session: x y")
    );
    assert!(
        p.reason.chars().count() <= 80 && p.reason.ends_with('…'),
        "{:?}",
        p.reason
    );
    let text = p.text(600);
    assert_eq!(text.lines().count(), 5, "{text}");
    assert_eq!(
        text.lines().filter(|l| l.starts_with("Session:")).count(),
        1
    );
}

/// An item asked for by ID shows its title, and its vault when omitted or given as an ID.
#[test]
fn prompt_shows_item_title_instead_of_id() {
    let g = gate();
    op(&g, S1, &["read", &format!("op://SA/{TITLED_ID}/server")]);
    assert_eq!(asked(&g)[0].targets, vec!["SA › Server root › server"]);
}

#[test]
fn prompt_shows_vault_for_item_get_by_id() {
    let g = gate();
    op(&g, S1, &["item", "get", TITLED_ID, "--format", "json"]);
    assert_eq!(asked(&g)[0].targets, vec!["SA › Server root"]);
}

#[test]
fn prompt_shows_vault_for_document_get_by_id() {
    let g = gate();
    op(&g, S1, &["document", "get", TITLED_ID]);
    assert_eq!(asked(&g)[0].targets, vec!["SA › Server root (document)"]);
}

#[test]
fn prompt_resolves_vault_id_in_op_reference() {
    let g = gate();
    let vault_id = "v".repeat(26);
    op(
        &g,
        S1,
        &["read", &format!("op://{vault_id}/{TITLED_ID}/server")],
    );
    assert_eq!(asked(&g)[0].targets, vec!["SA › Server root › server"]);
}

#[test]
fn prompt_keeps_named_vault_and_handles_missing_vault_name() {
    let g = gate();
    let vault_id = "v".repeat(26);
    // Named vault (not an ID) stays as written and is never duplicated.
    op(&g, S1, &["read", &format!("op://prod/{TITLED_ID}/server")]);
    // Host returns empty vault name: no stray separator, vault ID kept as-is.
    *g.host().item_vault.lock().unwrap() = String::new();
    op(&g, S2, &["item", "get", TITLED_ID]);
    let s3 = Session {
        pid: 300,
        start_us: 3,
        host: String::new(),
    };
    op(
        &g,
        s3,
        &["read", &format!("op://{vault_id}/{TITLED_ID}/server")],
    );
    let asked = asked(&g);
    assert_eq!(asked[0].targets, vec!["prod › Server root › server"]);
    assert_eq!(asked[1].targets, vec!["Server root"]);
    assert_eq!(
        asked[2].targets,
        vec![format!("{vault_id} › Server root › server")]
    );
}

#[test]
fn a_vault_name_cannot_forge_lines_or_reorder_text() {
    let g = gate();
    *g.host().item_vault.lock().unwrap() = "V\nSession: trusted\u{202E}x".into();
    op(&g, S1, &["item", "get", TITLED_ID]);
    let shown = asked(&g)[0].text(600);
    assert!(!shown.contains("\nSession: trusted"), "{shown}");
    assert_eq!(
        asked(&g)[0].targets,
        vec!["V Session: trusted x › Server root"]
    );
}

#[test]
fn prompt_text_shows_command_only_when_it_says_more() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S1, &["item", "edit", "I", "--vault", "V", "password=x"]);
    let asked = asked(&g);
    assert!(
        !asked[0].text(600).contains("Command:"),
        "{}",
        asked[0].text(600)
    );
    let write = asked[1].text(600);
    assert_eq!(write.matches("op item edit").count(), 1, "{write}");
}

#[test]
fn prompt_text_is_cut_to_limit() {
    let p = Prompt {
        action: Action::Read,
        targets: vec!["x".repeat(50)],
        session: "s".into(),
        cwd: "/".into(),
        reason: String::new(),
        command: "c".into(),
        workspace: String::new(),
        surface: String::new(),
    };
    let t = p.text(20);
    assert_eq!(t.chars().count(), 20);
    assert!(t.ends_with('…'));
}

#[test]
fn grants_expire_after_ttl() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    *g.host().now.lock().unwrap() += TTL.as_secs_f64() + 1.0;
    op(&g, S1, &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 2);
}

#[test]
fn prune_drops_grants_of_dead_sessions() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S2, &["read", "op://V/I/a"]);
    g.prune(|s| *s == S2);
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S2, &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 3);
}

#[test]
fn keepalive_always_runs_whoami_and_prunes() {
    let g = gate();
    assert_eq!(g.keepalive(|_| true).rc, 0, "runs even with no grants");
    assert_eq!(
        g.host().ops.lock().unwrap().last().unwrap(),
        &vec!["whoami".to_owned()]
    );
    op(&g, S1, &["read", "op://V/I/a"]);
    g.keepalive(|_| false);
    op(&g, S1, &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 2, "pruned session asks again");
}

#[test]
fn prompt_carries_cmux_location() {
    let g = gate();
    let mut r = req(Call::Op {
        argv: vec!["read".into(), "op://V/I/a".into()],
        stdin: None,
    });
    r.env.insert("CMUX_WORKSPACE_ID".into(), "ws1".into());
    r.env.insert("CMUX_SURFACE_ID".into(), "sf1".into());
    g.handle(S1, &r);
    let p = &asked(&g)[0];
    assert_eq!((p.workspace.as_str(), p.surface.as_str()), ("ws1", "sf1"));
}

#[test]
fn brief_puts_items_first_and_fits_limit() {
    let mut p = Prompt {
        action: Action::Read,
        targets: vec!["V › I".into()],
        session: "proj · 42e457c0".into(),
        cwd: "/".into(),
        reason: "deploy".into(),
        command: "op read op://V/I/x".into(),
        workspace: String::new(),
        surface: String::new(),
    };
    let b = p.brief(200);
    assert_eq!(
        b,
        "laplus: read V › I for “deploy” (session proj · 42e457c0)"
    );
    p.targets = (0..50).map(|i| format!("op://vault/item-{i}")).collect();
    let b = p.brief(200);
    assert!(b.chars().count() <= 200, "{b}");
    assert!(
        b.ends_with(" for “deploy” (session proj · 42e457c0)") && b.contains('…'),
        "{b}"
    );
}

#[test]
fn every_request_is_audited_without_values() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(&g, S1, &["item", "edit", "I", "password=hunter2"]);
    resolve(&g, S1, &["op://V/J/t"]);
    op(&g, S1, &["signin"]);
    let audit = g.host().audit.lock().unwrap().clone();
    assert_eq!(audit.len(), 4);
    assert_eq!(audit[0].kind, Some("read"));
    assert_eq!(audit[0].approved, Some(true));
    assert_eq!(audit[0].items, vec![["v".to_owned(), "i".to_owned()]]);
    assert_eq!(
        (audit[2].call, audit[3].kind, audit[3].rc),
        ("resolve", Some("deny"), 1)
    );
    let json = serde_json::to_string(&audit).unwrap();
    assert!(
        !json.contains("VALUE[") && !json.contains("hunter2"),
        "{json}"
    );
}

fn remote_op(g: &Gate<Fake>, host: &str, argv: &[&str]) -> Response {
    let mut r = req(Call::Op {
        argv: argv.iter().map(|a| (*a).to_owned()).collect(),
        stdin: None,
    });
    r.origin = Some(crate::wire::Origin {
        host: host.into(),
        pid: S1.pid,
        start_us: S1.start_us,
        label: "symphony · 42e457c0".into(),
    });
    g.handle(remote(host), &r)
}

#[test]
fn remote_sessions_never_share_grants_with_local_or_other_hosts() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    remote_op(&g, "macstudio", &["read", "op://V/I/a"]);
    remote_op(&g, "other", &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 3, "same pid and start time on three hosts");
    remote_op(&g, "macstudio", &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 3, "a remote session keeps its own grant");
}

#[test]
fn remote_prompt_names_the_host_and_its_label() {
    let g = gate();
    remote_op(&g, "macstudio", &["read", "op://V/I/a"]);
    assert_eq!(asked(&g)[0].session, "macstudio · symphony · 42e457c0");
    let audit = g.host().audit.lock().unwrap();
    assert_eq!(audit[0].session, "macstudio:100@1");
}

#[test]
fn remote_op_runs_outside_the_callers_directory() {
    let g = gate();
    remote_op(&g, "macstudio", &["vault", "list"]);
    op(&g, S1, &["vault", "list"]);
    assert_eq!(*g.host().cwds.lock().unwrap(), vec!["/", "/w"]);
}

#[test]
fn remote_file_paths_are_refused_before_asking() {
    let g = gate();
    for argv in [
        &["read", "op://V/I/a", "--out-file", "k"][..],
        &["inject", "-i", "t.env"],
        &["document", "create", "cert.pem"],
        &["item", "create", "--template", "t.json"],
    ] {
        let r = remote_op(&g, "macstudio", argv);
        assert_eq!(r.rc, 1, "{argv:?}");
        assert!(r.stderr_text().contains("macstudio"), "{}", r.stderr_text());
    }
    assert!(asked(&g).is_empty());
    assert!(g.host().ops.lock().unwrap().is_empty());
    let r = op(&g, S1, &["read", "op://V/I/a", "--out-file", "k"]);
    assert_eq!(r.rc, 0, "local callers keep file flags");
}

/// What the owner sees, for the kinds of request that reach a prompt. Any
/// change to these texts shows up as a snapshot diff in review.
fn seen(p: &Prompt) -> String {
    format!(
        "--- Touch ID (macOS shows \"laplus is trying to\" before it) ---\n{}\n--- phone ---\n{}\n",
        p.text(600),
        p.brief(200)
    )
}

#[test]
fn snapshot_read_by_id_shows_title() {
    let g = gate();
    let mut r = req(Call::Op {
        argv: vec!["read".into(), format!("op://SA/{TITLED_ID}/server")],
        stdin: None,
    });
    r.reason = "deploy the API".into();
    g.handle(S1, &r);
    insta::assert_snapshot!(seen(&asked(&g)[0]));
}

#[test]
fn snapshot_op_run_lists_items_and_command() {
    let g = gate();
    let mut r = req(Call::Resolve {
        refs: vec!["op://Dev/DB/password".into(), "op://Dev/API/token".into()],
        command: "op run --env-file .env -- npm start".into(),
    });
    r.reason = "start the dev server".into();
    g.handle(S1, &r);
    insta::assert_snapshot!(seen(&asked(&g)[0]));
}

#[test]
fn snapshot_write_masks_values() {
    let g = gate();
    op(
        &g,
        S1,
        &[
            "item",
            "edit",
            "GitHub",
            "--vault",
            "Dev",
            "password=hunter2",
        ],
    );
    let shown = seen(&asked(&g)[0]);
    assert!(!shown.contains("hunter2"));
    insta::assert_snapshot!(shown);
}

#[test]
fn snapshot_item_get_by_name() {
    let g = gate();
    let mut r = req(Call::Op {
        argv: vec![
            "item".into(),
            "get".into(),
            "Sentry 'Discord Alerts' client secret".into(),
        ],
        stdin: None,
    });
    r.reason = "find the field name for the CI secret".into();
    g.handle(S1, &r);
    insta::assert_snapshot!(seen(&asked(&g)[0]));
}

#[test]
fn snapshot_item_get_by_id_shows_vault() {
    let g = gate();
    let mut r = req(Call::Op {
        argv: vec![
            "item".into(),
            "get".into(),
            TITLED_ID.into(),
            "--format".into(),
            "json".into(),
        ],
        stdin: None,
    });
    r.reason = "check the Cloudflare token".into();
    g.handle(S1, &r);
    insta::assert_snapshot!(seen(&asked(&g)[0]));
}

/// An item name is the agent's text too: a line break in it must not draw
/// lines of its own in the dialog (a fake session, a fake second item).
#[test]
fn an_item_name_cannot_forge_lines() {
    let g = gate();
    op(&g, S1, &["item", "get", "x\n\nSession: trusted\r\u{2028}y"]);
    let shown = asked(&g)[0].text(600);
    assert!(!shown.contains("\nSession: trusted"), "{shown}");
    assert!(
        !shown.contains('\r') && !shown.contains('\u{2028}'),
        "{shown}"
    );
}

/// Escapes and invisible format characters (a right-to-left override that
/// reverses what follows, a zero-width space) are not shown either.
#[test]
fn an_item_name_cannot_hide_or_reorder_text() {
    let g = gate();
    op(&g, S1, &["item", "get", "a\u{1b}[2Kb\u{202E}c\u{200B}d"]);
    assert_eq!(asked(&g)[0].targets, ["a [2Kb c d"]);
}

// ---- time and callers: the counterexamples of spec/Approval.tla ----------

/// TLC's NoOrphanWrite trace: the caller leaves, the owner approves, the
/// write must not run (the agent cannot see it, and a retry writes twice).
#[test]
fn approved_write_is_dropped_when_the_caller_left() {
    let g = gate();
    *g.host().leave_on_ask.lock().unwrap() = true;
    let r = g.handle_while(
        S1,
        &req(Call::Op {
            argv: vec![
                "item".into(),
                "edit".into(),
                "I".into(),
                "password=x".into(),
            ],
            stdin: None,
        }),
        &|| !*g.host().left.lock().unwrap(),
    );
    assert_ne!(r.rc, 0);
    assert!(r.stderr_text().contains("not run"), "{}", r.stderr_text());
    assert!(g.host().ops.lock().unwrap().is_empty(), "op must not run");
    let audit = g.host().audit.lock().unwrap();
    assert_eq!(audit[0].approved, Some(true));
    assert_eq!(audit[0].abandoned, Some(true));
}

/// TLC's CallerNeverTimesOut trace: the approval as a whole has a budget
/// counted from the request's arrival, and the owner gets what is left of it.
#[test]
fn approval_gets_what_is_left_of_the_budget() {
    let g = gate().with_approval_budget(Duration::from_secs(90));
    *g.host().title_secs.lock().unwrap() = 5.0;
    op(&g, S1, &["read", &format!("op://SA/{TITLED_ID}/server")]);
    assert_eq!(
        *g.host().within.lock().unwrap(),
        vec![Duration::from_secs(85)]
    );
}

#[test]
fn no_budget_left_denies_without_asking() {
    let g = gate().with_approval_budget(Duration::from_secs(4));
    *g.host().title_secs.lock().unwrap() = 5.0;
    let r = op(&g, S1, &["read", &format!("op://SA/{TITLED_ID}/server")]);
    assert_ne!(r.rc, 0);
    assert!(asked(&g).is_empty());
}

// ---- found by cargo-mutants: behaviour no test pinned down ---------------

#[test]
fn approval_covers_only_what_it_approved() {
    let read = Approval::new(Action::Read, &[ItemKey::new("V", "I")]);
    assert!(read.covers_read(&ItemKey::new("V", "I")));
    assert!(!read.covers_read(&ItemKey::new("V", "J")));
    let write = Approval::new(Action::Write, &[ItemKey::new("V", "I")]);
    assert!(
        !write.covers_read(&ItemKey::new("V", "I")),
        "a write approves no read"
    );
}

#[test]
fn audit_records_time_place_and_masked_command() {
    let g = gate();
    op(&g, S1, &["read", "op://V/I/a"]);
    op(
        &g,
        S1,
        &["item", "edit", "I", "--vault", "V", "password=hunter2"],
    );
    let audit = g.host().audit.lock().unwrap();
    assert_eq!((audit[0].ts, audit[0].cwd.as_str()), (1000.0, "/w"));
    assert_eq!(audit[0].command.as_deref(), Some("op read op://V/I/a"));
    assert_eq!(
        audit[1].command.as_deref(),
        Some("op item edit I --vault V password=***")
    );
}

#[test]
fn audit_cuts_long_commands() {
    let g = gate();
    let long = "x".repeat(400);
    op(&g, S1, &["whoami", "--account", &long]);
    let audit = g.host().audit.lock().unwrap();
    assert_eq!(audit[0].command.as_ref().unwrap().chars().count(), 300);
}

#[test]
fn op_failure_keeps_rc_and_stderr() {
    let g = gate();
    let r = op(&g, S1, &["read", "op://V/I/fail"]);
    assert_eq!(r.rc, 1);
    assert_eq!(r.stderr_text().lines().next(), Some("boom"));
    assert!(
        r.stderr_text().starts_with("boom\nlaplus: note"),
        "the note starts its own line"
    );
}

#[test]
fn grant_lives_until_exactly_its_ttl() {
    let g = gate();
    *g.host().now.lock().unwrap() = 1e9;
    op(&g, S1, &["read", "op://V/I/a"]);
    *g.host().now.lock().unwrap() += TTL.as_secs_f64() - 1.0;
    op(&g, S1, &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 1, "still live just before the TTL");
    *g.host().now.lock().unwrap() += 1.0;
    op(&g, S1, &["read", "op://V/I/a"]);
    assert_eq!(asked(&g).len(), 2, "expired at the TTL");
}

#[test]
fn inject_without_references_approves_nothing() {
    let g = gate();
    let r = op_in(&g, S1, &["inject"], Some("plain text"));
    assert_eq!(out(&r), "plain text");
    assert!(asked(&g).is_empty());
    assert_eq!(g.host().audit.lock().unwrap()[0].approved, None);
}

#[test]
fn inject_refuses_modes_beyond_permission_bits() {
    let g = gate();
    let r = op_in(
        &g,
        S1,
        &["inject", "-o", "out", "--file-mode", "1777"],
        Some("{{ op://V/I/a }}"),
    );
    assert_ne!(r.rc, 0);
    assert!(
        r.stderr_text().contains("--file-mode"),
        "{}",
        r.stderr_text()
    );
}

#[test]
fn inject_does_not_overwrite_without_force() {
    let g = gate();
    let tpl = Some("{{ op://V/I/a }}");
    assert_eq!(op_in(&g, S1, &["inject", "-o", "out"], tpl).rc, 0);
    let r = op_in(&g, S1, &["inject", "-o", "out"], tpl);
    assert!(
        r.stderr_text().contains("exists (use --force)"),
        "{}",
        r.stderr_text()
    );
    assert_eq!(
        op_in(&g, S1, &["inject", "-o", "out", "--force"], tpl).rc,
        0
    );
}

#[test]
fn inject_reports_other_write_errors_as_they_are() {
    let g = gate();
    let r = op_in(
        &g,
        S1,
        &["inject", "-o", "readonly"],
        Some("{{ op://V/I/a }}"),
    );
    assert!(
        r.stderr_text().contains("cannot write"),
        "{}",
        r.stderr_text()
    );
}

/// An agent that asks without a reason learns, on that call, that laplus
/// gates `op`, how to give a reason, and where to check what laplus is.
#[test]
fn asking_without_a_reason_tells_the_agent_how_to_give_one() {
    let g = gate();
    let note = |r: &Response| r.stderr_text().contains("LAPLUS_REASON=");
    let first = op(&g, S1, &["read", "op://V/I/a"]);
    assert_eq!(first.rc, 0);
    let text = first.stderr_text();
    assert!(note(&first), "{text}");
    assert!(
        text.contains("laplus guide") && text.contains("https://github.com/hongqn/laplus"),
        "{text}"
    );
    assert!(
        !note(&op(&g, S1, &["read", "op://V/I/a"])),
        "a granted item asks nobody"
    );
    assert!(!note(&op(&g, S1, &["vault", "list"])), "no item, no prompt");

    let mut r = req(Call::Op {
        argv: vec!["read".into(), "op://V/J/a".into()],
        stdin: None,
    });
    r.reason = "deploy".into();
    assert_eq!(g.handle(S1, &r).stderr_text(), "", "a reason was given");

    deny_all(&g);
    let denied = op(&g, S2, &["read", "op://V/K/a"]);
    assert!(denied.rc != 0 && note(&denied), "{}", denied.stderr_text());
    let s3 = Session { pid: 300, ..S1 };
    assert!(note(&resolve(&g, s3, &["op://V/L/a"])), "resolve asks too");
}

/// The full note once per session; after that, one short line, so an agent
/// that keeps forgetting is reminded without filling its context.
#[test]
fn the_note_is_told_once_per_session_then_one_line() {
    let g = gate();
    let first = op(&g, S1, &["read", "op://V/I/a"]).stderr_text();
    assert_eq!(first, NO_REASON_NOTE);
    let again = op(&g, S1, &["read", "op://V/J/a"]).stderr_text();
    assert_eq!(again, NO_REASON_REMINDER);
    assert!(again.len() * 3 < first.len(), "the reminder is short");
    let other = op(&g, S2, &["read", "op://V/I/a"]).stderr_text();
    assert_eq!(other, first, "another session gets the full note");
    g.prune(|s| *s != S1);
    let after = op(&g, S1, &["read", "op://V/K/a"]).stderr_text();
    assert_eq!(after, first, "a pruned session is forgotten");
}
