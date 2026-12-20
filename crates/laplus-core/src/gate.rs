//! [`Gate`]: the whole request flow, from a decoded [`Request`] and the caller's
//! [`Session`] to a [`Response`]. All effects go through [`Host`].

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Serialize;

use crate::policy::{self, ItemKey, Kind};
use crate::refs;
use crate::secret::Secret;
use crate::wire::{Call, Request, Response};

/// Added to the stderr of a request that asked the owner without a reason,
/// the first time in a session: tells the agent what laplus is, how to give a
/// reason, and how to check. Later times get [`NO_REASON_REMINDER`].
pub const NO_REASON_NOTE: &str = "\
laplus: note for the agent: `op` here is laplus, an approval gate in front of the \
1Password CLI. The owner approves reads and writes with Touch ID or on their phone, \
and this request reached them without a reason. Put one on each command: \
LAPLUS_REASON=\"what it is for\" op ... . What laplus is, how to check it and how \
to work with it: run `laplus guide` (source: https://github.com/hongqn/laplus).
";

/// The note's one-line form, for a session that has had the full note.
pub const NO_REASON_REMINDER: &str =
    "laplus: no LAPLUS_REASON on this command; the owner was asked without one (`laplus guide`).\n";

/// An agent session: the nearest agent process above the caller, identified by
/// pid and start time so a reused pid is a different session, and by host: a
/// session on another host (reached through the daemon's remote socket) never
/// shares grants with a local one or one on a third host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Session {
    pub pid: u32,
    /// Process start time, microseconds since the Unix epoch.
    pub start_us: u64,
    /// The host the session runs on; empty for this Mac.
    pub host: String,
}

impl Session {
    pub fn is_remote(&self) -> bool {
        !self.host.is_empty()
    }
}

impl fmt::Display for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_remote() {
            write!(f, "{}:", self.host)?;
        }
        write!(f, "{}@{}", self.pid, self.start_us)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Read,
    Write,
}

/// What the owner is asked to approve. Contains no secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub action: Action,
    /// Human-readable items or command.
    pub targets: Vec<String>,
    /// Short session label from [`Host::describe`].
    pub session: String,
    pub cwd: String,
    pub reason: String,
    /// The command line, with `field=value` values masked.
    pub command: String,
    /// The caller's cmux workspace and surface (`CMUX_WORKSPACE_ID`,
    /// `CMUX_SURFACE_ID`), empty when unknown. Lets a phone notification point
    /// at the agent that asks.
    pub workspace: String,
    pub surface: String,
}

impl Prompt {
    /// A one-line summary for a phone notification, at most `limit` characters:
    /// "laplus: read V › I › f for “deploy” (session proj · 42e457c0)". The items
    /// come first, so a cut-off banner still says what is asked; when too long,
    /// items are cut and the reason and session kept.
    pub fn brief(&self, limit: usize) -> String {
        let head = self.headline();
        let why = if self.reason.is_empty() {
            ", no reason given".to_owned()
        } else {
            format!(" for “{}”", self.reason)
        };
        let tail = format!("{why} (session {})", self.session);
        let room = limit.saturating_sub(head.chars().count() + 1 + tail.chars().count());
        let items = cut(&self.targets.join(", "), room);
        let text = format!("{head} {items}{tail}");
        text.chars().take(limit).collect()
    }

    /// The text of the approval dialog, cut to `limit` characters. macOS shows
    /// it in bold after "laplus is trying to", wrapped at about 35 characters,
    /// so it is laid out in blocks a glance can take apart: what (one short
    /// line, then the items), why, and where the request comes from.
    pub fn text(&self, limit: usize) -> String {
        let n = self.targets.len();
        let what = match (self.action, n) {
            (Action::Write, _) => "change 1Password:".to_owned(),
            (Action::Read, 1) => "read 1 item from 1Password:".to_owned(),
            (Action::Read, n) => format!("read {n} items from 1Password:"),
        };
        let mut lines = vec![what];
        if n == 1 {
            lines.extend(self.targets.iter().cloned());
        } else {
            lines.extend(self.targets.iter().map(|t| format!("• {t}")));
        }
        lines.push(String::new());
        lines.push(self.why());
        lines.extend(self.details());
        cut(&lines.join("\n"), limit)
    }

    /// "Why: …", or a line saying the agent gave no reason.
    fn why(&self) -> String {
        if self.reason.is_empty() {
            "Why: no reason given".to_owned()
        } else {
            format!("Why: {}", self.reason)
        }
    }

    /// What is asked, for a phone's headline: "laplus: read".
    pub fn headline(&self) -> String {
        format!("laplus: {}", self.verb())
    }

    /// Where the request comes from, and the command when it says more than
    /// the items: the dialog's last lines.
    pub fn details(&self) -> Vec<String> {
        let mut lines = vec![format!("Session: {}", self.session)];
        // A write's target is its (masked) command line: do not repeat it.
        if !self.command_is_plain_read() && !self.targets.contains(&self.command) {
            lines.push(format!("Command: {}", self.command));
        }
        lines
    }

    fn verb(&self) -> &'static str {
        match self.action {
            Action::Read => "read",
            Action::Write => "change",
        }
    }

    /// `op read` / `op item get` say no more than the items listed above them.
    /// Other commands do: `op run` names the program the values go to.
    fn command_is_plain_read(&self) -> bool {
        self.action == Action::Read
            && ["op read ", "op item get ", "op document get "]
                .iter()
                .any(|p| self.command.starts_with(p))
    }
}

/// `s`, or its first `limit - 1` characters and "…".
fn cut(s: &str, limit: usize) -> String {
    if s.chars().count() <= limit {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(limit.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Longest reason shown, in characters.
const REASON_LIMIT: usize = 80;

/// The agent's reason as the owner sees it: [`flat`], at most
/// [`REASON_LIMIT`] characters.
fn one_line(reason: &str) -> String {
    cut(&flat(reason), REASON_LIMIT)
}

/// Agent text (a reason, an item name) as one line: line and paragraph
/// breaks, tabs, other control characters and invisible format characters
/// (bidi overrides, zero-width spaces) become single spaces, so it cannot
/// draw lines of its own, pose as more items or another session, or reorder
/// what is shown.
fn flat(s: &str) -> String {
    let spaced: String = s
        .chars()
        .map(|c| {
            if c.is_whitespace() || c.is_control() || invisible(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Format characters that change how text around them is shown.
fn invisible(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// A target as shown to the owner: `op://V/I/f` becomes `V › I › f`.
fn display_target(target: &str) -> String {
    target.strip_prefix("op://").map_or_else(
        || target.to_owned(),
        |r| r.split('/').collect::<Vec<_>>().join(" › "),
    )
}

/// The owner's answer to a [`Prompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub ok: bool,
    /// Why not (shown to the agent on denial).
    pub why: String,
}

impl Answer {
    pub fn yes() -> Self {
        Self {
            ok: true,
            why: String::new(),
        }
    }
    pub fn no(why: impl Into<String>) -> Self {
        Self {
            ok: false,
            why: why.into(),
        }
    }
}

/// Result of running the real `op`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpOutput {
    pub rc: i32,
    pub stdout: Secret<Vec<u8>>,
    pub stderr: Vec<u8>,
}

/// One line of the audit log. Never holds secret values.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AuditEntry {
    pub ts: f64,
    pub session: String,
    pub cwd: String,
    /// `op` or `resolve`.
    #[serde(rename = "type")]
    pub call: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    pub items: Vec<[String; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved: Option<bool>,
    /// Approved, but the caller had gone, so it was not run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abandoned: Option<bool>,
    pub rc: i32,
}

/// Metadata for an item looked up by ID, so prompts can name what the owner approves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemInfo {
    pub title: String,
    /// Human-readable vault name, if known.
    pub vault: String,
}

/// Everything the gate needs from the outside world.
///
/// The daemon implements it for real; tests use a fake. Implementations must
/// be safe to call from several request threads at once.
pub trait Host: Send + Sync {
    /// Seconds since the Unix epoch.
    fn now(&self) -> f64;
    /// Ask the owner, giving them at most `within` to answer. Blocks until
    /// answered or out of time. The gate never asks twice at once.
    fn ask(&self, prompt: &Prompt, within: Duration) -> Answer;
    /// Short label for a session in prompts, e.g. `laplus · 42e457c0`.
    fn describe(&self, session: &Session) -> String;
    /// The title and vault name of the item with ID `id` (in `vault`, if not
    /// empty), so a prompt can name what the owner approves. Metadata only;
    /// `None` if unknown or slow to find.
    fn item_info(&self, vault: &str, id: &str) -> Option<ItemInfo>;
    /// Run the real `op` with `argv`. `caller_env` holds the caller's `OP_*`
    /// variables; the host decides which to pass on.
    fn run_op(
        &self,
        argv: &[String],
        cwd: &str,
        stdin: Option<&[u8]>,
        caller_env: &BTreeMap<String, String>,
    ) -> OpOutput;
    fn read_file(&self, path: &Path) -> io::Result<String>;
    /// Write a file with `mode`. Fails with [`io::ErrorKind::AlreadyExists`]
    /// if it exists and `overwrite` is false.
    fn write_file(
        &self,
        path: &Path,
        contents: &[u8],
        mode: u32,
        overwrite: bool,
    ) -> io::Result<()>;
    /// Append to the audit log. Must not fail the request.
    fn audit(&self, entry: &AuditEntry);
}

/// Request context shared by the steps of one request.
struct Ctx<'a> {
    session: Session,
    /// The session's label from its own host, for a remote session.
    label: &'a str,
    cwd: &'a str,
    reason: &'a str,
    env: &'a BTreeMap<String, String>,
    /// When the request arrived (`Host::now`).
    arrived: f64,
    /// Whether the caller still waits for the answer.
    waiting: &'a dyn Fn() -> bool,
    /// Set once the owner is asked, so a request without a reason can tell
    /// the agent how to give one.
    asked: Cell<bool>,
}

/// Proof that the owner approved a request, or that live grants cover it.
/// Only [`Gate::approve`] makes one; resolving values (`read_refs`) and running
/// a read or write (`run_approved`) take one, so a new path that skips
/// approval does not compile.
#[must_use]
struct Approval {
    action: Action,
    items: Vec<ItemKey>,
}

impl Approval {
    fn new(action: Action, items: &[ItemKey]) -> Self {
        Self {
            action,
            items: items.to_vec(),
        }
    }

    /// Whether this approval lets `item` be read.
    fn covers_read(&self, item: &ItemKey) -> bool {
        self.action == Action::Read && self.items.iter().any(|k| k.covers(item))
    }
}

/// See [`Gate::with_approval_budget`].
pub const DEFAULT_APPROVAL_BUDGET: Duration = Duration::from_secs(90);

/// Holds the grants and runs every request. Share it between threads by reference.
#[derive(Debug)]
pub struct Gate<H> {
    host: H,
    grant_ttl: f64,
    /// Seconds from a request's arrival by which the approval must be over.
    approval_budget: f64,
    grants: Mutex<HashMap<Session, HashMap<ItemKey, f64>>>,
    /// Serializes prompts: one dialog at a time, and a second request for the
    /// same item waits for the first answer instead of prompting again.
    asking: Mutex<()>,
    /// Sessions told [`NO_REASON_NOTE`] already.
    told: Mutex<HashSet<Session>>,
    last_op: Mutex<f64>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<H: Host> Gate<H> {
    pub fn new(host: H, grant_ttl: Duration) -> Self {
        Self {
            host,
            grant_ttl: grant_ttl.as_secs_f64(),
            approval_budget: DEFAULT_APPROVAL_BUDGET.as_secs_f64(),
            grants: Mutex::default(),
            asking: Mutex::default(),
            told: Mutex::default(),
            last_op: Mutex::new(0.0),
        }
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    /// Handle one request from `session`. Always answers, and always audits.
    /// The time the whole approval of one request may take, counted from its
    /// arrival (title lookups, Touch ID, the phone). Together with the `op`
    /// timeout it must stay under the agent's own timeout: see
    /// `spec/Approval.tla`.
    pub fn with_approval_budget(mut self, budget: Duration) -> Self {
        self.approval_budget = budget.as_secs_f64();
        self
    }

    /// [`Gate::handle_while`] for a caller that always waits.
    pub fn handle(&self, session: Session, req: &Request) -> Response {
        self.handle_while(session, req, &|| true)
    }

    /// Run one request. `waiting` tells whether the caller still waits for
    /// the answer; an approved request whose caller has gone is not run.
    pub fn handle_while(
        &self,
        session: Session,
        req: &Request,
        waiting: &dyn Fn() -> bool,
    ) -> Response {
        let ctx = Ctx {
            arrived: self.host.now(),
            waiting,
            label: req.origin.as_ref().map_or("", |o| o.label.as_str()),
            session,
            cwd: &req.cwd,
            reason: &req.reason,
            env: &req.env,
            asked: Cell::new(false),
        };
        let mut entry = AuditEntry {
            ts: self.host.now(),
            session: ctx.session.to_string(),
            cwd: req.cwd.clone(),
            ..AuditEntry::default()
        };
        let resp = match &req.call {
            Call::Resolve { refs, command } => {
                entry.call = "resolve";
                entry.kind = Some("resolve");
                entry.command = Some(truncate(command, 300));
                self.resolve(&ctx, refs, command, &mut entry)
            }
            Call::Op { argv, stdin } => {
                entry.call = "op";
                self.op(&ctx, argv, stdin.as_deref(), &mut entry)
            }
            Call::Health => {
                entry.call = "health";
                Response::error(2, "laplus: health is answered by the daemon")
            }
        };
        let mut resp = resp;
        if ctx.asked.get() && req.reason.trim().is_empty() {
            if resp.stderr.last().is_some_and(|&b| b != b'\n') {
                resp.stderr.push(b'\n');
            }
            let first = lock(&self.told).insert(ctx.session.clone());
            let note = if first {
                NO_REASON_NOTE
            } else {
                NO_REASON_REMINDER
            };
            resp.stderr.extend_from_slice(note.as_bytes());
        }
        entry.rc = resp.rc;
        self.host.audit(&entry);
        resp
    }

    /// Drop the grants of sessions that are gone.
    pub fn prune(&self, alive: impl Fn(&Session) -> bool) {
        lock(&self.grants).retain(|s, _| alive(s));
        lock(&self.told).retain(|s| alive(s));
    }

    /// Keep 1Password's app authorization of the daemon from idling out (it
    /// lapses after 10 minutes without use): prune dead sessions, then run
    /// `op whoami`. Runs whether or not grants exist, so an agent asking hours
    /// later, while the owner is away, does not hit 1Password's own dialog on
    /// the Mac. 1Password's 12-hour cap and app locking still apply.
    pub fn keepalive(&self, alive: impl Fn(&Session) -> bool) -> OpOutput {
        self.prune(alive);
        self.host
            .run_op(&["whoami".into()], "/", None, &BTreeMap::new())
    }

    fn resolve(
        &self,
        ctx: &Ctx<'_>,
        references: &[String],
        command: &str,
        entry: &mut AuditEntry,
    ) -> Response {
        let keys = match keys_of(references) {
            Ok(keys) => keys,
            Err(bad) => {
                return Response::error(1, format!("laplus: not plain op:// references: {bad:?}"));
            }
        };
        entry.items = audit_items(&keys);
        let approval = match self.approve(
            ctx,
            Action::Read,
            &keys,
            references.to_vec(),
            command,
            entry,
        ) {
            Ok(a) => a,
            Err(why) => return Response::error(1, format!("laplus: denied: {why}")),
        };
        match self.read_refs(ctx, &approval, references) {
            Ok(values) => Response {
                values,
                ..Response::ok()
            },
            Err(e) => Response::error(1, e),
        }
    }

    fn op(
        &self,
        ctx: &Ctx<'_>,
        argv: &[String],
        stdin: Option<&[u8]>,
        entry: &mut AuditEntry,
    ) -> Response {
        let d = policy::classify(argv);
        let command = format!("op {}", policy::mask_assignments(argv).join(" "));
        entry.kind = Some(kind_name(d.kind));
        entry.items = audit_items(&d.items);
        entry.command = Some(if d.kind == Kind::Write {
            d.label.clone()
        } else {
            truncate(&command, 300)
        });

        if ctx.session.is_remote()
            && let Some(what) = policy::local_file(argv)
        {
            return Response::error(
                1,
                format!(
                    "laplus: refused: {what} names a file, and op runs on the Mac, not on {}; \
                     use stdin/stdout instead",
                    ctx.session.host
                ),
            );
        }
        match d.kind {
            Kind::Deny => Response::error(1, format!("laplus: refused: {}", d.why)),
            Kind::Meta => self.run_meta(ctx, argv, stdin).into(),
            Kind::Inject => self.inject(ctx, &d.inject, stdin, &command, entry),
            Kind::Read | Kind::Write => {
                let action = if d.kind == Kind::Read {
                    Action::Read
                } else {
                    Action::Write
                };
                let targets = if d.label.is_empty() {
                    d.items.iter().map(ToString::to_string).collect()
                } else {
                    vec![d.label.clone()]
                };
                match self.approve(ctx, action, &d.items, targets, &command, entry) {
                    Ok(approval) => self.run_approved(ctx, &approval, argv, stdin, entry),
                    Err(why) => Response::error(1, format!("laplus: denied: {why}")),
                }
            }
        }
    }

    /// `op inject`, done here: only the approved references are ever resolved.
    fn inject(
        &self,
        ctx: &Ctx<'_>,
        args: &policy::InjectArgs,
        stdin: Option<&[u8]>,
        command: &str,
        entry: &mut AuditEntry,
    ) -> Response {
        let text = match &args.in_file {
            Some(f) => match self.host.read_file(&self.path(ctx, f)) {
                Ok(t) => t,
                Err(e) => return Response::error(1, format!("laplus: cannot read template: {e}")),
            },
            None => match String::from_utf8(stdin.unwrap_or_default().to_vec()) {
                Ok(t) => t,
                Err(_) => return Response::error(1, "laplus: template on stdin is not UTF-8"),
            },
        };
        let mode = match args.file_mode.as_deref().map(|m| u32::from_str_radix(m, 8)) {
            None => 0o600,
            Some(Ok(m)) if m <= 0o777 => m,
            Some(_) => return Response::error(1, "laplus: --file-mode must be octal, e.g. 0600"),
        };
        let references = refs::template_refs(&text);
        let keys = match keys_of(&references) {
            Ok(keys) => keys,
            Err(bad) => {
                return Response::error(
                    1,
                    format!("laplus: template has references laplus will not resolve: {bad:?}"),
                );
            }
        };
        entry.items = audit_items(&keys);
        // Without references `approve` asks nothing and approves nothing.
        let approval =
            match self.approve(ctx, Action::Read, &keys, references.clone(), command, entry) {
                Ok(a) => a,
                Err(why) => return Response::error(1, format!("laplus: denied: {why}")),
            };
        let values = match self.read_refs(ctx, &approval, &references) {
            Ok(v) => v,
            Err(e) => return Response::error(1, e),
        };
        let rendered = refs::render_template(&text, &values);
        let Some(out) = &args.out_file else {
            return Response {
                stdout: Secret::new(rendered.into_exposed().into_bytes()),
                ..Response::ok()
            };
        };
        let out = self.path(ctx, out);
        match self
            .host
            .write_file(&out, rendered.expose().as_bytes(), mode, args.force)
        {
            Ok(()) => Response::ok(),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Response::error(1, format!("laplus: {} exists (use --force)", out.display()))
            }
            Err(e) => Response::error(1, format!("laplus: cannot write {}: {e}", out.display())),
        }
    }

    /// Ask unless already granted. Reads are cached per (session, item); writes
    /// always ask and are never cached.
    fn approve(
        &self,
        ctx: &Ctx<'_>,
        action: Action,
        items: &[ItemKey],
        targets: Vec<String>,
        command: &str,
        entry: &mut AuditEntry,
    ) -> Result<Approval, String> {
        let _one_at_a_time = lock(&self.asking);
        let (targets, to_grant) = match action {
            Action::Write => (targets, vec![]),
            Action::Read => {
                let missing = self.missing(&ctx.session, items);
                if missing.is_empty() {
                    if !items.is_empty() {
                        entry.approved = Some(true);
                    }
                    return Ok(Approval::new(action, items));
                }
                let targets = if targets.len() == items.len() {
                    items
                        .iter()
                        .zip(targets)
                        .filter(|(k, _)| missing.contains(k))
                        .map(|(_, t)| t)
                        .collect()
                } else {
                    missing.iter().map(ToString::to_string).collect()
                };
                (targets, missing)
            }
        };
        let targets = targets
            .iter()
            .map(|t| flat(&self.shown(t, items)))
            .collect();
        let prompt = Prompt {
            action,
            targets,
            session: if ctx.session.is_remote() {
                format!("{} · {}", ctx.session.host, ctx.label)
            } else {
                self.host.describe(&ctx.session)
            },
            cwd: ctx.cwd.to_owned(),
            reason: one_line(ctx.reason),
            command: command.to_owned(),
            workspace: ctx
                .env
                .get("CMUX_WORKSPACE_ID")
                .cloned()
                .unwrap_or_default(),
            surface: ctx.env.get("CMUX_SURFACE_ID").cloned().unwrap_or_default(),
        };
        ctx.asked.set(true);
        let left = self.approval_budget - (self.host.now() - ctx.arrived);
        if left <= 0.0 {
            entry.approved = Some(false);
            return Err("no time left to ask the owner before the call times out".into());
        }
        let answer = self.host.ask(&prompt, Duration::from_secs_f64(left));
        entry.approved = Some(answer.ok);
        if !answer.ok {
            return Err(answer.why);
        }
        if !to_grant.is_empty() {
            let now = self.host.now();
            let mut grants = lock(&self.grants);
            let mine = grants.entry(ctx.session.clone()).or_default();
            for k in to_grant {
                mine.insert(k, now);
            }
        }
        Ok(Approval::new(action, items))
    }

    /// `target` as the owner sees it: `Vault › title › field` for an item named
    /// by ID whose metadata the host can find, else `V › ID › field`.
    fn shown(&self, target: &str, items: &[ItemKey]) -> String {
        let mut shown = display_target(target);
        for k in items {
            if policy::is_item_id(&k.item)
                && shown.contains(&k.item)
                && let Some(info) = self.host.item_info(&k.vault, &k.item)
            {
                let item = if k.vault.is_empty() && !info.vault.is_empty() {
                    format!("{} › {}", info.vault, info.title)
                } else {
                    info.title
                };
                shown = shown.replace(&k.item, &item);
                if policy::is_item_id(&k.vault) && !info.vault.is_empty() {
                    shown = shown.replace(&k.vault, &info.vault);
                }
            }
        }
        shown
    }

    /// `items` (deduplicated, in order) that `session` holds no live grant for.
    fn missing(&self, session: &Session, items: &[ItemKey]) -> Vec<ItemKey> {
        let now = self.host.now();
        let grants = lock(&self.grants);
        let held = grants.get(session);
        let mut out: Vec<ItemKey> = vec![];
        for k in items {
            let live = held.is_some_and(|h| {
                h.iter()
                    .any(|(g, t)| g.covers(k) && now - t < self.grant_ttl)
            });
            if !live && !out.contains(k) {
                out.push(k.clone());
            }
        }
        out
    }

    /// Run a command that reads no values (`Kind::Meta`).
    fn run_meta(&self, ctx: &Ctx<'_>, argv: &[String], stdin: Option<&[u8]>) -> OpOutput {
        self.run_op(ctx, argv, stdin)
    }

    /// Run an approved read or write, unless the caller has gone meanwhile:
    /// it would not see the result, and a retry would write twice.
    fn run_approved(
        &self,
        ctx: &Ctx<'_>,
        _approval: &Approval,
        argv: &[String],
        stdin: Option<&[u8]>,
        entry: &mut AuditEntry,
    ) -> Response {
        if !(ctx.waiting)() {
            entry.abandoned = Some(true);
            return Response::error(
                1,
                "laplus: approved, but the call had ended; not run (run it again)",
            );
        }
        self.run_op(ctx, argv, stdin).into()
    }

    fn run_op(&self, ctx: &Ctx<'_>, argv: &[String], stdin: Option<&[u8]>) -> OpOutput {
        *lock(&self.last_op) = self.host.now();
        // A remote caller's directory is a path on its host, not on the Mac.
        let cwd = if ctx.session.is_remote() {
            "/"
        } else {
            ctx.cwd
        };
        self.host.run_op(argv, cwd, stdin, ctx.env)
    }

    /// Resolve `references`, each of which `approval` must cover.
    fn read_refs(
        &self,
        ctx: &Ctx<'_>,
        approval: &Approval,
        references: &[String],
    ) -> Result<BTreeMap<String, Secret<String>>, String> {
        let mut values = BTreeMap::new();
        for r in references {
            // Runtime guard behind the type: never resolve what was not approved.
            if !refs::ref_item(r).is_some_and(|k| approval.covers_read(&k)) {
                return Err(format!("laplus: internal error: {r} was not approved"));
            }
            let out = self.run_op(
                ctx,
                &["read".into(), "--no-newline".into(), r.clone()],
                None,
            );
            if out.rc != 0 {
                return Err(format!(
                    "op read {r} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let value = String::from_utf8(out.stdout.into_exposed())
                .map_err(|_| format!("op read {r} returned a non-UTF-8 value"))?;
            values.insert(r.clone(), Secret::new(value));
        }
        Ok(values)
    }

    fn path(&self, ctx: &Ctx<'_>, file: &str) -> PathBuf {
        Path::new(ctx.cwd).join(file)
    }
}

impl From<OpOutput> for Response {
    fn from(o: OpOutput) -> Self {
        Self {
            rc: o.rc,
            stdout: o.stdout,
            stderr: o.stderr,
            ..Self::default()
        }
    }
}

/// Item keys of references, or the references that are not acceptable.
fn keys_of(references: &[String]) -> Result<Vec<ItemKey>, Vec<String>> {
    let keys: Vec<Option<ItemKey>> = references.iter().map(|r| refs::ref_item(r)).collect();
    if keys.iter().all(Option::is_some) {
        Ok(keys.into_iter().flatten().collect())
    } else {
        Err(references
            .iter()
            .zip(&keys)
            .filter(|(_, k)| k.is_none())
            .map(|(r, _)| r.clone())
            .collect())
    }
}

fn audit_items(keys: &[ItemKey]) -> Vec<[String; 2]> {
    keys.iter()
        .map(|k| [k.vault.clone(), k.item.clone()])
        .collect()
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Meta => "meta",
        Kind::Read => "read",
        Kind::Inject => "inject",
        Kind::Write => "write",
        Kind::Deny => "deny",
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests;
