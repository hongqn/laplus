//! The phone service: HTTP for the Home Screen app, and a unix socket for
//! `laplus phone ask|pair|status|reset`.
//!
//! What a phone can do, and what it needs:
//! - read the page, its script and icons: nothing (they hold no secret);
//! - pair: the one-time code from `laplus phone pair` (5 tries, 10 minutes),
//!   which gives a session cookie and, for 10 minutes, a passkey challenge;
//! - see open requests (summaries, no values), subscribe to push, decline: the
//!   cookie;
//! - approve: the cookie and a passkey signature over that request's own
//!   challenge, made with Face ID on the phone ([`laplus_core::phone::verify`]).
//!
//! Every POST must come from the service's own origin.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use laplus_core::phone::{self, Assertion, Expect, PairOutcome, Pairing};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::store::{Store, StoredPasskey, session_hash};
use super::{B64, push};
use crate::config::Config;
use crate::macos;

pub const PAIRING_TTL: Duration = Duration::from_secs(600);
/// After pairing, how long the phone has to register its passkey.
const REGISTER_TTL: Duration = Duration::from_secs(600);
const MAX_BODY: usize = 64 * 1024;
const COOKIE: &str = "laplus_phone";
/// Letters a person reads and types without confusing them (no 0/O, 1/I/L, U).
const CODE_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";

const INDEX: &str = include_str!("../../web/index.html");
const APP: &str = include_str!("../../web/app.js");
const WORKER: &str = include_str!("../../web/sw.js");
const MANIFEST: &str = include_str!("../../web/manifest.webmanifest");
const ICON: &[u8] = include_bytes!("../../web/icon.png");

/// Short content hash of the embedded web assets, shown in the app footer and
/// used to version the service worker cache automatically.
fn asset_version() -> String {
    let mut h = Sha256::new();
    for part in [
        INDEX.as_bytes(),
        APP.as_bytes(),
        WORKER.as_bytes(),
        MANIFEST.as_bytes(),
        ICON,
    ] {
        h.update(part);
    }
    let digest = h.finalize();
    super::hex(&digest[..3])
}

/// The answer for a waiting `laplus phone ask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Approved,
    Declined(String),
}

#[derive(Debug)]
struct Open {
    id: String,
    challenge: [u8; 32],
    /// What the phone shows (no values).
    view: Value,
    reply: Sender<Verdict>,
}

#[derive(Debug)]
struct Inner {
    store: Store,
    pairing: Option<Pairing>,
    /// Session hash → (passkey challenge, until when it may register).
    registering: HashMap<String, ([u8; 32], f64)>,
    open: Vec<Open>,
}

#[derive(Debug)]
pub struct Service {
    origin: String,
    rp_id: String,
    inner: Mutex<Inner>,
    /// Endpoints the push service said are gone, to drop from the store.
    gone: Arc<Mutex<Vec<String>>>,
}

/// An HTTP request, as far as the service reads it.
#[derive(Debug, Default)]
pub struct Req {
    pub method: String,
    pub path: String,
    /// The `laplus_phone` cookie, if sent.
    pub cookie: Option<String>,
    /// The `Origin` header, if sent.
    pub origin: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub set_cookie: Option<String>,
}

impl Resp {
    fn json(status: u16, v: &Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: v.to_string().into_bytes(),
            set_cookie: None,
        }
    }
    fn error(status: u16, why: impl Into<String>) -> Self {
        Self::json(status, &json!({"error": why.into()}))
    }
    fn asset(content_type: &'static str, body: &[u8]) -> Self {
        Self {
            status: 200,
            content_type,
            body: body.to_vec(),
            set_cookie: None,
        }
    }
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `https://host[:port]` → `host`.
fn rp_id_of(origin: &str) -> String {
    let host = origin.split_once("://").map_or(origin, |(_, h)| h);
    let host = host.split('/').next().unwrap_or_default();
    host.rsplit_once(':')
        .map_or(host, |(h, port)| {
            if port.chars().all(|c| c.is_ascii_digit()) {
                h
            } else {
                host
            }
        })
        .to_owned()
}

impl Service {
    /// The service for pages at `origin`, keeping its state in `store`.
    pub fn open(origin: &str, store: &Path) -> Result<Self, String> {
        if !origin.starts_with("https://") {
            return Err(format!(
                "the phone URL must be https (passkeys need it), not {origin}"
            ));
        }
        Ok(Self {
            origin: origin.trim_end_matches('/').to_owned(),
            rp_id: rp_id_of(origin),
            inner: Mutex::new(Inner {
                store: Store::open(store)?,
                pairing: None,
                registering: HashMap::new(),
                open: Vec::new(),
            }),
            gone: Arc::default(),
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    fn expect<'a>(&'a self, challenge: &'a [u8]) -> Expect<'a> {
        Expect {
            challenge,
            origin: &self.origin,
            rp_id: &self.rp_id,
        }
    }

    /// A new pairing code ("ABCD-EFGH"), replacing any open one.
    pub fn new_pairing(&self) -> String {
        let bytes: [u8; 8] = super::random();
        let mut code: String = bytes
            .iter()
            .map(|b| CODE_ALPHABET[usize::from(*b) % CODE_ALPHABET.len()] as char)
            .collect();
        code.insert(4, '-');
        lock(&self.inner).pairing = Some(Pairing::new(&code, now(), PAIRING_TTL.as_secs_f64()));
        code
    }

    pub fn status(&self) -> Value {
        let mut inner = lock(&self.inner);
        self.drop_gone(&mut inner);
        json!({"ok": true, "url": self.origin,
               "version": asset_version(),
               "phones": inner.store.data.passkeys.len(),
               "push_subscriptions": inner.store.data.subscriptions.len(),
               "open_requests": inner.open.len()})
    }

    /// Forget every phone: passkeys, sessions, push subscriptions.
    pub fn reset(&self) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let data = &mut inner.store.data;
        data.passkeys.clear();
        data.sessions.clear();
        data.subscriptions.clear();
        inner.registering.clear();
        inner.store.save()
    }

    /// Open a request from the daemon's away JSON; the receiver gets the
    /// owner's answer. Fails at once when no phone is paired.
    pub fn open_request(&self, request: &Value) -> Result<(String, Receiver<Verdict>), String> {
        let mut inner = lock(&self.inner);
        self.drop_gone(&mut inner);
        if inner.store.data.passkeys.is_empty() {
            return Err("no phone is paired: run `laplus phone pair` at the Mac".into());
        }
        let id = B64.encode(super::random::<12>());
        let challenge: [u8; 32] = super::random();
        let text = |k: &str| request[k].as_str().unwrap_or_default().to_owned();
        let list = |k: &str| request[k].clone().as_array().cloned().unwrap_or_default();
        let view = json!({
            "id": id,
            "headline": text("headline"),
            "items": list("targets"),
            "reason": text("reason"),
            "details": list("details"),
            "brief": text("brief"),
            "challenge": B64.encode(challenge),
        });
        let (tx, rx) = mpsc::channel();
        inner.open.push(Open {
            id: id.clone(),
            challenge,
            view: view.clone(),
            reply: tx,
        });
        let subs = inner.store.data.subscriptions.clone();
        let vapid = inner.store.vapid();
        drop(inner);
        let items: Vec<String> = view["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let why = match view["reason"].as_str() {
            Some("") | None => "no reason given".to_owned(),
            Some(r) => format!("for “{r}”"),
        };
        let message = json!({
            "title": view["headline"],
            "body": format!("{}\n{why}", items.join(", ")),
            "tag": id,
            "url": format!("/?r={id}"),
        });
        self.push_all(subs, vapid, message);
        Ok((id, rx))
    }

    /// The asker went away (killed after its timeout): drop the request.
    pub fn withdraw(&self, id: &str) {
        lock(&self.inner).open.retain(|o| o.id != id);
    }

    /// Push `message` to every subscription, each from its own thread.
    fn push_all(&self, subs: Vec<push::Subscription>, vapid: Vec<u8>, message: Value) {
        for sub in subs {
            let (vapid, message, gone) = (vapid.clone(), message.clone(), Arc::clone(&self.gone));
            thread::spawn(move || match push::send(&sub, &vapid, &message) {
                push::Outcome::Sent => {}
                push::Outcome::Gone => lock(&gone).push(sub.endpoint),
                push::Outcome::Failed(e) => eprintln!("laplus phone: push failed: {e}"),
            });
        }
    }

    /// Drop the subscriptions the push service said are gone.
    fn drop_gone(&self, inner: &mut Inner) {
        let gone = std::mem::take(&mut *lock(&self.gone));
        if !gone.is_empty() {
            inner
                .store
                .data
                .subscriptions
                .retain(|s| !gone.contains(&s.endpoint));
            let _ = inner.store.save();
        }
    }

    /// Answer one HTTP request.
    pub fn handle(&self, req: &Req) -> Resp {
        if req.method == "GET" {
            return self.get(req);
        }
        if req.method != "POST" {
            return Resp::error(405, "GET or POST");
        }
        if req.origin.as_deref() != Some(self.origin.as_str()) {
            return Resp::error(403, "requests must come from the laplus page");
        }
        if req.body.len() > MAX_BODY {
            return Resp::error(413, "too large");
        }
        let Ok(body) = serde_json::from_slice::<Value>(&req.body) else {
            return Resp::error(400, "the body must be JSON");
        };
        if req.path == "/api/pair" {
            return self.pair(body["code"].as_str().unwrap_or_default());
        }
        let cookie = req.cookie.as_deref().unwrap_or_default();
        if !lock(&self.inner).store.has_session(cookie) {
            return Resp::error(401, "this phone is not paired");
        }
        match req.path.as_str() {
            "/api/passkey" => self.register(cookie, &body),
            "/api/subscribe" => self.subscribe(&body),
            "/api/approve" => self.approve(&body),
            "/api/decline" => self.answer(
                body["id"].as_str().unwrap_or_default(),
                Verdict::Declined("declined on the phone".into()),
            ),
            "/api/test" => self.test_push(),
            _ => Resp::error(404, "no such action"),
        }
    }

    fn get(&self, req: &Req) -> Resp {
        let ver = asset_version();
        match req.path.split('?').next().unwrap_or_default() {
            "/" | "/index.html" => {
                let html = INDEX.replace("__VER__", &ver);
                Resp::asset("text/html; charset=utf-8", html.as_bytes())
            }
            "/app.js" => Resp::asset("text/javascript; charset=utf-8", APP.as_bytes()),
            "/sw.js" => {
                let sw = WORKER.replace("__VER__", &ver);
                Resp::asset("text/javascript; charset=utf-8", sw.as_bytes())
            }
            "/manifest.webmanifest" => {
                Resp::asset("application/manifest+json", MANIFEST.as_bytes())
            }
            "/icon.png" | "/apple-touch-icon.png" => Resp::asset("image/png", ICON),
            "/api/state" => self.state(req.cookie.as_deref().unwrap_or_default()),
            _ => Resp::error(404, "not found"),
        }
    }

    fn state(&self, cookie: &str) -> Resp {
        let inner = lock(&self.inner);
        let push_key = push::public_key(&inner.store.vapid()).unwrap_or_default();
        if !inner.store.has_session(cookie) {
            return Resp::json(200, &json!({"paired": false, "push_key": push_key}));
        }
        let register = inner
            .registering
            .get(&session_hash(cookie))
            .filter(|(_, until)| now() < *until)
            .map(|(challenge, _)| {
                json!({"challenge": B64.encode(challenge), "rp_id": self.rp_id,
                       "user_id": inner.store.data.user_id})
            });
        let requests: Vec<&Value> = inner.open.iter().map(|o| &o.view).collect();
        let credentials: Vec<&str> = inner
            .store
            .data
            .passkeys
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        Resp::json(
            200,
            &json!({"paired": true, "push_key": push_key, "register": register,
                    "rp_id": self.rp_id, "credentials": credentials, "requests": requests}),
        )
    }

    fn pair(&self, code: &str) -> Resp {
        let mut inner = lock(&self.inner);
        let Some(pairing) = inner.pairing.as_mut() else {
            return Resp::error(
                403,
                "no pairing code is open: run `laplus phone pair` at the Mac",
            );
        };
        match pairing.attempt(code, now()) {
            PairOutcome::Wrong => Resp::error(403, "wrong code"),
            PairOutcome::Void => {
                inner.pairing = None;
                Resp::error(
                    403,
                    "the code is used up or expired: run `laplus phone pair` again",
                )
            }
            PairOutcome::Paired => {
                inner.pairing = None;
                let token = B64.encode(super::random::<32>());
                let hash = session_hash(&token);
                inner.store.data.sessions.push(hash.clone());
                let challenge: [u8; 32] = super::random();
                inner
                    .registering
                    .insert(hash, (challenge, now() + REGISTER_TTL.as_secs_f64()));
                if let Err(e) = inner.store.save() {
                    return Resp::error(500, e);
                }
                let mut r = Resp::json(200, &json!({"ok": true}));
                r.set_cookie = Some(format!(
                    "{COOKIE}={token}; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Strict"
                ));
                r
            }
        }
    }

    fn register(&self, cookie: &str, body: &Value) -> Resp {
        let mut inner = lock(&self.inner);
        let hash = session_hash(cookie);
        let Some((challenge, until)) = inner.registering.get(&hash).copied() else {
            return Resp::error(403, "pair again to register a passkey");
        };
        if now() >= until {
            inner.registering.remove(&hash);
            return Resp::error(403, "too late to register: pair again");
        }
        let b = |k: &str| B64.decode(body[k].as_str().unwrap_or_default().trim_end_matches('='));
        let (Ok(id), Ok(key), Ok(client)) = (b("id"), b("public_key"), b("client_data")) else {
            return Resp::error(400, "id, public_key and client_data must be base64url");
        };
        let algorithm = body["algorithm"].as_i64().unwrap_or_default();
        let passkey = match phone::register(&id, &key, algorithm, &client, &self.expect(&challenge))
        {
            Ok(p) => p,
            Err(e) => return Resp::error(403, e),
        };
        inner.registering.remove(&hash);
        inner.store.data.passkeys.push(StoredPasskey {
            id: B64.encode(&passkey.id),
            public_key: B64.encode(&passkey.public_key),
            sign_count: 0,
            added: now() as u64,
        });
        match inner.store.save() {
            Ok(()) => Resp::json(200, &json!({"ok": true})),
            Err(e) => Resp::error(500, e),
        }
    }

    fn subscribe(&self, body: &Value) -> Resp {
        let sub = match push::Subscription::parse(&body["subscription"]) {
            Ok(s) => s,
            Err(e) => return Resp::error(400, e),
        };
        let mut inner = lock(&self.inner);
        let subs = &mut inner.store.data.subscriptions;
        subs.retain(|s| s.endpoint != sub.endpoint);
        subs.push(sub);
        match inner.store.save() {
            Ok(()) => Resp::json(200, &json!({"ok": true})),
            Err(e) => Resp::error(500, e),
        }
    }

    fn approve(&self, body: &Value) -> Resp {
        let id = body["id"].as_str().unwrap_or_default();
        let b = |k: &str| B64.decode(body[k].as_str().unwrap_or_default().trim_end_matches('='));
        let parts = (
            b("credential_id"),
            b("authenticator_data"),
            b("client_data"),
            b("signature"),
        );
        let (Ok(credential_id), Ok(authenticator_data), Ok(client_data_json), Ok(signature)) =
            parts
        else {
            return Resp::error(400, "the passkey answer must be base64url");
        };
        let assertion = Assertion {
            credential_id,
            authenticator_data,
            client_data_json,
            signature,
        };
        let mut inner = lock(&self.inner);
        let Some(open) = inner.open.iter().position(|o| o.id == id) else {
            return Resp::error(404, "this request is no longer open");
        };
        let challenge = inner.open[open].challenge;
        let passkeys = inner.store.passkeys();
        let (index, count) = match phone::verify(&passkeys, &assertion, &self.expect(&challenge)) {
            Ok(v) => v,
            Err(e) => return Resp::error(403, e),
        };
        if let Some(p) = inner
            .store
            .data
            .passkeys
            .iter_mut()
            .find(|p| B64.decode(&p.id).ok() == Some(passkeys[index].id.clone()))
        {
            p.sign_count = count;
        }
        if let Err(e) = inner.store.save() {
            return Resp::error(500, e);
        }
        let open = inner.open.remove(open);
        let _ = open.reply.send(Verdict::Approved);
        Resp::json(200, &json!({"ok": true}))
    }

    fn answer(&self, id: &str, verdict: Verdict) -> Resp {
        let mut inner = lock(&self.inner);
        let Some(i) = inner.open.iter().position(|o| o.id == id) else {
            return Resp::error(404, "this request is no longer open");
        };
        let open = inner.open.remove(i);
        let _ = open.reply.send(verdict);
        Resp::json(200, &json!({"ok": true}))
    }

    fn test_push(&self) -> Resp {
        let inner = lock(&self.inner);
        let (subs, vapid) = (inner.store.data.subscriptions.clone(), inner.store.vapid());
        drop(inner);
        let message = json!({"title": "laplus", "body": "Notifications work.",
                             "tag": "test", "url": "/"});
        let n = subs.len();
        self.push_all(subs, vapid, message);
        Resp::json(200, &json!({"ok": true, "subscriptions": n}))
    }

    /// One command from the socket (see the module docs). `ask` blocks until
    /// answered, or until `gone` says the asker left.
    pub fn command(&self, msg: &Value, gone: &dyn Fn() -> bool) -> Value {
        match msg["op"].as_str().unwrap_or_default() {
            "pair" => json!({"ok": true, "code": self.new_pairing(), "url": self.origin}),
            "status" => self.status(),
            "reset" => match self.reset() {
                Ok(()) => json!({"ok": true, "forgot": "every paired phone"}),
                Err(e) => json!({"ok": false, "why": e}),
            },
            "ask" => {
                let (id, rx) = match self.open_request(&msg["request"]) {
                    Ok(v) => v,
                    Err(e) => return json!({"ok": false, "why": e}),
                };
                loop {
                    match rx.recv_timeout(Duration::from_millis(200)) {
                        Ok(Verdict::Approved) => return json!({"ok": true}),
                        Ok(Verdict::Declined(why)) => {
                            return json!({"ok": false, "declined": true, "why": why});
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            return json!({"ok": false, "why": "the request was dropped"});
                        }
                        Err(RecvTimeoutError::Timeout) if gone() => {
                            self.withdraw(&id);
                            return json!({"ok": false, "why": "withdrawn"});
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                }
            }
            other => json!({"ok": false, "why": format!("unknown op {other:?}")}),
        }
    }
}

/// The phone's address: `LAPLUS_PHONE_URL`, else this Mac's Tailscale name on
/// the default public port.
fn phone_origin(cfg: &Config) -> Result<String, String> {
    if let Some(url) = &cfg.phone_url {
        return Ok(url.clone());
    }
    for tailscale in [
        "tailscale",
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    ] {
        let Ok(out) = std::process::Command::new(tailscale)
            .args(["status", "--json"])
            .output()
        else {
            continue;
        };
        let status: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        if let Some(name) = status["Self"]["DNSName"].as_str().filter(|n| !n.is_empty()) {
            return Ok(format!(
                "https://{}:{}",
                name.trim_end_matches('.'),
                crate::config::PHONE_PUBLIC_PORT
            ));
        }
    }
    Err("no phone URL: set LAPLUS_PHONE_URL (https://…), or sign in to Tailscale".into())
}

/// Serve until the process ends.
pub fn serve(cfg: &Config) -> Result<(), String> {
    let origin = phone_origin(cfg)?;
    let service = Arc::new(Service::open(&origin, &cfg.phone_store())?);
    let http = tiny_http::Server::http(("127.0.0.1", cfg.phone_port))
        .map_err(|e| format!("cannot listen on 127.0.0.1:{}: {e}", cfg.phone_port))?;
    listen_socket(&service, &cfg.phone_socket())?;
    eprintln!(
        "laplus phone: {origin} (HTTP on 127.0.0.1:{}; put HTTPS in front: tailscale serve --bg \
         --https={} http://127.0.0.1:{})",
        cfg.phone_port,
        crate::config::PHONE_PUBLIC_PORT,
        cfg.phone_port
    );
    serve_http(&service, &http);
    Ok(())
}

/// Answer HTTP requests from `http`, forever.
pub fn serve_http(service: &Service, http: &tiny_http::Server) {
    for mut request in http.incoming_requests() {
        let header = |name: &'static str| {
            request
                .headers()
                .iter()
                .find(|h| h.field.equiv(name))
                .map(|h| h.value.as_str().to_owned())
        };
        let cookie = header("Cookie").and_then(|c| {
            c.split(';')
                .filter_map(|kv| kv.trim().split_once('='))
                .find(|(k, _)| *k == COOKIE)
                .map(|(_, v)| v.to_owned())
        });
        let origin = header("Origin");
        let mut body = Vec::new();
        let _ = request
            .as_reader()
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut body);
        let req = Req {
            method: request.method().as_str().to_owned(),
            path: request.url().to_owned(),
            cookie,
            origin,
            body,
        };
        let resp = service.handle(&req);
        let mut out = tiny_http::Response::from_data(resp.body).with_status_code(resp.status);
        let mut headers = vec![
            ("Content-Type", resp.content_type.to_owned()),
            ("Cache-Control", "no-store".to_owned()),
            ("X-Content-Type-Options", "nosniff".to_owned()),
            ("Referrer-Policy", "no-referrer".to_owned()),
            (
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
                    .to_owned(),
            ),
        ];
        if let Some(c) = resp.set_cookie {
            headers.push(("Set-Cookie", c));
        }
        for (k, v) in headers {
            if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
                out.add_header(h);
            }
        }
        let _ = request.respond(out);
    }
}

/// Accept `laplus phone` commands on `path` (0600, in a 0700 directory).
pub fn listen_socket(service: &Arc<Service>, path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    let service = Arc::clone(service);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let service = Arc::clone(&service);
            thread::spawn(move || serve_command(&service, &stream));
        }
    });
    Ok(())
}

fn serve_command(service: &Service, stream: &UnixStream) {
    let mut line = String::new();
    if BufReader::new(stream)
        .take(1 << 20)
        .read_line(&mut line)
        .is_err()
    {
        return;
    }
    let msg: Value = serde_json::from_str(&line).unwrap_or_default();
    let reply = service.command(&msg, &|| macos::peer_closed(stream));
    let _ = (&*stream).write_all(format!("{reply}\n").as_bytes());
}

#[cfg(test)]
mod tests;
