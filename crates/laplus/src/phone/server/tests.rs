use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};

use super::*;

const ORIGIN: &str = "https://mac.example.ts.net:8789";
const RP: &str = "mac.example.ts.net";

fn dir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "lpl-phone-{}-{}",
        std::process::id(),
        super::super::hex(&super::super::random::<6>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn post(path: &str, body: Value, cookie: Option<&str>) -> Req {
    Req {
        method: "POST".into(),
        path: path.into(),
        cookie: cookie.map(str::to_owned),
        origin: Some(ORIGIN.into()),
        body: body.to_string().into_bytes(),
    }
}

fn get(path: &str, cookie: Option<&str>) -> Req {
    Req {
        method: "GET".into(),
        path: path.into(),
        cookie: cookie.map(str::to_owned),
        ..Req::default()
    }
}

fn body(r: &Resp) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
    json!({"type": kind, "challenge": challenge, "origin": ORIGIN})
        .to_string()
        .into_bytes()
}

/// Pair with a fresh code and register `key` as the phone's passkey; returns
/// the session cookie.
fn paired(s: &Service, key: &SigningKey) -> String {
    let code = s.new_pairing();
    let r = s.handle(&post("/api/pair", json!({"code": code}), None));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let set = r.set_cookie.unwrap();
    assert!(set.contains("HttpOnly") && set.contains("Secure") && set.contains("SameSite=Strict"));
    let cookie = set
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned();
    let state = body(&s.handle(&get("/api/state", Some(&cookie))));
    let challenge = state["register"]["challenge"].as_str().unwrap().to_owned();
    assert_eq!(state["register"]["rp_id"], RP);
    let spki = key.verifying_key().to_public_key_der().unwrap();
    let r = s.handle(&post(
        "/api/passkey",
        json!({"id": B64.encode(b"cred-1"), "public_key": B64.encode(spki.as_bytes()),
               "algorithm": -7,
               "client_data": B64.encode(client_data("webauthn.create", &challenge))}),
        Some(&cookie),
    ));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    cookie
}

/// What the phone sends to approve `view` with `key`.
fn approval(key: &SigningKey, view: &Value) -> Value {
    let client = client_data("webauthn.get", view["challenge"].as_str().unwrap());
    let mut data = Sha256::digest(RP.as_bytes()).to_vec();
    data.push(0x05);
    data.extend_from_slice(&0u32.to_be_bytes());
    let mut msg = data.clone();
    msg.extend_from_slice(&Sha256::digest(&client));
    let sig: Signature = key.sign(&msg);
    json!({"id": view["id"], "credential_id": B64.encode(b"cred-1"),
           "authenticator_data": B64.encode(&data), "client_data": B64.encode(&client),
           "signature": B64.encode(sig.to_der().as_bytes())})
}

fn request() -> Value {
    json!({"headline": "laplus: read", "targets": ["Prod › AWS › key"], "reason": "deploy",
           "details": ["Session: app · 1"], "brief": "laplus: read Prod › AWS › key"})
}

fn open(s: &Service, cookie: &str) -> Vec<Value> {
    body(&s.handle(&get("/api/state", Some(cookie))))["requests"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn a_paired_phone_approves_with_its_passkey() {
    let s = Service::open(ORIGIN, &dir().join("phone.json")).unwrap();
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let cookie = paired(&s, &key);
    let (id, rx) = s.open_request(&request()).unwrap();
    let views = open(&s, &cookie);
    assert_eq!(views.len(), 1);
    let v = &views[0];
    assert_eq!(
        (v["id"].as_str(), v["reason"].as_str()),
        (Some(id.as_str()), Some("deploy"))
    );
    assert_eq!(v["items"], json!(["Prod › AWS › key"]));

    let mut forged = approval(&SigningKey::from_slice(&[8; 32]).unwrap(), v);
    forged["id"] = v["id"].clone();
    let r = s.handle(&post("/api/approve", forged, Some(&cookie)));
    assert_eq!(r.status, 403, "another key's signature");
    let r = s.handle(&post("/api/approve", approval(&key, v), Some(&cookie)));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(rx.try_recv(), Ok(Verdict::Approved));
    assert!(open(&s, &cookie).is_empty());
    let r = s.handle(&post("/api/approve", approval(&key, v), Some(&cookie)));
    assert_eq!(
        r.status, 404,
        "an answered request cannot be approved again"
    );
}

#[test]
fn an_approval_is_bound_to_its_own_request() {
    let s = Service::open(ORIGIN, &dir().join("phone.json")).unwrap();
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let cookie = paired(&s, &key);
    let (_, rx1) = s.open_request(&request()).unwrap();
    let (_, rx2) = s.open_request(&request()).unwrap();
    let views = open(&s, &cookie);
    let mut swapped = approval(&key, &views[0]);
    swapped["id"] = views[1]["id"].clone();
    let r = s.handle(&post("/api/approve", swapped, Some(&cookie)));
    assert!(r.status == 403 && body(&r)["error"].as_str().unwrap().contains("challenge"));
    assert!(rx1.try_recv().is_err() && rx2.try_recv().is_err());
}

#[test]
fn declining_needs_the_cookie_only() {
    let s = Service::open(ORIGIN, &dir().join("phone.json")).unwrap();
    let cookie = paired(&s, &SigningKey::from_slice(&[7; 32]).unwrap());
    let (id, rx) = s.open_request(&request()).unwrap();
    let r = s.handle(&post(
        "/api/decline",
        json!({"id": id}),
        Some("not-the-cookie"),
    ));
    assert_eq!(r.status, 401);
    let r = s.handle(&post("/api/decline", json!({"id": id}), Some(&cookie)));
    assert_eq!(r.status, 200);
    assert_eq!(
        rx.try_recv(),
        Ok(Verdict::Declined("declined on the phone".into()))
    );
}

#[test]
fn strangers_see_and_do_nothing() {
    let s = Service::open(ORIGIN, &dir().join("phone.json")).unwrap();
    let cookie = paired(&s, &SigningKey::from_slice(&[7; 32]).unwrap());
    s.open_request(&request()).unwrap();
    let state = body(&s.handle(&get("/api/state", None)));
    assert_eq!(state["paired"], false);
    assert!(state.get("requests").is_none(), "{state}");
    let mut cross = post("/api/decline", json!({"id": "x"}), Some(&cookie));
    cross.origin = Some("https://evil.example".into());
    assert_eq!(s.handle(&cross).status, 403, "another origin");
    cross.origin = None;
    assert_eq!(s.handle(&cross).status, 403, "no origin");
    for path in [
        "/api/subscribe",
        "/api/test",
        "/api/passkey",
        "/api/approve",
    ] {
        assert_eq!(s.handle(&post(path, json!({}), None)).status, 401, "{path}");
    }
    assert_eq!(
        s.handle(&get("/", None)).status,
        200,
        "the page itself is public"
    );
    let ver = s.status()["version"].as_str().unwrap().to_owned();
    assert_eq!(ver.len(), 6);
    let page = String::from_utf8_lossy(&s.handle(&get("/", None)).body).into_owned();
    assert!(page.contains(&format!("v{ver}")), "{page}");
    let sw = String::from_utf8_lossy(&s.handle(&get("/sw.js", None)).body).into_owned();
    assert!(sw.contains(&format!("laplus-shell-{ver}")), "{sw}");
    assert_eq!(s.handle(&get("/icon.png", None)).status, 200);
}

#[test]
fn pairing_takes_the_code_once_and_registering_once() {
    let s = Service::open(ORIGIN, &dir().join("phone.json")).unwrap();
    let r = s.handle(&post("/api/pair", json!({"code": "ABCD-EFGH"}), None));
    assert_eq!(r.status, 403, "no code open");
    let code = s.new_pairing();
    assert_eq!(code.len(), 9);
    assert!(
        code.chars()
            .all(|c| c == '-' || CODE_ALPHABET.contains(&(c as u8)))
    );
    let r = s.handle(&post("/api/pair", json!({"code": "WRONG-COD"}), None));
    assert_eq!((r.status, r.set_cookie.is_none()), (403, true));
    let ok = s.handle(&post(
        "/api/pair",
        json!({"code": code.to_lowercase()}),
        None,
    ));
    assert_eq!(ok.status, 200);
    let again = s.handle(&post("/api/pair", json!({"code": code}), None));
    assert_eq!(again.status, 403, "one use");

    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let cookie = paired(&s, &key);
    let state = body(&s.handle(&get("/api/state", Some(&cookie))));
    assert!(
        state["register"].is_null(),
        "registered: no second passkey on this pairing"
    );
    let r = s.handle(&post("/api/passkey", json!({}), Some(&cookie)));
    assert_eq!(r.status, 403);
}

#[test]
fn without_a_paired_phone_asking_fails_at_once() {
    let s = Service::open(ORIGIN, &dir().join("phone.json")).unwrap();
    let e = s.open_request(&request()).unwrap_err();
    assert!(e.contains("laplus phone pair"), "{e}");
    let r = s.command(&json!({"op": "ask", "request": request()}), &|| false);
    assert_eq!(r["ok"], false);
}

#[test]
fn an_asker_that_leaves_withdraws_its_request() {
    let s = Service::open(ORIGIN, &dir().join("phone.json")).unwrap();
    let cookie = paired(&s, &SigningKey::from_slice(&[7; 32]).unwrap());
    let r = s.command(&json!({"op": "ask", "request": request()}), &|| true);
    assert_eq!(r["why"], "withdrawn");
    assert!(open(&s, &cookie).is_empty());
}

#[test]
fn phones_stay_paired_across_restarts_and_reset_forgets_them() {
    let file = dir().join("phone.json");
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let cookie = paired(&Service::open(ORIGIN, &file).unwrap(), &key);
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&file).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    let s = Service::open(ORIGIN, &file).unwrap();
    assert_eq!(
        body(&s.handle(&get("/api/state", Some(&cookie))))["paired"],
        true
    );
    assert_eq!(s.status()["phones"], 1);
    s.reset().unwrap();
    assert_eq!(
        body(&s.handle(&get("/api/state", Some(&cookie))))["paired"],
        false
    );
    assert!(s.open_request(&request()).is_err());
}

#[test]
fn the_service_needs_https() {
    let e = Service::open("http://mac:8789", &dir().join("phone.json")).unwrap_err();
    assert!(e.contains("https"), "{e}");
    assert_eq!(
        rp_id_of("https://mac.example.ts.net:8789"),
        "mac.example.ts.net"
    );
    assert_eq!(
        rp_id_of("https://mac.example.ts.net/"),
        "mac.example.ts.net"
    );
}
