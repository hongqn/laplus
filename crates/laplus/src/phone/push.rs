//! Web Push to the phone's Home Screen app, so a request reaches it while
//! the app is closed. Messages are encrypted for the subscribing browser
//! (RFC 8291, aes128gcm) and signed with this service's VAPID key (RFC 8292):
//! the push service (Apple's, for an iPhone) carries them without being able
//! to read them. They hold the request's one-line summary, never a value.
//!
//! The POST goes through `/usr/bin/curl`, so laplus carries no TLS client.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use hkdf::Hkdf;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;

use super::B64;

const RECORD_SIZE: u32 = 4096;
const CURL_TIMEOUT: Duration = Duration::from_secs(15);

/// A browser's push subscription (`PushSubscription.toJSON()`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Subscription {
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
}

impl Subscription {
    /// From `PushSubscription.toJSON()`, checked.
    pub fn parse(sub: &serde_json::Value) -> Result<Self, String> {
        let text = |ptr: &str| {
            sub.pointer(ptr)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .trim_end_matches('=')
                .to_owned()
        };
        let s = Self {
            endpoint: text("/endpoint"),
            p256dh: text("/keys/p256dh"),
            auth: text("/keys/auth"),
        };
        let host = s
            .endpoint
            .strip_prefix("https://")
            .and_then(|r| r.split('/').next())
            .unwrap_or_default();
        let unsafe_char = |c: char| c.is_whitespace() || c.is_control() || c == '"' || c == '\\';
        if host.is_empty() || s.endpoint.chars().any(unsafe_char) {
            return Err("the endpoint must be an https URL".into());
        }
        let p256dh = B64.decode(&s.p256dh).map_err(|_| "bad p256dh")?;
        PublicKey::from_sec1_bytes(&p256dh).map_err(|_| "bad p256dh")?;
        if B64.decode(&s.auth).map(|a| a.len()) != Ok(16) {
            return Err("bad auth".into());
        }
        Ok(s)
    }

    /// `https://host` of the endpoint: the VAPID audience.
    fn origin(&self) -> String {
        let rest = self.endpoint.trim_start_matches("https://");
        format!("https://{}", rest.split('/').next().unwrap_or_default())
    }
}

/// What came back from one push.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Sent,
    /// The push service no longer knows the subscription (404/410): drop it.
    Gone,
    Failed(String),
}

/// Send `message` ({title, body, tag, url}) to `sub`, signed with `vapid`
/// (a 32-byte P-256 secret).
pub fn send(sub: &Subscription, vapid: &[u8], message: &serde_json::Value) -> Outcome {
    match try_send(sub, vapid, message) {
        Ok((200..=299, _)) => Outcome::Sent,
        Ok((404 | 410, _)) => Outcome::Gone,
        Ok((status, detail)) if detail.is_empty() => {
            Outcome::Failed(format!("push service answered {status}"))
        }
        Ok((status, detail)) => {
            Outcome::Failed(format!("push service answered {status}: {detail}"))
        }
        Err(e) => Outcome::Failed(e),
    }
}

fn try_send(
    sub: &Subscription,
    vapid: &[u8],
    message: &serde_json::Value,
) -> Result<(u16, String), String> {
    let p256dh = B64.decode(&sub.p256dh).map_err(|e| e.to_string())?;
    let auth = B64.decode(&sub.auth).map_err(|e| e.to_string())?;
    let salt: [u8; 16] = super::random();
    let body = encrypt(
        message.to_string().as_bytes(),
        &p256dh,
        &auth,
        &new_secret(),
        &salt,
    )?;
    let authorization = vapid_header(vapid, &sub.origin(), now_secs())?;
    // The endpoint and headers go in a private config file, the body on stdin.
    let config = format!(
        "url = \"{}\"\nrequest = \"POST\"\nheader = \"TTL: 86400\"\nheader = \"Urgency: high\"\n\
         header = \"Content-Encoding: aes128gcm\"\n\
         header = \"Content-Type: application/octet-stream\"\nheader = \"Authorization: {}\"\n\
         data-binary = \"@-\"\nsilent\nshow-error\nmax-time = {}\n\
         write-out = \"\\n%{{http_code}}\"\n",
        sub.endpoint,
        authorization,
        CURL_TIMEOUT.as_secs()
    );
    let file = super::private_temp("push", config.as_bytes())?;
    let child = Command::new("/usr/bin/curl")
        .arg("--config")
        .arg(&file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let out = child.and_then(|mut c| {
        if let Some(mut stdin) = c.stdin.take() {
            stdin.write_all(&body)?;
        }
        c.wait_with_output()
    });
    let _ = std::fs::remove_file(&file);
    let out = out.map_err(|e| format!("cannot run curl: {e}"))?;
    match parse_curl_response(&out.stdout) {
        Some((c, detail)) if c != 0 => Ok((c, detail)),
        _ => Err(format!(
            "push service unreachable: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
    }
}

/// Parse curl's stdout from `write-out = "\n%{http_code}"`: status code plus a
/// short single-line error detail from the response body (if any).
fn parse_curl_response(stdout: &[u8]) -> Option<(u16, String)> {
    let text = String::from_utf8_lossy(stdout);
    let (body, code) = text.rsplit_once('\n')?;
    let status = code.trim().parse::<u16>().ok()?;
    let detail: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect();
    Some((status, detail))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A fresh P-256 secret key: 32 bytes.
pub fn new_secret() -> Vec<u8> {
    loop {
        let bytes: [u8; 32] = super::random();
        if SecretKey::from_slice(&bytes).is_ok() {
            return bytes.to_vec();
        }
    }
}

/// The VAPID public key a browser subscribes with (base64url, uncompressed).
pub fn public_key(vapid: &[u8]) -> Result<String, String> {
    let key = SigningKey::from_slice(vapid).map_err(|_| "bad VAPID key")?;
    Ok(B64.encode(key.verifying_key().to_encoded_point(false).as_bytes()))
}

/// `vapid t=<JWT>, k=<public key>` for the push service at `audience`.
pub fn vapid_header(vapid: &[u8], audience: &str, now: u64) -> Result<String, String> {
    let key = SigningKey::from_slice(vapid).map_err(|_| "bad VAPID key")?;
    let header = B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = B64.encode(
        json!({"aud": audience, "exp": now + 12 * 3600, "sub": "https://github.com/hongqn/laplus"})
            .to_string(),
    );
    let signed = format!("{header}.{claims}");
    let signature: Signature = key.sign(signed.as_bytes());
    Ok(format!(
        "vapid t={signed}.{}, k={}",
        B64.encode(signature.to_bytes()),
        public_key(vapid)?
    ))
}

/// RFC 8291 aes128gcm: one record holding `plaintext`, for the browser key
/// `ua_public` (uncompressed point) and `auth`, from the one-off key
/// `as_secret` and `salt`.
pub fn encrypt(
    plaintext: &[u8],
    ua_public: &[u8],
    auth: &[u8],
    as_secret: &[u8],
    salt: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if plaintext.len() + 1 + 16 > RECORD_SIZE as usize - 86 {
        return Err("push message too long".into());
    }
    let ua = PublicKey::from_sec1_bytes(ua_public).map_err(|_| "bad browser key")?;
    let as_key = SecretKey::from_slice(as_secret).map_err(|_| "bad server key")?;
    let as_public = as_key.public_key().to_encoded_point(false);
    let shared = p256::ecdh::diffie_hellman(as_key.to_nonzero_scalar(), ua.as_affine());

    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(ua_public);
    key_info.extend_from_slice(as_public.as_bytes());
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes())
        .expand(&key_info, &mut ikm)
        .map_err(|e| e.to_string())?;
    let content = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    let mut nonce = [0u8; 12];
    content
        .expand(b"Content-Encoding: aes128gcm\0", &mut cek)
        .and_then(|()| content.expand(b"Content-Encoding: nonce\0", &mut nonce))
        .map_err(|e| e.to_string())?;

    let mut record = plaintext.to_vec();
    record.push(2); // last record, no padding
    let sealed = Aes128Gcm::new_from_slice(&cek)
        .map_err(|e| e.to_string())?
        .encrypt(&Nonce::from(nonce), record.as_ref())
        .map_err(|e| e.to_string())?;

    let mut out = salt.to_vec();
    out.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    out.push(u8::try_from(as_public.as_bytes().len()).map_err(|e| e.to_string())?);
    out.extend_from_slice(as_public.as_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_matches_rfc_8291() {
        let b64 = |s: &str| B64.decode(s.replace(' ', "")).unwrap();
        // RFC 8291, section 5 and appendix A.
        let ua_public = b64(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        );
        let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt(
            b"When I grow up, I want to be a watermelon",
            &ua_public,
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            &b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"),
            &salt,
        )
        .unwrap();
        let expected = b64(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml\
             mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT\
             pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
        );
        assert_eq!(body, expected);
    }

    #[test]
    fn subscriptions_must_be_https_with_valid_keys() {
        let ua = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
        let sub = |endpoint: &str, p256dh: &str, auth: &str| {
            Subscription::parse(&json!({"endpoint": endpoint,
                                        "keys": {"p256dh": p256dh, "auth": auth}}))
        };
        let ok = sub(
            "https://web.push.apple.com/abc",
            ua,
            "BTBZMqHH6r4Tts7J_aSIgg",
        )
        .unwrap();
        assert_eq!(ok.origin(), "https://web.push.apple.com");
        for (e, k, a) in [
            (
                "http://web.push.apple.com/abc",
                ua,
                "BTBZMqHH6r4Tts7J_aSIgg",
            ),
            ("https:///abc", ua, "BTBZMqHH6r4Tts7J_aSIgg"),
            (
                "https://a.com/x\"\nurl = \"file:///etc/passwd",
                ua,
                "BTBZMqHH6r4Tts7J_aSIgg",
            ),
            (
                "https://a.com/x\"output=\"/tmp/x",
                ua,
                "BTBZMqHH6r4Tts7J_aSIgg",
            ),
            ("https://a.com/x\\", ua, "BTBZMqHH6r4Tts7J_aSIgg"),
            ("https://a.com/x", "AAAA", "BTBZMqHH6r4Tts7J_aSIgg"),
            ("https://a.com/x", ua, "AAAA"),
        ] {
            assert!(sub(e, k, a).is_err(), "{e} {k} {a}");
        }
    }

    #[test]
    fn vapid_header_is_a_signed_jwt_for_the_audience() {
        let key = [7u8; 32];
        let h = vapid_header(&key, "https://web.push.apple.com", 1000).unwrap();
        let (t, k) = h
            .strip_prefix("vapid t=")
            .and_then(|r| r.split_once(", k="))
            .unwrap();
        assert_eq!(k, public_key(&key).unwrap());
        let claims = t.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&B64.decode(claims).unwrap()).unwrap();
        assert_eq!(claims["aud"], "https://web.push.apple.com");
        assert_eq!(claims["exp"], 1000 + 12 * 3600);
        // Apple's web.push.apple.com rejects `@localhost` subjects with 403 BadJwtToken.
        let sub = claims["sub"].as_str().unwrap_or_default();
        assert!(
            (sub.starts_with("https://") || sub.starts_with("mailto:"))
                && !sub.contains("localhost")
                && sub.contains('.'),
            "VAPID sub must name a real domain, got {sub:?}"
        );
    }

    #[test]
    fn parses_curl_status_and_error_detail() {
        assert_eq!(parse_curl_response(b"\n201"), Some((201, String::new())));
        assert_eq!(
            parse_curl_response(b"{\"reason\":\"BadJwtToken\"}\n403"),
            Some((403, "{\"reason\":\"BadJwtToken\"}".into()))
        );
        assert_eq!(parse_curl_response(b"garbage"), None);
    }
}
