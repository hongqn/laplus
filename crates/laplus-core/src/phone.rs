//! Decisions of the phone approver (`laplus phone`): whether a passkey
//! approval is genuine, and whether a pairing code may pair a phone. No IO:
//! the phone service passes in what it received, the time and the
//! challenges it made.
//!
//! An approval on the phone is a WebAuthn assertion (Face ID / Touch ID on
//! the phone, a passkey registered while pairing) over a challenge made for
//! that one request: a stolen cookie, or an unlocked phone in someone else's
//! hand, cannot approve.

use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// COSE algorithm ES256 (ECDSA P-256 with SHA-256), the only one accepted.
pub const ES256: i64 = -7;
/// Authenticator data flags: the user was present (UP), and verified with
/// biometrics or the device passcode (UV).
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;

/// A passkey registered while pairing a phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    /// The credential ID the phone gave.
    pub id: Vec<u8>,
    /// The public key, SubjectPublicKeyInfo DER (`getPublicKey()`).
    pub public_key: Vec<u8>,
    /// The last signature counter seen (0 for passkeys that keep none).
    pub sign_count: u32,
}

/// What a WebAuthn response must match: the challenge made for it, and the
/// page it came from.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    pub challenge: &'a [u8],
    /// The page's origin, e.g. `https://mac.example.ts.net`.
    pub origin: &'a str,
    /// The relying party ID: the origin's host name.
    pub rp_id: &'a str,
}

/// A `navigator.credentials.get()` response, decoded from base64url.
#[derive(Debug, Clone, Default)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    /// ASN.1 DER ECDSA signature.
    pub signature: Vec<u8>,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

/// The client data says this ceremony (`webauthn.create` / `webauthn.get`),
/// for this challenge, on this page.
fn check_client_data(json: &[u8], kind: &str, expect: &Expect<'_>) -> Result<(), String> {
    let data: ClientData =
        serde_json::from_slice(json).map_err(|_| "client data is not WebAuthn JSON")?;
    if data.kind != kind {
        return Err(format!("client data is {:?}, not {kind:?}", data.kind));
    }
    if B64
        .decode(data.challenge.trim_end_matches('='))
        .ok()
        .as_deref()
        != Some(expect.challenge)
    {
        return Err("the challenge is not the one made for this request".into());
    }
    if data.origin != expect.origin || data.cross_origin {
        return Err(format!(
            "signed on {:?}, not {:?}",
            data.origin, expect.origin
        ));
    }
    Ok(())
}

/// Check a passkey registration: the phone's `navigator.credentials.create()`
/// answered the pairing challenge on this page, with an ES256 key. There is
/// no attestation to check ("none"): the pairing code is what vouches for the
/// phone. Returns the passkey to store.
pub fn register(
    id: &[u8],
    public_key: &[u8],
    algorithm: i64,
    client_data_json: &[u8],
    expect: &Expect<'_>,
) -> Result<Passkey, String> {
    check_client_data(client_data_json, "webauthn.create", expect)?;
    if algorithm != ES256 {
        return Err(format!("passkey algorithm {algorithm} is not ES256 (-7)"));
    }
    VerifyingKey::from_public_key_der(public_key).map_err(|_| "not a P-256 public key")?;
    if id.is_empty() || id.len() > 1023 {
        return Err("bad credential ID".into());
    }
    Ok(Passkey {
        id: id.to_vec(),
        public_key: public_key.to_vec(),
        sign_count: 0,
    })
}

/// Check an approval: `assertion` is a signature by one of `passkeys`, with
/// the owner verified on the phone, over the challenge made for this request
/// on this page. Returns which passkey signed and its new counter.
pub fn verify(
    passkeys: &[Passkey],
    assertion: &Assertion,
    expect: &Expect<'_>,
) -> Result<(usize, u32), String> {
    let index = passkeys
        .iter()
        .position(|p| p.id == assertion.credential_id)
        .ok_or("not a passkey of a paired phone")?;
    let key = &passkeys[index];
    check_client_data(&assertion.client_data_json, "webauthn.get", expect)?;
    let data = &assertion.authenticator_data;
    if data.len() < 37 {
        return Err("authenticator data too short".into());
    }
    if data[..32] != Sha256::digest(expect.rp_id.as_bytes())[..] {
        return Err(format!("not signed for {}", expect.rp_id));
    }
    let flags = data[32];
    if flags & USER_PRESENT == 0 || flags & USER_VERIFIED == 0 {
        return Err("the phone did not verify its owner (Face ID or passcode)".into());
    }
    let count = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    // A counter that does not grow means a copied key; 0 means none is kept.
    if count != 0 && count <= key.sign_count {
        return Err("the passkey's counter went back: a copied key?".into());
    }
    let verifying =
        VerifyingKey::from_public_key_der(&key.public_key).map_err(|_| "stored key is bad")?;
    let signature = Signature::from_der(&assertion.signature).map_err(|_| "bad signature")?;
    let mut signed = data.clone();
    signed.extend_from_slice(&Sha256::digest(&assertion.client_data_json));
    verifying
        .verify(&signed, &signature)
        .map_err(|_| "the signature does not match the passkey")?;
    Ok((index, count))
}

/// How many wrong codes a pairing survives.
pub const PAIRING_TRIES: u8 = 5;

/// A one-time pairing code made by `laplus phone pair` at the Mac.
#[derive(Debug, Clone, PartialEq)]
pub struct Pairing {
    code: String,
    /// `Host::now`-style seconds after which the code is void.
    expires: f64,
    tries_left: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairOutcome {
    /// The code matches: pair, and forget the code.
    Paired,
    /// Wrong code; it may be tried again.
    Wrong,
    /// No more tries, or too late: the code is void.
    Void,
}

impl Pairing {
    pub fn new(code: &str, now: f64, ttl_secs: f64) -> Self {
        Self {
            code: normalize(code),
            expires: now + ttl_secs,
            tries_left: PAIRING_TRIES,
        }
    }

    /// Try `given` at `now`. Case, spaces and dashes do not matter.
    pub fn attempt(&mut self, given: &str, now: f64) -> PairOutcome {
        if now >= self.expires || self.tries_left == 0 {
            return PairOutcome::Void;
        }
        if same(normalize(given).as_bytes(), self.code.as_bytes()) {
            self.tries_left = 0;
            return PairOutcome::Paired;
        }
        self.tries_left -= 1;
        if self.tries_left == 0 {
            PairOutcome::Void
        } else {
            PairOutcome::Wrong
        }
    }
}

fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect()
}

/// Equal, in time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests;
