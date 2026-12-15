use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer;
use p256::pkcs8::EncodePublicKey;

use super::*;

const ORIGIN: &str = "https://mac.example.ts.net";
const RP: &str = "mac.example.ts.net";
const CHALLENGE: &[u8] = b"challenge-for-request-1";

fn expect() -> Expect<'static> {
    Expect {
        challenge: CHALLENGE,
        origin: ORIGIN,
        rp_id: RP,
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn spki(k: &SigningKey) -> Vec<u8> {
    k.verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    serde_json::json!({"type": kind, "challenge": B64.encode(challenge), "origin": origin,
                       "crossOrigin": false})
    .to_string()
    .into_bytes()
}

fn passkey(k: &SigningKey) -> Passkey {
    register(
        b"cred-1",
        &spki(k),
        ES256,
        &client_data("webauthn.create", CHALLENGE, ORIGIN),
        &expect(),
    )
    .unwrap()
}

/// An assertion as a phone makes one, with these parts.
fn signed(k: &SigningKey, rp: &str, flags: u8, count: u32, client: Vec<u8>) -> Assertion {
    let mut data = Sha256::digest(rp.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&count.to_be_bytes());
    let mut msg = data.clone();
    msg.extend_from_slice(&Sha256::digest(&client));
    let sig: Signature = k.sign(&msg);
    Assertion {
        credential_id: b"cred-1".to_vec(),
        authenticator_data: data,
        client_data_json: client,
        signature: sig.to_der().as_bytes().to_vec(),
    }
}

fn good(k: &SigningKey) -> Assertion {
    signed(
        k,
        RP,
        0x05,
        0,
        client_data("webauthn.get", CHALLENGE, ORIGIN),
    )
}

#[test]
fn a_verified_signature_over_the_requests_challenge_approves() {
    let k = key(7);
    assert_eq!(verify(&[passkey(&k)], &good(&k), &expect()), Ok((0, 0)));
}

#[test]
fn the_right_passkey_is_found_among_several() {
    let (a, b) = (key(7), key(8));
    let mut other = passkey(&a);
    other.id = b"cred-0".to_vec();
    assert_eq!(
        verify(&[other, passkey(&b)], &good(&b), &expect()),
        Ok((1, 0))
    );
}

#[test]
fn anything_off_is_refused() {
    let k = key(7);
    let keys = [passkey(&k)];
    let refused = |a: Assertion, why: &str| {
        let r = verify(&keys, &a, &expect());
        assert!(r.as_ref().is_err_and(|e| e.contains(why)), "{why}: {r:?}");
    };
    let get = |c: &[u8], o: &str| client_data("webauthn.get", c, o);
    refused(
        signed(&k, RP, 0x05, 0, get(b"other request", ORIGIN)),
        "challenge",
    );
    refused(
        signed(&k, RP, 0x05, 0, get(CHALLENGE, "https://evil.example")),
        "signed on",
    );
    refused(
        signed(
            &k,
            RP,
            0x05,
            0,
            client_data("webauthn.create", CHALLENGE, ORIGIN),
        ),
        "not \"webauthn.get\"",
    );
    refused(
        signed(&k, "evil.example", 0x05, 0, get(CHALLENGE, ORIGIN)),
        "not signed for",
    );
    refused(
        signed(&k, RP, 0x01, 0, get(CHALLENGE, ORIGIN)),
        "did not verify",
    );
    refused(
        signed(&k, RP, 0x04, 0, get(CHALLENGE, ORIGIN)),
        "did not verify",
    );
    refused(
        signed(&key(9), RP, 0x05, 0, get(CHALLENGE, ORIGIN)),
        "does not match",
    );
    let mut a = good(&k);
    a.credential_id = b"cred-x".to_vec();
    refused(a, "not a passkey");
    let mut a = good(&k);
    a.authenticator_data.truncate(36);
    refused(a, "too short");
    let mut a = good(&k);
    a.signature = vec![1, 2, 3];
    refused(a, "bad signature");
    let mut a = good(&k);
    a.client_data_json = b"{".to_vec();
    refused(a, "not WebAuthn JSON");
    let mut cross: serde_json::Value = serde_json::from_slice(&get(CHALLENGE, ORIGIN)).unwrap();
    cross["crossOrigin"] = true.into();
    refused(
        signed(&k, RP, 0x05, 0, cross.to_string().into_bytes()),
        "signed on",
    );
}

#[test]
fn a_counter_must_grow_once_kept() {
    let k = key(7);
    let mut p = passkey(&k);
    let get = || client_data("webauthn.get", CHALLENGE, ORIGIN);
    assert_eq!(
        verify(&[p.clone()], &signed(&k, RP, 0x05, 3, get()), &expect()),
        Ok((0, 3))
    );
    p.sign_count = 3;
    for stale in [3, 2] {
        let r = verify(&[p.clone()], &signed(&k, RP, 0x05, stale, get()), &expect());
        assert!(r.is_err_and(|e| e.contains("counter")), "{stale}");
    }
    assert_eq!(
        verify(&[p.clone()], &signed(&k, RP, 0x05, 4, get()), &expect()),
        Ok((0, 4))
    );
    assert_eq!(
        verify(&[p], &signed(&k, RP, 0x05, 0, get()), &expect()),
        Ok((0, 0)),
        "0: the passkey keeps no counter"
    );
}

#[test]
fn registration_needs_the_pairing_challenge_and_an_es256_key() {
    let k = key(7);
    let create = |c: &[u8], o: &str| client_data("webauthn.create", c, o);
    let ok = register(
        b"id",
        &spki(&k),
        ES256,
        &create(CHALLENGE, ORIGIN),
        &expect(),
    );
    assert_eq!(ok.map(|p| (p.id, p.sign_count)), Ok((b"id".to_vec(), 0)));
    let refused = |r: Result<Passkey, String>, why: &str| {
        assert!(r.as_ref().is_err_and(|e| e.contains(why)), "{why}: {r:?}");
    };
    refused(
        register(b"id", &spki(&k), ES256, &create(b"x", ORIGIN), &expect()),
        "challenge",
    );
    refused(
        register(
            b"id",
            &spki(&k),
            ES256,
            &create(CHALLENGE, "https://e.x"),
            &expect(),
        ),
        "signed on",
    );
    refused(
        register(
            b"id",
            &spki(&k),
            ES256,
            &client_data("webauthn.get", CHALLENGE, ORIGIN),
            &expect(),
        ),
        "not \"webauthn.create\"",
    );
    refused(
        register(
            b"id",
            &spki(&k),
            -257,
            &create(CHALLENGE, ORIGIN),
            &expect(),
        ),
        "ES256",
    );
    refused(
        register(b"id", b"junk", ES256, &create(CHALLENGE, ORIGIN), &expect()),
        "P-256",
    );
    refused(
        register(b"", &spki(&k), ES256, &create(CHALLENGE, ORIGIN), &expect()),
        "credential ID",
    );
    let long = vec![1u8; 1024];
    refused(
        register(
            &long,
            &spki(&k),
            ES256,
            &create(CHALLENGE, ORIGIN),
            &expect(),
        ),
        "credential ID",
    );
    assert!(
        register(
            &long[..1023],
            &spki(&k),
            ES256,
            &create(CHALLENGE, ORIGIN),
            &expect()
        )
        .is_ok()
    );
}

#[test]
fn a_pairing_code_pairs_once_in_time_with_few_tries() {
    let mut p = Pairing::new("ABCD-2345", 100.0, 600.0);
    assert_eq!(p.attempt("abcd 2345", 699.9), PairOutcome::Paired);
    assert_eq!(
        p.attempt("ABCD2345", 700.0 - 1.0),
        PairOutcome::Void,
        "one use"
    );

    let mut p = Pairing::new("ABCD2345", 100.0, 600.0);
    assert_eq!(p.attempt("ABCD2345", 700.0), PairOutcome::Void, "expired");

    let mut p = Pairing::new("ABCD2345", 100.0, 600.0);
    for _ in 1..PAIRING_TRIES {
        assert_eq!(p.attempt("WRONG000", 101.0), PairOutcome::Wrong);
    }
    assert_eq!(
        p.attempt("WRONG000", 101.0),
        PairOutcome::Void,
        "last try used"
    );
    assert_eq!(p.attempt("ABCD2345", 101.0), PairOutcome::Void);
    assert_eq!(p.attempt("ABCD234", 101.0), PairOutcome::Void);

    let mut p = Pairing::new("ABCD2345", 100.0, 600.0);
    assert_eq!(
        p.attempt("ABCD234", 101.0),
        PairOutcome::Wrong,
        "a prefix is wrong"
    );
    assert_eq!(p.attempt("ABCD23456", 101.0), PairOutcome::Wrong);
    assert_eq!(p.attempt("ABCD2346", 101.0), PairOutcome::Wrong);
}

#[test]
fn es256_is_cose_minus_seven() {
    let k = key(7);
    let create = client_data("webauthn.create", CHALLENGE, ORIGIN);
    assert!(register(b"id", &spki(&k), -7, &create, &expect()).is_ok());
    assert!(register(b"id", &spki(&k), 7, &create, &expect()).is_err());
}

/// Two differences whose bits cancel out ('A'^'B' twice) are still wrong.
#[test]
fn a_code_with_cancelling_differences_is_wrong() {
    let mut p = Pairing::new("AACD2345", 100.0, 600.0);
    assert_eq!(p.attempt("BBCD2345", 101.0), PairOutcome::Wrong);
}
