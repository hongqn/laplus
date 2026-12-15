//! What the phone service keeps across restarts, in `~/.laplus/phone.json`
//! (0600): its VAPID key, the paired phones' passkeys (public keys only), push
//! subscriptions, and hashes of the phones' session cookies.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use base64::Engine;
use laplus_core::phone::Passkey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::B64;
use super::push::Subscription;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredPasskey {
    /// Credential ID, base64url.
    pub id: String,
    /// SubjectPublicKeyInfo DER, base64url.
    pub public_key: String,
    pub sign_count: u32,
    /// Seconds since the epoch.
    pub added: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Stored {
    /// VAPID private key, 32 bytes, base64url.
    pub vapid: String,
    /// The WebAuthn user handle for this Mac's owner, base64url.
    pub user_id: String,
    #[serde(default)]
    pub passkeys: Vec<StoredPasskey>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    /// SHA-256 (hex) of each paired phone's session cookie.
    #[serde(default)]
    pub sessions: Vec<String>,
}

#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    pub data: Stored,
}

impl Store {
    /// Load `path`, or start fresh (new VAPID key and user handle).
    pub fn open(path: &Path) -> Result<Self, String> {
        let data = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} is damaged: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let user: [u8; 16] = super::random();
                Stored {
                    vapid: B64.encode(super::push::new_secret()),
                    user_id: B64.encode(user),
                    ..Stored::default()
                }
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let store = Self {
            path: path.to_path_buf(),
            data,
        };
        store.save()?;
        Ok(store)
    }

    /// Write atomically, owner-only.
    pub fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.data).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        f.write_all(&bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string())
    }

    pub fn vapid(&self) -> Vec<u8> {
        B64.decode(&self.data.vapid).unwrap_or_default()
    }

    pub fn passkeys(&self) -> Vec<Passkey> {
        self.data
            .passkeys
            .iter()
            .filter_map(|p| {
                Some(Passkey {
                    id: B64.decode(&p.id).ok()?,
                    public_key: B64.decode(&p.public_key).ok()?,
                    sign_count: p.sign_count,
                })
            })
            .collect()
    }

    pub fn has_session(&self, cookie: &str) -> bool {
        !cookie.is_empty() && self.data.sessions.contains(&session_hash(cookie))
    }
}

pub fn session_hash(cookie: &str) -> String {
    super::hex(&Sha256::digest(cookie.as_bytes()))
}
