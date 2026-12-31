//! The protocol between the `op` shim and the daemon: one JSON object per line
//! each way over a unix socket. Byte strings are base64.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::secret::Secret;

/// What the shim asks the daemon to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// The caller's working directory.
    pub cwd: String,
    /// `LAPLUS_REASON` of the caller, shown in the prompt.
    #[serde(default)]
    pub reason: String,
    /// The caller's `OP_*` variables; the daemon passes on only a safe subset.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The caller's session on another host, set by a shim there. The daemon
    /// accepts it only on its remote socket; locally it finds the session itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(flatten)]
    pub call: Call,
}

/// An agent session on another host, as that host's shim found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    /// Short host name, e.g. `macstudio`.
    pub host: String,
    pub pid: u32,
    pub start_us: u64,
    /// The session's label there (`<cwd basename> · <session id>`).
    pub label: String,
}

impl Origin {
    /// Longest label kept; the rest is cut.
    pub const MAX_LABEL: usize = 80;

    /// Check the fields that end up in prompts: a host name of letters, digits,
    /// `-` and `.`, and a label without control characters (cut to
    /// [`Self::MAX_LABEL`]). `Err` says what is wrong.
    pub fn checked(mut self) -> Result<Self, String> {
        let host_ok = !self.host.is_empty()
            && self.host.len() <= 64
            && self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
        if !host_ok {
            return Err(format!("bad host name {:?}", self.host));
        }
        if self.label.chars().any(char::is_control) {
            return Err("label has control characters".into());
        }
        self.label = self.label.chars().take(Self::MAX_LABEL).collect();
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Call {
    /// Run `op <argv>` (after approval, if needed).
    Op {
        argv: Vec<String>,
        /// Standard input (`op inject` without `--in-file`, or piped JSON for `op item create`).
        #[serde(default, with = "b64_opt", skip_serializing_if = "Option::is_none")]
        stdin: Option<Vec<u8>>,
    },
    /// Resolve these references for `op run` in the shim.
    Resolve {
        refs: Vec<String>,
        /// The command line, for the prompt.
        command: String,
    },
    /// `laplus doctor`: can the daemon run `op`? Answered by the daemon
    /// itself, for any caller, with `op whoami`'s exit code and first stderr
    /// line only (its stdout names the account).
    Health,
}

/// The daemon's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub rc: i32,
    /// Output of `op` (an `op read` prints a value) or a rendered template.
    #[serde(default, with = "b64_secret")]
    pub stdout: Secret<Vec<u8>>,
    #[serde(default, with = "b64")]
    pub stderr: Vec<u8>,
    /// Resolved values (only for [`Call::Resolve`]).
    #[serde(
        default,
        with = "secret_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub values: BTreeMap<String, Secret<String>>,
}

impl Response {
    /// A failure with a message on stderr.
    pub fn error(rc: i32, msg: impl AsRef<str>) -> Self {
        Self {
            rc,
            stderr: format!("{}\n", msg.as_ref()).into_bytes(),
            ..Self::default()
        }
    }

    pub fn ok() -> Self {
        Self::default()
    }

    /// The stderr text, lossily decoded (for tests and messages).
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

mod b64 {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map_err(D::Error::custom)
    }
}

/// The one place a [`Secret`] is serialized: the daemon hands values to the shim.
mod b64_secret {
    use serde::{Deserializer, Serializer};

    use crate::secret::Secret;

    pub fn serialize<S: Serializer>(v: &Secret<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        super::b64::serialize(v.expose(), s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Secret<Vec<u8>>, D::Error> {
        super::b64::deserialize(d).map(Secret::new)
    }
}

mod secret_map {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::secret::Secret;

    pub fn serialize<S: Serializer>(
        v: &BTreeMap<String, Secret<String>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let plain: BTreeMap<&str, &str> = v
            .iter()
            .map(|(k, v)| (k.as_str(), v.expose().as_str()))
            .collect();
        plain.serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<String, Secret<String>>, D::Error> {
        let plain = BTreeMap::<String, String>::deserialize(d)?;
        Ok(plain
            .into_iter()
            .map(|(k, v)| (k, Secret::new(v)))
            .collect())
    }
}

mod b64_opt {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => super::b64::serialize(b, s),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        #[derive(Deserialize)]
        struct W(#[serde(with = "super::b64")] Vec<u8>);
        Ok(Option::<W>::deserialize(d)?.map(|w| w.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_with_type_tag() {
        let req = Request {
            cwd: "/tmp".into(),
            reason: "why".into(),
            env: BTreeMap::new(),
            origin: None,
            call: Call::Op {
                argv: vec!["inject".into()],
                stdin: Some(b"x\0".to_vec()),
            },
        };
        let line = serde_json::to_string(&req).unwrap();
        assert!(line.contains(r#""type":"op""#), "{line}");
        assert!(!line.contains("origin"), "{line}");
        assert_eq!(serde_json::from_str::<Request>(&line).unwrap(), req);
    }

    #[test]
    fn origin_round_trips() {
        let r: Request = serde_json::from_str(
            r#"{"cwd":"/","type":"op","argv":["whoami"],
                "origin":{"host":"macstudio","pid":7,"start_us":9,"label":"p · ab"}}"#,
        )
        .unwrap();
        let o = r.origin.unwrap();
        assert_eq!((o.host.as_str(), o.pid, o.start_us), ("macstudio", 7, 9));
    }

    #[test]
    fn origin_checks_what_reaches_prompts() {
        let o = |host: &str, label: &str| Origin {
            host: host.into(),
            pid: 1,
            start_us: 1,
            label: label.into(),
        };
        assert!(
            o("macstudio.local", "symphony · 42e457c0")
                .checked()
                .is_ok()
        );
        assert!(o("", "x").checked().is_err());
        assert!(o("a b", "x").checked().is_err());
        assert!(o("h", "two\nlines").checked().is_err());
        let long = o("h", &"x".repeat(200)).checked().unwrap();
        assert_eq!(long.label.chars().count(), Origin::MAX_LABEL);
    }

    #[test]
    fn minimal_requests_parse() {
        let r: Request = serde_json::from_str(
            r#"{"cwd":"/","type":"resolve","refs":["op://V/I/f"],"command":"op run"}"#,
        )
        .unwrap();
        assert!(matches!(r.call, Call::Resolve { .. }));
        let r: Request =
            serde_json::from_str(r#"{"cwd":"/","type":"op","argv":["whoami"]}"#).unwrap();
        assert_eq!(
            r.call,
            Call::Op {
                argv: vec!["whoami".into()],
                stdin: None
            }
        );
    }

    #[test]
    fn response_bytes_are_base64() {
        let line = serde_json::to_string(&Response::error(1, "no")).unwrap();
        assert!(line.contains(r#""stderr":"bm8K""#), "{line}");
        assert_eq!(
            serde_json::from_str::<Response>(&line)
                .unwrap()
                .stderr_text(),
            "no\n"
        );
    }
}
