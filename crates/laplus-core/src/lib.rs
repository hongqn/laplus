//! The decision logic of laplus, with no IO.
//!
//! laplus sits between coding agents and the 1Password CLI. This crate decides
//! what an `op` command touches and who must approve it, and runs the whole
//! request flow in [`Gate`]. Everything the flow needs from the outside world
//! (clock, approval prompt, running the real `op`, files, audit log) comes
//! through the [`Host`] trait. That keeps the crate fast to test: a fake host
//! drives every path in microseconds.
//!
//! Public surface, by module:
//! - [`policy`]: classify an `op` argv into a [`policy::Decision`].
//! - [`refs`]: `op://` references and `op inject` templates.
//! - [`gate`]: [`Gate`], [`Host`], [`Session`], [`Prompt`].
//! - [`wire`]: the JSON-lines protocol between the shim and the daemon.
//!
//! Invariants this crate owns:
//! - A read is approved once per (session, item) and cached until the grant
//!   expires. A write is approved every time and never cached.
//! - Only references that were approved are ever resolved (`op run`, `op inject`).
//! - Secret values never appear in prompts or audit entries: they are
//!   [`Secret`]s, which cannot be displayed or serialized (except on the wire).
#![forbid(unsafe_code)]

pub mod gate;
pub mod phone;
pub mod policy;
pub mod refs;
pub mod secret;
pub mod wire;

pub use gate::{
    Action, Answer, AuditEntry, Gate, Host, ItemInfo, NO_REASON_NOTE, OpOutput, Prompt, Session,
};
pub use policy::ItemKey;
pub use secret::Secret;
