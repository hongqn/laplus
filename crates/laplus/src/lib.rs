//! The macOS shell around [`laplus_core`]: the daemon, the `op` shim, the
//! real [`laplus_core::Host`], and system access (process tree, Touch ID).
//!
//! Decisions belong in `laplus-core`; this crate only does IO. `unsafe` code
//! is confined to [`macos`].
#![deny(unsafe_code)]

pub mod away;
pub mod child;
pub mod config;
pub mod daemon;
pub mod doctor;
pub mod host;
#[allow(unsafe_code)]
pub mod macos;
pub mod phone;
pub mod shim;
