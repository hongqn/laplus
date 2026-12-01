//! The Touch ID (or login password) dialog, via LocalAuthentication.
//!
//! Runs in a child process (`laplus touchid <text>`) so the daemon can give up
//! on an unanswered dialog by killing it.

use std::sync::mpsc;

use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};

/// Why the owner was not authenticated.
#[derive(Debug)]
pub enum Failure {
    /// No biometrics or password available (e.g. no GUI session).
    Unavailable(String),
    /// Cancelled, failed or timed out in the dialog.
    Denied(String),
}

/// Show the dialog with `reason` and block until it is answered.
pub fn authenticate(reason: &str) -> Result<(), Failure> {
    let policy = LAPolicy::DeviceOwnerAuthentication;
    // SAFETY: plain Objective-C allocation.
    let ctx = unsafe { LAContext::new() };
    // SAFETY: valid context and policy.
    if let Err(e) = unsafe { ctx.canEvaluatePolicy_error(policy) } {
        return Err(Failure::Unavailable(e.localizedDescription().to_string()));
    }
    let (tx, rx) = mpsc::channel::<Result<(), String>>();
    let reply = RcBlock::new(move |ok: Bool, err: *mut NSError| {
        let result = if ok.as_bool() {
            Ok(())
        } else {
            // SAFETY: on failure LocalAuthentication passes a valid NSError or null.
            Err(unsafe { err.as_ref() }
                .map(|e| e.localizedDescription().to_string())
                .unwrap_or_default())
        };
        let _ = tx.send(result);
    });
    // SAFETY: the reply block is heap-allocated (RcBlock) and outlives the call;
    // the framework invokes it once on its own queue.
    unsafe {
        ctx.evaluatePolicy_localizedReason_reply(policy, &NSString::from_str(reason), &reply)
    };
    match rx.recv() {
        Ok(r) => r.map_err(Failure::Denied),
        Err(_) => Err(Failure::Denied("no answer from LocalAuthentication".into())),
    }
}
