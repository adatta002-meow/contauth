//! Touch ID / Apple Watch / password step-up via LocalAuthentication
//! (`LAPolicyDeviceOwnerAuthentication`).

use crate::{PlatformError, Result, StepUpOutcome};
use block2::RcBlock;
use objc2::runtime::Bool;
use objc2_foundation::{NSError, NSString};
use objc2_local_authentication::{LAContext, LAPolicy};
use std::sync::{mpsc, Mutex};
use std::time::Duration;

pub fn local_authentication(reason: &str) -> Result<StepUpOutcome> {
    // SAFETY: LAContext is created and used on this thread; the reply block is
    // invoked on a LocalAuthentication private queue and only sends on a channel.
    unsafe {
        let ctx = LAContext::new();
        let policy = LAPolicy::DeviceOwnerAuthentication;
        if let Err(e) = ctx.canEvaluatePolicy_error(policy) {
            return Ok(StepUpOutcome::Unavailable(e.localizedDescription().to_string()));
        }
        let (tx, rx) = mpsc::channel::<(bool, String)>();
        let tx = Mutex::new(Some(tx));
        let reply = RcBlock::new(move |success: Bool, err: *mut NSError| {
            let detail = if err.is_null() { String::new() } else { (*err).localizedDescription().to_string() };
            if let Some(tx) = tx.lock().ok().and_then(|mut g| g.take()) {
                let _ = tx.send((success.as_bool(), detail));
            }
        });
        ctx.evaluatePolicy_localizedReason_reply(policy, &NSString::from_str(reason), &reply);
        match rx.recv_timeout(Duration::from_secs(120)) {
            Ok((true, _)) => Ok(StepUpOutcome::Verified),
            Ok((false, d)) => Ok(StepUpOutcome::Denied(d)),
            Err(_) => {
                ctx.invalidate();
                Err(PlatformError::Os("LocalAuthentication timed out".into()))
            }
        }
    }
}

/// Touch ID / Watch / password availability without prompting.
pub fn available() -> bool {
    // SAFETY: LAContext used on this thread only.
    unsafe { LAContext::new().canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication).is_ok() }
}
