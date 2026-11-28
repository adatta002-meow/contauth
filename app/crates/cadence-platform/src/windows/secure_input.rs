//! Password-field detection via UI Automation (`IUIAutomationElement::CurrentIsPassword`).
//!
//! Windows has no global "secure input" switch like macOS, so a COM-MTA thread
//! polls the focused element at 10 Hz (a single cross-process call, well under
//! 1 ms) and publishes the result to an `AtomicBool` the hook callback reads.

use crate::windows::os_err;
use crate::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::UI::Accessibility::{CUIAutomation, IUIAutomation};

fn automation() -> Result<IUIAutomation> {
    // SAFETY: COM must be initialised on this thread (callers do).
    unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }.map_err(|e| os_err("CoCreateInstance(CUIAutomation)", e))
}

fn is_password(uia: &IUIAutomation) -> Option<bool> {
    // SAFETY: COM calls on a valid interface pointer.
    unsafe {
        let el = uia.GetFocusedElement().ok()?;
        Some(el.CurrentIsPassword().ok()?.as_bool())
    }
}

/// One-shot query (initialises COM for the calling thread).
pub fn focused_is_password() -> Result<bool> {
    // SAFETY: balanced CoInitializeEx / CoUninitialize on this thread.
    unsafe {
        let init = CoInitializeEx(None, COINIT_MULTITHREADED);
        let r = automation().map(|u| is_password(&u).unwrap_or(false));
        if init.is_ok() {
            CoUninitialize();
        }
        r
    }
}

pub fn spawn_watcher(flag: Arc<AtomicBool>) -> Result<std::thread::JoinHandle<()>> {
    Ok(std::thread::Builder::new().name("cadence-secure-input".into()).spawn(move || {
        // SAFETY: COM initialised for the lifetime of this thread.
        let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let uia = match automation() {
            Ok(u) => u,
            Err(e) => {
                tracing::error!("secure-input watcher disabled: {e}; failing closed (keystrokes paused)");
                flag.store(true, Ordering::Relaxed);
                return;
            }
        };
        loop {
            let pw = is_password(&uia).unwrap_or(false);
            flag.store(pw, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(100));
            if Arc::strong_count(&flag) == 1 {
                break;
            }
        }
        drop(uia);
        if init.is_ok() {
            // SAFETY: matches the successful CoInitializeEx above.
            unsafe { CoUninitialize() };
        }
    })?)
}
