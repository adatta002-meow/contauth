//! macOS implementation of the uniform platform API.

pub mod devices;
pub mod ffi;
pub mod foreground;
pub mod session;
pub mod stepup;

use crate::macos::ffi::*;
use crate::{PlatformError, Result};
use core_foundation::base::TCFType;
use core_foundation::boolean::CFBoolean;
use core_foundation::string::CFString;
use core_foundation_sys::base::CFRelease;
use core_foundation_sys::dictionary::CFDictionaryGetValue;
use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

type LockFn = unsafe extern "C" fn() -> i32;

fn sac_lock_fn() -> Option<LockFn> {
    static SYM: OnceLock<Option<usize>> = OnceLock::new();
    let p = SYM.get_or_init(|| {
        // SAFETY: dlopen/dlsym of a system framework; handle intentionally kept for process lifetime.
        unsafe {
            let h = libc::dlopen(
                c"/System/Library/PrivateFrameworks/login.framework/Versions/Current/login".as_ptr(),
                libc::RTLD_LAZY,
            );
            if h.is_null() {
                return None;
            }
            let s = libc::dlsym(h, c"SACLockScreenImmediate".as_ptr());
            (!s.is_null()).then_some(s as usize)
        }
    });
    // SAFETY: the symbol has the signature `int SACLockScreenImmediate(void)`.
    p.map(|addr| unsafe { std::mem::transmute::<usize, LockFn>(addr) })
}

/// Immediate lock via the private `SACLockScreenImmediate` (login.framework, the
/// same call the Control Centre "Lock Screen" item uses). Falls back to
/// `pmset displaysleepnow`, which locks when "require password immediately" is on.
pub fn lock_session_now() -> Result<()> {
    if let Some(f) = sac_lock_fn() {
        // SAFETY: no arguments; returns 0 on success.
        let rc = unsafe { f() };
        if rc == 0 {
            return Ok(());
        }
        tracing::warn!("SACLockScreenImmediate returned {rc}; falling back to pmset");
    }
    let st = std::process::Command::new("/usr/bin/pmset").arg("displaysleepnow").status()?;
    if st.success() {
        Ok(())
    } else {
        Err(PlatformError::Os(format!("pmset displaysleepnow exited with {st}")))
    }
}

pub fn is_session_locked() -> Result<bool> {
    // SAFETY: Copy-rule dictionary released below; values use the Get rule.
    unsafe {
        let d = CGSessionCopyCurrentDictionary();
        if d.is_null() {
            return Err(PlatformError::Os("no GUI session (CGSessionCopyCurrentDictionary returned NULL)".into()));
        }
        let key = CFString::from_static_string("CGSSessionScreenIsLocked");
        let v = CFDictionaryGetValue(d, key.as_concrete_TypeRef() as *const c_void);
        let locked = !v.is_null() && CFBoolean::wrap_under_get_rule(v as _).into();
        CFRelease(d as *const c_void);
        Ok(locked)
    }
}

pub fn step_up(reason: &str) -> Result<crate::StepUpOutcome> {
    stepup::local_authentication(reason)
}

pub fn foreground_app(salt: u32) -> Option<crate::ForegroundApp> {
    foreground::frontmost_app(salt)
}

pub fn enumerate_input_devices() -> Result<Vec<crate::InputDevice>> {
    devices::enumerate()
}

pub fn secure_input_active() -> bool {
    // SAFETY: no preconditions.
    unsafe { IsSecureEventInputEnabled() }
}

pub fn spawn_secure_input_watcher(flag: Arc<AtomicBool>) -> Result<std::thread::JoinHandle<()>> {
    Ok(std::thread::Builder::new().name("cadence-secure-input".into()).spawn(move || loop {
        flag.store(secure_input_active(), Ordering::Relaxed);
        std::thread::sleep(std::time::Duration::from_millis(100));
        if Arc::strong_count(&flag) == 1 {
            break;
        }
    })?)
}

pub fn state_dir() -> PathBuf {
    PathBuf::from("/Library/Application Support/CadenceGuard")
}

const KEYCHAIN_SERVICE: &str = "com.cadenceguard.vault";
const KEYCHAIN_ACCOUNT: &str = "master-key-v1";
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// The LaunchDaemon runs as root, whose default keychain is the System keychain
/// (/Library/Keychains/System.keychain), readable only by root.
pub fn load_or_create_master_key() -> Result<Zeroizing<[u8; 32]>> {
    use security_framework::passwords::{get_generic_password, set_generic_password};
    match get_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT) {
        Ok(v) => {
            let v = Zeroizing::new(v);
            if v.len() != 32 {
                return Err(PlatformError::Os("keychain vault key has wrong length".into()));
            }
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&v);
            Ok(k)
        }
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => {
            let k = crate::random_key();
            set_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, k.as_ref())
                .map_err(|e| PlatformError::Os(format!("SecItemAdd: {e}")))?;
            Ok(k)
        }
        Err(e) => Err(PlatformError::Os(format!("SecItemCopyMatching: {e}"))),
    }
}

/// Current input source id via Text Input Sources (call from the agent's main thread).
pub fn keyboard_layout() -> Option<String> {
    // SAFETY: Copy-rule source released below; the property uses the Get rule.
    unsafe {
        let src = TISCopyCurrentKeyboardInputSource();
        if src.is_null() {
            return None;
        }
        let id = TISGetInputSourceProperty(src, kTISPropertyInputSourceID);
        let out = (!id.is_null()).then(|| CFString::wrap_under_get_rule(id as _).to_string());
        CFRelease(src);
        out
    }
}

pub fn step_up_available() -> bool {
    stepup::available()
}
