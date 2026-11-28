//! OS integration layer. Every public function exists on every platform with
//! the same signature; on unsupported hosts (Linux dev boxes, CI) they return
//! [`PlatformError::Unsupported`] so the rest of the system still builds and
//! its logic can be tested.

pub mod hooks;
pub mod ipc_client;

#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(unix)]
pub mod unix_peer;
#[cfg(not(any(windows, target_os = "macos")))]
mod fallback;

#[cfg(windows)]
use crate::windows as imp;
#[cfg(target_os = "macos")]
use crate::macos as imp;
#[cfg(not(any(windows, target_os = "macos")))]
use crate::fallback as imp;

use cadence_core::event::AppCategory;
use cadence_core::ml::context::HardwareProfile;
use std::time::Instant;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("not supported on this platform: {0}")]
    Unsupported(&'static str),
    #[error("OS call failed: {0}")]
    Os(String),
    #[error("permission required: {0}")]
    Permission(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, PlatformError>;

/// Monotonic microsecond clock shared by hook threads and the extractor.
#[derive(Debug, Clone, Copy)]
pub struct MonoClock(Instant);

impl MonoClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }
    #[inline]
    pub fn now_us(&self) -> u64 {
        self.0.elapsed().as_micros() as u64
    }
}

impl Default for MonoClock {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpOutcome {
    Verified,
    Denied(String),
    /// No biometric / PIN available — caller falls back to the OS lock screen.
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForegroundApp {
    pub category: AppCategory,
    pub app_hash: u32,
    pub fullscreen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InputDevice {
    /// Stable identity (VID:PID plus transport / device-path class). Never a serial number.
    pub id: String,
    pub label: String,
    pub external: bool,
}

/// Hardware context = hash of the *external* keyboards/pointers present.
pub fn hardware_profile(devices: &[InputDevice]) -> HardwareProfile {
    let mut ext: Vec<&InputDevice> = devices.iter().filter(|d| d.external).collect();
    if ext.is_empty() {
        return HardwareProfile::builtin();
    }
    ext.sort();
    ext.dedup_by(|a, b| a.id == b.id);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for d in &ext {
        for b in d.id.bytes().chain(std::iter::once(0u8)) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    let label = ext.iter().map(|d| d.label.as_str()).collect::<Vec<_>>().join(" + ");
    HardwareProfile { id: h.max(1), label }
}

// ----- Uniform API ---------------------------------------------------------

/// Lock the interactive session immediately (LockWorkStation / SACLockScreenImmediate).
/// Must be called from a process running inside the user's GUI session.
pub fn lock_session_now() -> Result<()> {
    imp::lock_session_now()
}

/// Whether the current GUI session is showing the lock screen.
pub fn is_session_locked() -> Result<bool> {
    imp::is_session_locked()
}

/// Blocking biometric / PIN step-up (Windows Hello, Touch ID / Apple Watch).
pub fn step_up(reason: &str) -> Result<StepUpOutcome> {
    imp::step_up(reason)
}

/// Foreground application classification. `salt` randomises the identity hash per run.
pub fn foreground_app(salt: u32) -> Option<ForegroundApp> {
    imp::foreground_app(salt)
}

/// Currently attached HID keyboards and pointing devices.
pub fn enumerate_input_devices() -> Result<Vec<InputDevice>> {
    imp::enumerate_input_devices()
}

/// Active keyboard layout / input language of the foreground app (e.g. "0409" en-US,
/// "0845" bn-BD on Windows; "com.apple.keylayout.US" on macOS). Typing in another
/// language changes rhythm, so it is part of the behavioural context.
pub fn keyboard_layout() -> Option<String> {
    imp::keyboard_layout()
}

/// Whether biometric / PIN step-up can be shown (without prompting).
pub fn step_up_available() -> bool {
    imp::step_up_available()
}

/// Whether the OS reports password / secure text entry right now.
pub fn secure_input_active() -> bool {
    imp::secure_input_active()
}

/// Start a background watcher that keeps `flag` equal to "password field focused".
pub fn spawn_secure_input_watcher(flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Result<std::thread::JoinHandle<()>> {
    imp::spawn_secure_input_watcher(flag)
}

/// Load the 256-bit vault master key from the OS key store (DPAPI / Keychain),
/// creating and sealing a fresh random key on first run.
pub fn load_or_create_master_key() -> Result<Zeroizing<[u8; 32]>> {
    imp::load_or_create_master_key()
}

/// Directory for daemon state (vault, public key). Admin-writable only.
pub fn state_dir() -> std::path::PathBuf {
    imp::state_dir()
}

pub(crate) fn random_key() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(k.as_mut()).expect("OS RNG unavailable");
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_ignores_builtin_and_order() {
        let b = InputDevice { id: "builtin".into(), label: "Internal".into(), external: false };
        let m = InputDevice { id: "usb:046d:c52b".into(), label: "Logitech Receiver".into(), external: true };
        let k = InputDevice { id: "bt:05ac:024f".into(), label: "Magic Keyboard".into(), external: true };
        assert_eq!(hardware_profile(std::slice::from_ref(&b)).id, 0);
        let p1 = hardware_profile(&[b.clone(), m.clone(), k.clone()]);
        let p2 = hardware_profile(&[k, m, b]);
        assert_eq!(p1.id, p2.id);
        assert_ne!(p1.id, 0);
    }
}
