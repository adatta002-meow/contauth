//! Windows implementation of the uniform platform API.

pub mod devices;
pub mod foreground;
pub mod keystore;
pub mod pipe;
pub mod secure_input;
pub mod service;
pub mod stepup;

use crate::{PlatformError, Result};
use std::path::PathBuf;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE,
    WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK,
};
use windows::Win32::System::Shutdown::LockWorkStation;

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn os_err(what: &str, e: windows::core::Error) -> PlatformError {
    PlatformError::Os(format!("{what}: {e}"))
}

pub fn lock_session_now() -> Result<()> {
    // SAFETY: plain Win32 call; must run in the interactive session (the agent does).
    unsafe { LockWorkStation() }.map_err(|e| os_err("LockWorkStation", e))
}

/// Lock state of an arbitrary session (usable from the SYSTEM service).
pub fn session_locked(session_id: u32) -> Result<bool> {
    let mut buf = windows::core::PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: WTS allocates `buf`; we free it with WTSFreeMemory.
    unsafe {
        WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            session_id,
            WTSSessionInfoEx,
            &mut buf,
            &mut bytes,
        )
        .map_err(|e| os_err("WTSQuerySessionInformationW", e))?;
        if buf.is_null() || (bytes as usize) < std::mem::size_of::<WTSINFOEXW>() {
            return Err(PlatformError::Os("WTSSessionInfoEx returned no data".into()));
        }
        let info = &*(buf.0 as *const WTSINFOEXW);
        let flags = info.Data.WTSInfoExLevel1.SessionFlags;
        WTSFreeMemory(buf.0 as *mut _);
        // Note: Windows 7 / Server 2008 R2 report these flags inverted; Cadence Guard
        // targets Windows 10 1809+ where WTS_SESSIONSTATE_LOCK (0) means locked.
        Ok(flags == WTS_SESSIONSTATE_LOCK as i32)
    }
}

pub fn is_session_locked() -> Result<bool> {
    session_locked(WTS_CURRENT_SESSION)
}

pub fn step_up(reason: &str) -> Result<crate::StepUpOutcome> {
    stepup::windows_hello(reason)
}

pub fn foreground_app(salt: u32) -> Option<crate::ForegroundApp> {
    // SAFETY: GetForegroundWindow has no preconditions.
    let hwnd = unsafe { windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow() };
    foreground::classify_window(hwnd, salt)
}

pub fn enumerate_input_devices() -> Result<Vec<crate::InputDevice>> {
    devices::enumerate()
}

pub fn secure_input_active() -> bool {
    secure_input::focused_is_password().unwrap_or(false)
}

pub fn spawn_secure_input_watcher(
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<std::thread::JoinHandle<()>> {
    secure_input::spawn_watcher(flag)
}

pub fn load_or_create_master_key() -> Result<zeroize::Zeroizing<[u8; 32]>> {
    keystore::load_or_create_master_key()
}

pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("CadenceGuard")
}

/// Owned kernel handle closed on drop.
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: we own this handle.
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

// SAFETY: kernel handles may be used from any thread.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

pub fn keyboard_layout() -> Option<String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::GetKeyboardLayout;
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
    // SAFETY: plain queries; a 0 thread id yields the calling thread's layout.
    unsafe {
        let tid = GetWindowThreadProcessId(GetForegroundWindow(), None);
        let hkl = GetKeyboardLayout(tid);
        let lang = (hkl.0 as usize) & 0xFFFF;
        (lang != 0).then(|| format!("{lang:04x}"))
    }
}

pub fn step_up_available() -> bool {
    stepup::available()
}
