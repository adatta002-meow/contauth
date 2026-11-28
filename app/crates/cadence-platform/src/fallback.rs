//! Non-target hosts (Linux dev boxes / CI). Every OS integration reports
//! `Unsupported`; key storage uses a 0600 file so the daemon's non-OS logic can
//! be exercised end-to-end in development. **Not a supported deployment.**

use crate::{ForegroundApp, InputDevice, PlatformError, Result, StepUpOutcome};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub fn lock_session_now() -> Result<()> {
    Err(PlatformError::Unsupported("session lock"))
}
pub fn is_session_locked() -> Result<bool> {
    Err(PlatformError::Unsupported("session lock state"))
}
pub fn step_up(_reason: &str) -> Result<StepUpOutcome> {
    Ok(StepUpOutcome::Unavailable("no biometric API on this platform".into()))
}
pub fn foreground_app(_salt: u32) -> Option<ForegroundApp> {
    None
}
pub fn enumerate_input_devices() -> Result<Vec<InputDevice>> {
    Ok(vec![])
}
pub fn secure_input_active() -> bool {
    false
}
pub fn spawn_secure_input_watcher(
    _flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<std::thread::JoinHandle<()>> {
    Err(PlatformError::Unsupported("secure input detection"))
}
pub fn state_dir() -> PathBuf {
    std::env::var_os("CADENCE_STATE_DIR").map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir().join("cadence-guard"))
}
pub fn load_or_create_master_key() -> Result<Zeroizing<[u8; 32]>> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = state_dir();
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let path = dir.join("dev-master.key");
    if let Ok(bytes) = std::fs::read(&path) {
        if bytes.len() == 32 {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&bytes);
            return Ok(k);
        }
    }
    let k = crate::random_key();
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&path)?;
    f.write_all(k.as_ref())?;
    Ok(k)
}
pub fn keyboard_layout() -> Option<String> {
    None
}
pub fn step_up_available() -> bool {
    false
}
