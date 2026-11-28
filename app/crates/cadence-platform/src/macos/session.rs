//! Helpers for the root LaunchDaemon to act inside the console user's session.

use crate::{PlatformError, Result};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// UID of the user owning the console (0 / None while at the login window).
pub fn console_uid() -> Option<u32> {
    let uid = std::fs::metadata("/dev/console").ok()?.uid();
    (uid != 0).then_some(uid)
}

/// Run `exe args...` in the console user's bootstrap namespace (`launchctl asuser`),
/// e.g. to lock the screen when the per-user agent has been killed.
pub fn run_as_console_user(exe: &Path, args: &[&str]) -> Result<()> {
    let uid = console_uid().ok_or_else(|| PlatformError::Os("no console user".into()))?;
    let st = std::process::Command::new("/bin/launchctl")
        .arg("asuser")
        .arg(uid.to_string())
        .arg(exe)
        .args(args)
        .status()?;
    if st.success() {
        Ok(())
    } else {
        Err(PlatformError::Os(format!("launchctl asuser exited with {st}")))
    }
}

/// Make sure the per-user LaunchAgent is loaded and running for the console user.
pub fn kickstart_agent(label: &str) -> Result<()> {
    let uid = console_uid().ok_or_else(|| PlatformError::Os("no console user".into()))?;
    let st = std::process::Command::new("/bin/launchctl")
        .arg("kickstart")
        .arg(format!("gui/{uid}/{label}"))
        .status()?;
    if st.success() {
        Ok(())
    } else {
        Err(PlatformError::Os(format!("launchctl kickstart exited with {st}")))
    }
}
