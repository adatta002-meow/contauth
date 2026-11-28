//! Windows Hello step-up (face / fingerprint / PIN) through
//! `UserConsentVerifier`, parented to the foreground window via
//! `IUserConsentVerifierInterop` so the prompt appears on top for a
//! non-packaged desktop process.

use crate::windows::os_err;
use crate::{Result, StepUpOutcome};
use windows::core::{factory, HSTRING};
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::Win32::UI::WindowsAndMessaging::{GetDesktopWindow, GetForegroundWindow};
use windows_future::IAsyncOperation;

pub fn windows_hello(reason: &str) -> Result<StepUpOutcome> {
    // SAFETY: COM/WinRT apartment for this call, balanced below.
    let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let r = (|| -> Result<StepUpOutcome> {
        let avail = UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.join())
            .map_err(|e| os_err("CheckAvailabilityAsync", e))?;
        if avail != UserConsentVerifierAvailability::Available {
            return Ok(StepUpOutcome::Unavailable(format!("Windows Hello not available ({avail:?})")));
        }
        let interop: IUserConsentVerifierInterop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
            .map_err(|e| os_err("UserConsentVerifier interop factory", e))?;
        // SAFETY: plain window queries.
        let mut hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_invalid() {
            hwnd = unsafe { GetDesktopWindow() };
        }
        // SAFETY: valid HWND and HSTRING for the duration of the call.
        let op: IAsyncOperation<UserConsentVerificationResult> =
            unsafe { interop.RequestVerificationForWindowAsync(hwnd, &HSTRING::from(reason)) }
                .map_err(|e| os_err("RequestVerificationForWindowAsync", e))?;
        let res = op.join().map_err(|e| os_err("UserConsentVerifier result", e))?;
        Ok(match res {
            UserConsentVerificationResult::Verified => StepUpOutcome::Verified,
            UserConsentVerificationResult::DeviceNotPresent
            | UserConsentVerificationResult::NotConfiguredForUser
            | UserConsentVerificationResult::DisabledByPolicy
            | UserConsentVerificationResult::DeviceBusy => StepUpOutcome::Unavailable(format!("{res:?}")),
            other => StepUpOutcome::Denied(format!("{other:?}")),
        })
    })();
    if init.is_ok() {
        // SAFETY: matches the successful CoInitializeEx.
        unsafe { CoUninitialize() };
    }
    r
}

/// Windows Hello availability without prompting.
pub fn available() -> bool {
    // SAFETY: balanced COM init for this call.
    let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let ok = UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.join())
        .map(|a| a == UserConsentVerifierAvailability::Available)
        .unwrap_or(false);
    if init.is_ok() {
        // SAFETY: matches the successful CoInitializeEx.
        unsafe { CoUninitialize() };
    }
    ok
}
