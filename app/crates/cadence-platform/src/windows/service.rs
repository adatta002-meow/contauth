//! Windows Service plumbing: SCM dispatcher, install/uninstall, session-change
//! notifications, launching the agent inside the interactive user session and
//! the session-0 lock fallback.
//!
//! A Windows Service runs in session 0 and can neither install low-level hooks
//! on the user's desktop nor call `LockWorkStation` for it. The service
//! therefore launches `cadenced agent` into the active console session with
//! `WTSQueryUserToken` + `CreateProcessAsUserW`, restarts it if it dies, and —
//! if the agent is gone during a lockdown — disconnects the session with
//! `WTSDisconnectSession`, which drops the console to the lock screen.

use crate::windows::{os_err, wide, OwnedHandle};
use crate::{PlatformError, Result};
use std::ffi::OsString;
use std::path::Path;
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::Duration;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows::Win32::Security::{DuplicateTokenEx, SecurityIdentification, TokenPrimary, TOKEN_ALL_ACCESS};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::RemoteDesktop::{
    WTSDisconnectSession, WTSGetActiveConsoleSessionId, WTSQueryUserToken, WTS_CURRENT_SERVER_HANDLE,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, STARTUPINFOW,
};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType, SessionChangeReason,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "CadenceGuard";
pub const SERVICE_DISPLAY: &str = "Cadence Guard Continuous Authentication";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceEvent {
    Stop,
    SessionLogon(u32),
    SessionLogoff(u32),
    SessionLock(u32),
    SessionUnlock(u32),
    ConsoleConnect(u32),
}

type Entry = Box<dyn Fn(mpsc::Receiver<ServiceEvent>) + Send + Sync>;
static ENTRY: OnceLock<Entry> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Hand control to the SCM. `entry` runs on the service thread and must return on `ServiceEvent::Stop`.
pub fn run_service(entry: impl Fn(mpsc::Receiver<ServiceEvent>) + Send + Sync + 'static) -> Result<()> {
    ENTRY.set(Box::new(entry)).map_err(|_| PlatformError::Os("service entry already set".into()))?;
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| PlatformError::Os(format!("service_dispatcher::start: {e}")))
}

fn service_main(_args: Vec<OsString>) {
    let (tx, rx) = mpsc::channel();
    let handler = move |ctrl: ServiceControl| -> ServiceControlHandlerResult {
        match ctrl {
            ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                let _ = tx.send(ServiceEvent::Stop);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::SessionChange(p) => {
                let sid = p.notification.session_id;
                let ev = match p.reason {
                    SessionChangeReason::SessionLogon => Some(ServiceEvent::SessionLogon(sid)),
                    SessionChangeReason::SessionLogoff => Some(ServiceEvent::SessionLogoff(sid)),
                    SessionChangeReason::SessionLock => Some(ServiceEvent::SessionLock(sid)),
                    SessionChangeReason::SessionUnlock => Some(ServiceEvent::SessionUnlock(sid)),
                    SessionChangeReason::ConsoleConnect => Some(ServiceEvent::ConsoleConnect(sid)),
                    _ => None,
                };
                if let Some(ev) = ev {
                    let _ = tx.send(ev);
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status = match service_control_handler::register(SERVICE_NAME, handler) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("service_control_handler::register: {e}");
            return;
        }
    };
    let running = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::SESSION_CHANGE,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    let _ = status.set_service_status(running.clone());
    if let Some(entry) = ENTRY.get() {
        entry(rx);
    }
    let _ = status.set_service_status(ServiceStatus {
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        ..running
    });
}

/// Register the service (auto-start, LocalSystem, restart on failure).
pub fn install(exe: &Path) -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| PlatformError::Os(format!("OpenSCManager: {e}")))?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: SERVICE_DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: vec!["service".into()],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let svc = mgr
        .create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .map_err(|e| PlatformError::Os(format!("CreateService: {e}")))?;
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(1) };
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })
    .map_err(|e| PlatformError::Os(format!("ChangeServiceConfig2: {e}")))?;
    svc.set_description("Continuous behavioural-biometric authentication. Locks the session when someone other than the owner is using the computer.")
        .map_err(|e| PlatformError::Os(format!("set_description: {e}")))?;
    svc.start::<&str>(&[]).map_err(|e| PlatformError::Os(format!("StartService: {e}")))?;
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| PlatformError::Os(format!("OpenSCManager: {e}")))?;
    let svc = mgr
        .open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)
        .map_err(|e| PlatformError::Os(format!("OpenService: {e}")))?;
    let _ = svc.stop();
    svc.delete().map_err(|e| PlatformError::Os(format!("DeleteService: {e}")))
}

pub fn active_console_session() -> Option<u32> {
    // SAFETY: no preconditions.
    let s = unsafe { WTSGetActiveConsoleSessionId() };
    (s != 0xFFFF_FFFF && s != 0).then_some(s)
}

/// Lock fallback usable from session 0.
pub fn disconnect_session(session_id: u32) -> Result<()> {
    // SAFETY: plain WTS call.
    unsafe { WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), session_id, false) }
        .map_err(|e| os_err("WTSDisconnectSession", e))
}

pub struct ChildProcess {
    handle: OwnedHandle,
    pub pid: u32,
    pub session_id: u32,
}

impl ChildProcess {
    pub fn has_exited(&self) -> bool {
        // SAFETY: valid process handle.
        unsafe { WaitForSingleObject(self.handle.0, 0) == WAIT_OBJECT_0 }
    }
    pub fn kill(&self) {
        // SAFETY: valid process handle.
        unsafe {
            let _ = TerminateProcess(self.handle.0, 1);
        }
    }
}

/// Launch `exe args` as the user logged on to `session_id`, on their interactive desktop.
pub fn spawn_in_session(session_id: u32, exe: &Path, args: &str) -> Result<ChildProcess> {
    // SAFETY: standard token/env/process creation sequence; every handle is owned.
    unsafe {
        let mut user = HANDLE::default();
        WTSQueryUserToken(session_id, &mut user).map_err(|e| os_err("WTSQueryUserToken", e))?;
        let user = OwnedHandle(user);
        let mut primary = HANDLE::default();
        DuplicateTokenEx(user.0, TOKEN_ALL_ACCESS, None, SecurityIdentification, TokenPrimary, &mut primary)
            .map_err(|e| os_err("DuplicateTokenEx", e))?;
        let primary = OwnedHandle(primary);
        let mut env: *mut std::ffi::c_void = std::ptr::null_mut();
        CreateEnvironmentBlock(&mut env, Some(primary.0), false).map_err(|e| os_err("CreateEnvironmentBlock", e))?;

        let mut desktop = wide("winsta0\\default");
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        };
        let exe_w = wide(&exe.to_string_lossy());
        let mut cmd = wide(&format!("\"{}\" {}", exe.display(), args));
        let mut pi = PROCESS_INFORMATION::default();
        let r = CreateProcessAsUserW(
            Some(primary.0),
            PCWSTR(exe_w.as_ptr()),
            Some(PWSTR(cmd.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            Some(env),
            None,
            &si,
            &mut pi,
        );
        let _ = DestroyEnvironmentBlock(env);
        r.map_err(|e| os_err("CreateProcessAsUserW", e))?;
        drop(OwnedHandle(pi.hThread));
        Ok(ChildProcess { handle: OwnedHandle(pi.hProcess), pid: pi.dwProcessId, session_id })
    }
}
