//! Tauri v2 bridge. The UI process is unprivileged: every command is a request
//! over the Noise-encrypted IPC channel to the service, which enforces what a
//! UI may do (e.g. Guest Mode and alert-setting changes require biometric step-up).

use cadence_core::ipc::protocol::{
    AlertConfig, AuditEntry, CalibrationReport, ClientMsg, Role, ServerMsg, StatusReport,
};
use cadence_platform::ipc_client::{connect, Client};
use serde::Serialize;
use std::sync::Mutex;
use tauri::{LogicalSize, Manager, State};

struct Bridge {
    client: Mutex<Option<Client>>,
    otp_deadline: Option<i64>,
}

impl Bridge {
    /// Send one request, reconnecting once if the channel broke (service restart).
    fn call(&self, msg: ClientMsg) -> Result<ServerMsg, String> {
        let mut guard = self.client.lock().map_err(|_| "IPC state poisoned".to_string())?;
        let mut last_err = String::new();
        for _ in 0..2 {
            if guard.is_none() {
                *guard = Some(connect(Role::Ui)?);
            }
            let ch = guard.as_mut().expect("connected above");
            match ch.call::<_, ServerMsg>(&msg) {
                Ok(ServerMsg::Error { message }) => return Err(message),
                Ok(reply) => return Ok(reply),
                Err(e) => {
                    last_err = e.to_string();
                    *guard = None;
                }
            }
        }
        Err(format!("service connection lost: {last_err}"))
    }
}

fn unexpected(r: ServerMsg) -> String {
    format!("unexpected reply from service: {r:?}")
}

#[derive(Serialize)]
struct OtpReply {
    ok: bool,
    message: String,
}

#[tauri::command(async)]
fn get_status(bridge: State<'_, Bridge>) -> Result<StatusReport, String> {
    match bridge.call(ClientMsg::GetStatus)? {
        ServerMsg::Status(s) => Ok(*s),
        r => Err(unexpected(r)),
    }
}

#[tauri::command(async)]
fn get_calibration(bridge: State<'_, Bridge>) -> Result<CalibrationReport, String> {
    match bridge.call(ClientMsg::GetCalibration)? {
        ServerMsg::Calibration(c) => Ok(*c),
        r => Err(unexpected(r)),
    }
}

#[tauri::command(async)]
fn get_audit_log(bridge: State<'_, Bridge>, limit: u32, before_id: Option<i64>) -> Result<Vec<AuditEntry>, String> {
    match bridge.call(ClientMsg::GetAuditLog { limit, before_id })? {
        ServerMsg::AuditLog(v) => Ok(v),
        r => Err(unexpected(r)),
    }
}

#[tauri::command(async)]
fn set_guest_mode(bridge: State<'_, Bridge>, enable: bool, minutes: u32) -> Result<String, String> {
    match bridge.call(ClientMsg::SetGuestMode { enable, minutes })? {
        ServerMsg::Ok { message } => Ok(message),
        r => Err(unexpected(r)),
    }
}

#[tauri::command(async)]
fn set_protection(bridge: State<'_, Bridge>, enabled: bool) -> Result<String, String> {
    match bridge.call(ClientMsg::SetProtection { enabled })? {
        ServerMsg::Ok { message } => Ok(message),
        r => Err(unexpected(r)),
    }
}

#[tauri::command(async)]
fn verify_otp(bridge: State<'_, Bridge>, code: String) -> Result<OtpReply, String> {
    match bridge.call(ClientMsg::VerifyOtp { code })? {
        ServerMsg::OtpResult { ok, message } => Ok(OtpReply { ok, message }),
        r => Err(unexpected(r)),
    }
}

#[tauri::command(async)]
fn configure_alerts(bridge: State<'_, Bridge>, config: AlertConfig) -> Result<String, String> {
    match bridge.call(ClientMsg::ConfigureAlerts(config))? {
        ServerMsg::Ok { message } => Ok(message),
        r => Err(unexpected(r)),
    }
}

#[tauri::command(async)]
fn send_test_alert(bridge: State<'_, Bridge>) -> Result<String, String> {
    match bridge.call(ClientMsg::SendTestAlert)? {
        ServerMsg::Ok { message } => Ok(message),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
fn otp_deadline(bridge: State<'_, Bridge>) -> Option<i64> {
    bridge.otp_deadline
}

/// `cadence-guard --otp <deadline_ms>` is launched by the agent when the
/// strike engine needs the owner's one-time code.
fn parse_otp_arg() -> Option<i64> {
    let args: Vec<String> = std::env::args().collect();
    let i = args.iter().position(|a| a == "--otp")?;
    args.get(i + 1)?.parse().ok()
}

pub fn run() {
    let otp = parse_otp_arg();
    tauri::Builder::default()
        .manage(Bridge { client: Mutex::new(None), otp_deadline: otp })
        .setup(move |app| {
            if otp.is_some() {
                if let Some(w) = app.get_webview_window("main") {
                    w.set_title("Cadence Guard — verify it's you")?;
                    w.set_size(LogicalSize::new(520.0, 480.0))?;
                    w.set_resizable(false)?;
                    w.set_always_on_top(true)?;
                    w.center()?;
                    w.set_focus()?;
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_calibration,
            get_audit_log,
            set_guest_mode,
            set_protection,
            verify_otp,
            configure_alerts,
            send_test_alert,
            otp_deadline
        ])
        .run(tauri::generate_context!())
        .expect("error while running Cadence Guard UI");
}
