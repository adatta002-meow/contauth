//! Request/response protocol between the privileged service, the per-session
//! agent and the desktop UI. Strictly request → response so that a single
//! synchronous pipe handle is enough on Windows; the agent's 1 Hz heartbeat
//! is how the service delivers watchdog commands.

use crate::ml::context::InteractionMode;
use crate::ml::features::WindowFeatures;
use crate::ml::trust_engine::{Band, Stage};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\cadence-guard";
#[cfg(target_os = "macos")]
pub const SOCKET_PATH: &str = "/var/run/cadence-guard.sock";
#[cfg(all(unix, not(target_os = "macos")))]
pub const SOCKET_PATH: &str = "/tmp/cadence-guard.sock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Agent,
    Ui,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepUpPurpose {
    TrustDrift,
    NewDevice,
    GuestMode { minutes: u32 },
    /// Turning locking on requires a successful biometric check (proves it works).
    EnableProtection,
    DisableProtection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertConfig {
    pub smtp_host: String,
    pub smtp_port: u16,
    pub username: String,
    /// `None` keeps the stored password.
    pub password: Option<String>,
    pub from: String,
    pub to: String,
    pub starttls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum ClientMsg {
    Hello { role: Role, protocol: u32 },

    // ---- agent → service ----
    Window { features: WindowFeatures, mode: InteractionMode, hw_profile: u64 },
    Heartbeat {
        session_locked: bool,
        secure_input: bool,
        idle_ms: i64,
        mode: InteractionMode,
        dropped_events: u64,
        #[serde(default)]
        step_up_available: bool,
    },
    StepUpResult { id: u64, ok: bool, detail: String },
    DeviceChange { hw_profile: u64, label: String, new_unknown: bool },
    Locked { ok: bool, latency_us: u64, detail: String },

    // ---- ui → service ----
    GetStatus,
    GetAuditLog { limit: u32, before_id: Option<i64> },
    GetCalibration,
    SetGuestMode { enable: bool, minutes: u32 },
    /// Monitor-only (false) or locking enabled (true).
    SetProtection { enabled: bool },
    VerifyOtp { code: String },
    ConfigureAlerts(AlertConfig),
    SendTestAlert,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum AgentCommand {
    Lock { reason: String },
    StepUp { id: u64, reason: String, purpose: StepUpPurpose },
    SetSampling { fast: bool },
    DiscardBuffers,
    ShowOtpPrompt { deadline_ms: i64, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts_ms: i64,
    pub kind: String,
    pub severity: Severity,
    pub trust: Option<f32>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockdownInfo {
    pub level: u8,
    pub until_ms: i64,
    pub requires_otp: bool,
    pub otp_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub now_ms: i64,
    pub trust: f32,
    pub band: Band,
    pub stage: Stage,
    pub model_kind: String,
    pub mode: InteractionMode,
    pub slot_label: String,
    pub weekend: bool,
    pub dead_zone: bool,
    pub guest_until_ms: Option<i64>,
    pub lockdown: Option<LockdownInfo>,
    pub strikes_last_hour: u32,
    pub fast_sampling: bool,
    pub keystrokes_total: u64,
    pub sessions: u32,
    pub hw_label: String,
    pub agent_connected: bool,
    pub secure_input_paused: bool,
    pub alerts_configured: bool,
    pub history: Vec<(i64, f32)>,
    /// Locking enabled by the owner (false = monitor-only, the default).
    #[serde(default)]
    pub protection_enabled: bool,
    /// Emergency off switch present (DISABLE file in the state directory).
    #[serde(default)]
    pub forced_off: bool,
    #[serde(default)]
    pub step_up_available: bool,
    /// Locks that monitor-only mode *would* have performed in the last 24 h.
    #[serde(default)]
    pub would_locks_24h: u32,
    /// Real locks in the last 30 minutes (safety limit: 3).
    #[serde(default)]
    pub locks_last_30min: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub progress: [[f32; 8]; 2],
    pub activity: [[u32; 8]; 2],
    pub keystrokes: u64,
    pub sessions: u32,
    pub slots_covered: usize,
    pub stage: Stage,
    pub target_windows_per_slot: u32,
    pub next_stage_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum ServerMsg {
    Welcome { protocol: u32 },
    Commands(Vec<AgentCommand>),
    Status(Box<StatusReport>),
    AuditLog(Vec<AuditEntry>),
    Calibration(Box<CalibrationReport>),
    OtpResult { ok: bool, message: String },
    Ok { message: String },
    Error { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_with_unknown_features_roundtrips() {
        let mut v = vec![0.5f32; crate::ml::features::FEATURE_DIM];
        v[3] = f32::NAN;
        let w = WindowFeatures {
            start_us: 0, end_us: 1, vector: v, keystrokes: 1, mouse_events: 0, clicks: 0, scrolls: 0,
            space_nav_frac: 0.0, fullscreen_frac: 0.0, switches_per_min: 0.0, bot: None,
        };
        let m = ClientMsg::Window { features: w, mode: InteractionMode::WorkActive, hw_profile: 0 };
        let s = serde_json::to_string(&m).unwrap();
        let back: ClientMsg = serde_json::from_str(&s).map_err(|e| format!("{e}: {s}")).unwrap();
        match back {
            ClientMsg::Window { features, .. } => assert!(features.vector[3].is_nan()),
            _ => panic!(),
        }
    }
}
