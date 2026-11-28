// Mirrors cadence-core::ipc::protocol (serde default representation).

export type Band = "Trusted" | "Drift" | "Suspicious" | "Impostor";
export type Stage = "ColdStart" | "Calibration" | "Production";
export type InteractionMode = "WorkActive" | "CasualBrowse" | "MediaNight";
export type Severity = "Info" | "Warning" | "Critical";

export interface LockdownInfo {
  level: number;
  until_ms: number;
  requires_otp: boolean;
  otp_verified: boolean;
}

export interface StatusReport {
  now_ms: number;
  trust: number;
  band: Band;
  stage: Stage;
  model_kind: string;
  mode: InteractionMode;
  slot_label: string;
  weekend: boolean;
  dead_zone: boolean;
  guest_until_ms: number | null;
  lockdown: LockdownInfo | null;
  strikes_last_hour: number;
  fast_sampling: boolean;
  keystrokes_total: number;
  sessions: number;
  hw_label: string;
  agent_connected: boolean;
  secure_input_paused: boolean;
  alerts_configured: boolean;
  history: [number, number][];
  protection_enabled: boolean;
  forced_off: boolean;
  step_up_available: boolean;
  would_locks_24h: number;
  locks_last_30min: number;
}

export interface CalibrationReport {
  progress: number[][];
  activity: number[][];
  keystrokes: number;
  sessions: number;
  slots_covered: number;
  stage: Stage;
  target_windows_per_slot: number;
  next_stage_hint: string;
}

export interface AuditEntry {
  id: number;
  ts_ms: number;
  kind: string;
  severity: Severity;
  trust: number | null;
  detail: string;
}

export interface AlertConfig {
  smtp_host: string;
  smtp_port: number;
  username: string;
  password: string | null;
  from: string;
  to: string;
  starttls: boolean;
}

export interface OtpResult {
  ok: boolean;
  message: string;
}
