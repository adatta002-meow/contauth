import { invoke } from "@tauri-apps/api/core";
import type { AlertConfig, AuditEntry, CalibrationReport, OtpResult, StatusReport } from "./types";

export const api = {
  status: () => invoke<StatusReport>("get_status"),
  calibration: () => invoke<CalibrationReport>("get_calibration"),
  auditLog: (limit: number, beforeId?: number) =>
    invoke<AuditEntry[]>("get_audit_log", { limit, beforeId: beforeId ?? null }),
  setProtection: (enabled: boolean) => invoke<string>("set_protection", { enabled }),
  setGuestMode: (enable: boolean, minutes: number) => invoke<string>("set_guest_mode", { enable, minutes }),
  verifyOtp: (code: string) => invoke<OtpResult>("verify_otp", { code }),
  configureAlerts: (config: AlertConfig) => invoke<string>("configure_alerts", { config }),
  sendTestAlert: () => invoke<string>("send_test_alert"),
  otpDeadline: () => invoke<number | null>("otp_deadline"),
};

export function errorText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : JSON.stringify(e);
}
