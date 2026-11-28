import { useCallback, useEffect, useState } from "react";
import { api, errorText } from "../api";
import type { AuditEntry, Severity } from "../types";

type Filter = "all" | "warn" | "crit";

const KIND_LABEL: Record<string, string> = {
  impostor_lock: "Intruder locked",
  watchdog_relock: "Watchdog re-lock",
  os_lock: "OS lock",
  os_lock_failed: "Lock failed",
  step_up: "Step-up",
  step_up_ok: "Step-up passed",
  guest_mode: "Guest mode",
  otp_verified: "OTP verified",
  otp_failed: "OTP failed",
  otp_exhausted: "OTP exhausted",
  lockdown_cleared: "Lockdown cleared",
  hardware: "Hardware",
  model_update: "Model update",
  stage_change: "Stage change",
  session_unlock: "Session unlock",
  service_start: "Service start",
  service_stop: "Service stop",
  agent_connected: "Agent online",
  agent_disconnected: "Agent offline",
  alert_skipped: "Alert not sent",
  recovery_otp: "Recovery code",
  ipc_refused: "IPC refused",
  settings: "Settings",
  lock: "Lock",
  retention: "Retention",
  fallback_lock_failed: "Fallback lock failed",
  agent_tamper: "Agent tampering",
  would_lock: "Would have locked",
  would_step_up: "Would have asked",
  protection: "Protection mode",
};

const SEV_CLASS: Record<Severity, string> = { Info: "sev-info", Warning: "sev-warn", Critical: "sev-crit" };

export default function AuditLog({ refreshKey }: { refreshKey: number }) {
  const [rows, setRows] = useState<AuditEntry[]>([]);
  const [filter, setFilter] = useState<Filter>("all");
  const [error, setError] = useState<string | null>(null);
  const [exhausted, setExhausted] = useState(false);

  const loadFirst = useCallback(async () => {
    try {
      const r = await api.auditLog(60);
      setRows(r);
      setExhausted(r.length < 60);
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    loadFirst();
  }, [loadFirst, refreshKey]);

  async function loadMore() {
    const last = rows[rows.length - 1];
    if (!last) return;
    try {
      const more = await api.auditLog(60, last.id);
      setRows((r) => [...r, ...more]);
      setExhausted(more.length < 60);
    } catch (e) {
      setError(errorText(e));
    }
  }

  const shown = rows.filter((r) => filter === "all" || (filter === "warn" ? r.severity !== "Info" : r.severity === "Critical"));

  return (
    <div className="audit">
      <div className="audit-toolbar">
        <div className="segmented" role="tablist">
          {(
            [
              ["all", "All"],
              ["warn", "Warnings"],
              ["crit", "Intrusions"],
            ] as [Filter, string][]
          ).map(([k, l]) => (
            <button key={k} role="tab" aria-selected={filter === k} className={filter === k ? "on" : ""} onClick={() => setFilter(k)}>
              {l}
            </button>
          ))}
        </div>
        <span className="muted small">Stored encrypted (SQLCipher AES-256) · never contains typed text</span>
      </div>
      {error && <div className="note note-bad">{error}</div>}
      <div className="audit-table" role="table">
        {shown.map((r) => (
          <div key={r.id} className={`audit-row ${SEV_CLASS[r.severity]}`} role="row">
            <span className="sev-dot" aria-label={r.severity} />
            <time className="mono small">{new Date(r.ts_ms).toLocaleString()}</time>
            <span className="audit-kind">{KIND_LABEL[r.kind] ?? r.kind}</span>
            <span className="audit-detail">{r.detail}</span>
            <span className="mono small audit-trust">{r.trust !== null ? r.trust.toFixed(0) : ""}</span>
          </div>
        ))}
        {shown.length === 0 && !error && <div className="muted empty">No events yet.</div>}
      </div>
      {!exhausted && rows.length > 0 && (
        <button className="btn btn-ghost" onClick={loadMore}>
          Load older events
        </button>
      )}
    </div>
  );
}
