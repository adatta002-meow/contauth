import { useState } from "react";
import { api, errorText } from "../api";
import type { StatusReport } from "../types";

function Check({ ok, label, hint }: { ok: boolean; label: string; hint?: string }) {
  return (
    <li className={ok ? "chk ok" : "chk"}>
      <span aria-hidden>{ok ? "✓" : "○"}</span>
      <div>
        <div>{label}</div>
        {!ok && hint && <div className="muted small">{hint}</div>}
      </div>
    </li>
  );
}

export default function ProtectionCard({ s }: { s: StatusReport }) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const on = s.protection_enabled && !s.forced_off;
  const live = on && s.step_up_available;
  const canEnable = !s.forced_off && s.step_up_available && s.agent_connected;

  async function set(enabled: boolean) {
    setBusy(true);
    setMsg(null);
    try {
      setMsg({ ok: true, text: await api.setProtection(enabled) });
    } catch (e) {
      setMsg({ ok: false, text: errorText(e) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="protection">
      {s.forced_off && (
        <div className="note note-bad">
          Emergency off switch is active — Cadence Guard will not lock. Remove it with <code>cadenced enable</code> (administrator).
        </div>
      )}
      <div className="prot-head">
        <div>
          <div className={`prot-mode ${live ? "live" : "safe"}`}>{live ? "Locking enabled" : on ? "Locking paused" : "Monitor-only"}</div>
          <div className="muted small">
            {live
              ? "Cadence Guard may lock the screen when someone else is using this computer."
              : on
                ? "Locking is on but paused because Windows Hello / Touch ID is not available."
                : "Cadence Guard watches and learns but never locks. It records what it would have done, so you can judge it first."}
          </div>
        </div>
        {on ? (
          <button className="btn" disabled={busy} onClick={() => set(false)}>
            Turn off locking
          </button>
        ) : (
          <button className="btn btn-primary" disabled={busy || !canEnable} onClick={() => set(true)}>
            Turn on locking
          </button>
        )}
      </div>

      <div className="prot-grid">
        <ul className="checklist">
          <Check
            ok={s.step_up_available}
            label="Windows Hello / Touch ID set up"
            hint="Required. Settings › Accounts › Sign-in options › PIN (Windows) or Touch ID (Mac)."
          />
          <Check ok={s.stage === "Production"} label="Profile fully calibrated" hint="Recommended before locking: keep using the computer normally." />
          <Check ok={s.alerts_configured} label="E-mail alerts set up (optional)" hint="Without e-mail, no unlock code is ever required." />
          <Check ok={s.would_locks_24h === 0} label="No false alarms in the last 24 h" hint={`It would have locked ${s.would_locks_24h} time(s). Wait until this stays at 0 while only you use the computer.`} />
        </ul>
        <div className="prot-stats">
          <div>
            <b>{s.would_locks_24h}</b>
            <span>would-lock events (24 h)</span>
          </div>
          <div>
            <b>{s.locks_last_30min}/3</b>
            <span>locks in last 30 min</span>
          </div>
        </div>
      </div>

      <details className="safety">
        <summary>Safety guarantees</summary>
        <ul>
          <li>Never locks unless you turned locking on and Windows Hello / Touch ID works.</li>
          <li>At most 3 automatic locks in 30 minutes — then it switches itself back to monitor-only.</li>
          <li>No behaviour-based lock for 2 minutes after you unlock.</li>
          <li>Never re-locks more than twice in one cooldown, and never demands an e-mail code unless e-mail is set up.</li>
          <li>Changing keyboard language never triggers a check.</li>
          <li>
            Emergency off switch: <code>cadenced disable</code> as administrator, or start Windows in Safe Mode — the service does not run
            there.
          </li>
          <li>Your normal login password always unlocks the computer.</li>
        </ul>
      </details>
      {msg && <div className={`note ${msg.ok ? "note-ok" : "note-bad"}`}>{msg.text}</div>}
    </div>
  );
}
