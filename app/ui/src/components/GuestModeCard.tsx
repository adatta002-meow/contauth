import { useState } from "react";
import { api, errorText } from "../api";

function fmtRemaining(ms: number) {
  const s = Math.max(0, Math.round(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return h > 0 ? `${h} h ${m} min` : `${m} min ${s % 60} s`;
}

export default function GuestModeCard({ guestUntil, nowMs, agentConnected }: { guestUntil: number | null; nowMs: number; agentConnected: boolean }) {
  const [minutes, setMinutes] = useState(30);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const active = guestUntil !== null && guestUntil > nowMs;

  async function toggle(enable: boolean) {
    setBusy(true);
    setMsg(null);
    try {
      setMsg(await api.setGuestMode(enable, minutes));
    } catch (e) {
      setMsg(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={`guest ${active ? "guest-on" : ""}`}>
      <div className="guest-head">
        <div>
          <div className="guest-title">Guest / Friend Mode</div>
          <div className="muted small">Pauses enforcement and model learning while someone else uses the computer.</div>
        </div>
        <span className={`pill ${active ? "pill-drift" : "pill-dim"}`}>{active ? "ON" : "OFF"}</span>
      </div>
      {active ? (
        <div className="guest-body">
          <div className="guest-remaining">
            Ends in <b>{fmtRemaining((guestUntil ?? 0) - nowMs)}</b>
          </div>
          <button className="btn" disabled={busy} onClick={() => toggle(false)}>
            End guest mode
          </button>
        </div>
      ) : (
        <div className="guest-body">
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} aria-label="Guest mode duration">
            {[15, 30, 60, 120, 240].map((m) => (
              <option key={m} value={m}>
                {m < 60 ? `${m} minutes` : `${m / 60} hour${m > 60 ? "s" : ""}`}
              </option>
            ))}
          </select>
          <button className="btn btn-primary" disabled={busy || !agentConnected} onClick={() => toggle(true)}>
            <span className="fp" aria-hidden>
              ◉
            </span>
            Enable with Touch ID / Windows Hello
          </button>
        </div>
      )}
      {msg && <div className="note">{msg}</div>}
    </div>
  );
}
