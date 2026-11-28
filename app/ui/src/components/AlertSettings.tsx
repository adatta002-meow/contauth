import { useState } from "react";
import { api, errorText } from "../api";
import type { AlertConfig } from "../types";

export default function AlertSettings({ configured }: { configured: boolean }) {
  const [cfg, setCfg] = useState<AlertConfig>({
    smtp_host: "",
    smtp_port: 587,
    username: "",
    password: "",
    from: "",
    to: "",
    starttls: true,
  });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const set = <K extends keyof AlertConfig>(k: K, v: AlertConfig[K]) => setCfg((c) => ({ ...c, [k]: v }));

  async function run(fn: () => Promise<string>) {
    setBusy(true);
    setMsg(null);
    try {
      setMsg({ ok: true, text: await fn() });
    } catch (e) {
      setMsg({ ok: false, text: errorText(e) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="alerts"
      onSubmit={(e) => {
        e.preventDefault();
        run(() => api.configureAlerts({ ...cfg, password: cfg.password ? cfg.password : null }));
      }}
    >
      <p className="muted small">
        Out-of-band intruder alerts with a one-time code are sent through <b>your own</b> SMTP account (use an app password). This is the
        only network traffic Cadence Guard makes; it carries no behavioural data. Changing these settings requires biometric step-up.
      </p>
      <div className="form-grid">
        <label>
          SMTP host
          <input value={cfg.smtp_host} onChange={(e) => set("smtp_host", e.target.value)} placeholder="smtp.example.com" required />
        </label>
        <label>
          Port
          <input type="number" value={cfg.smtp_port} onChange={(e) => set("smtp_port", Number(e.target.value))} min={1} max={65535} />
        </label>
        <label>
          Username
          <input value={cfg.username} onChange={(e) => set("username", e.target.value)} autoComplete="username" />
        </label>
        <label>
          App password {configured && <span className="muted">(leave blank to keep)</span>}
          <input type="password" value={cfg.password ?? ""} onChange={(e) => set("password", e.target.value)} autoComplete="new-password" />
        </label>
        <label>
          From
          <input type="email" value={cfg.from} onChange={(e) => set("from", e.target.value)} placeholder="guard@example.com" required />
        </label>
        <label>
          Send alerts to
          <input type="email" value={cfg.to} onChange={(e) => set("to", e.target.value)} placeholder="you@example.com" required />
        </label>
        <label className="check">
          <input type="checkbox" checked={cfg.starttls} onChange={(e) => set("starttls", e.target.checked)} />
          STARTTLS (port 587) — untick for implicit TLS (port 465)
        </label>
      </div>
      <div className="row-actions">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          Save alert settings
        </button>
        <button type="button" className="btn" disabled={busy || !configured} onClick={() => run(api.sendTestAlert)}>
          Send test e-mail
        </button>
      </div>
      {msg && <div className={`note ${msg.ok ? "note-ok" : "note-bad"}`}>{msg.text}</div>}
    </form>
  );
}
