import { useEffect, useState } from "react";
import { api, errorText } from "./api";
import type { CalibrationReport, InteractionMode, StatusReport } from "./types";
import TrustGauge from "./components/TrustGauge";
import TrustChart from "./components/TrustChart";
import CalibrationGrid from "./components/CalibrationGrid";
import GuestModeCard from "./components/GuestModeCard";
import AuditLog from "./components/AuditLog";
import OtpDialog from "./components/OtpDialog";
import AlertSettings from "./components/AlertSettings";
import EnrollmentCard from "./components/EnrollmentCard";
import ProtectionCard from "./components/ProtectionCard";

const MODE_LABEL: Record<InteractionMode, string> = {
  WorkActive: "WORK_ACTIVE",
  CasualBrowse: "CASUAL_BROWSE",
  MediaNight: "MEDIA_NIGHT",
};

const STAGE_LABEL = { ColdStart: "Stage 1 · Cold start", Calibration: "Stage 2 · Calibration", Production: "Stage 3 · Production" };

function countdown(ms: number) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

export default function App() {
  const [status, setStatus] = useState<StatusReport | null>(null);
  const [calib, setCalib] = useState<CalibrationReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [otpDeadline, setOtpDeadline] = useState<number | null | undefined>(undefined);
  const [showOtp, setShowOtp] = useState(false);
  const [auditKey, setAuditKey] = useState(0);
  const [showSettings, setShowSettings] = useState(false);
  const [spanMin, setSpanMin] = useState(5);

  useEffect(() => {
    api.otpDeadline().then(setOtpDeadline).catch(() => setOtpDeadline(null));
  }, []);

  useEffect(() => {
    let alive = true;
    let tick = 0;
    const poll = async () => {
      try {
        const s = await api.status();
        if (!alive) return;
        setStatus(s);
        setError(null);
        if (tick % 10 === 0) setCalib(await api.calibration());
        if (tick % 5 === 0) setAuditKey((k) => k + 1);
      } catch (e) {
        if (alive) setError(errorText(e));
      }
      tick += 1;
    };
    poll();
    const t = setInterval(poll, 1000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // Launched by the agent with --otp: show only the code prompt, on top.
  if (otpDeadline) {
    return (
      <div className="otp-only">
        <OtpDialog deadlineMs={otpDeadline} title="Confirm it's you" onDone={() => window.close()} />
      </div>
    );
  }

  const now = status?.now_ms ?? Date.now();
  const guestActive = !!status?.guest_until_ms && status.guest_until_ms > now;
  const lockdown = status?.lockdown ?? null;

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <svg viewBox="0 0 24 24" className="logo" aria-hidden>
            <path d="M12 2 4 5v6c0 5 3.4 9.3 8 11 4.6-1.7 8-6 8-11V5l-8-3Z" fill="none" stroke="currentColor" strokeWidth="1.6" />
            <path d="M7 12.5h2l1.5-3 3 6 1.5-3h2" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <div>
            <div className="brand-name">Cadence Guard</div>
            <div className="brand-sub">Continuous behavioural authentication</div>
          </div>
        </div>
        <div className="chips">
          {status && <span className="chip">{STAGE_LABEL[status.stage]}</span>}
          {status && <span className="chip chip-dim">{status.model_kind}</span>}
          <span className={`chip ${status?.agent_connected ? "chip-ok" : "chip-bad"}`}>
            <span className={`dot ${status?.agent_connected ? "dot-ok" : "dot-bad"}`} />
            {error ? "Service unreachable" : status?.agent_connected ? "Monitoring" : "Agent offline"}
          </span>
        </div>
      </header>

      {error && <div className="banner banner-bad">Cannot reach the Cadence Guard service: {error}</div>}

      {lockdown && (
        <div className={`banner ${lockdown.level >= 3 ? "banner-bad" : "banner-warn"}`}>
          <div>
            <b>Strike {lockdown.level} of 3</b> —{" "}
            {lockdown.until_ms > now ? `hard cooldown ${countdown(lockdown.until_ms - now)} remaining` : "cooldown finished"}
            {lockdown.requires_otp && !lockdown.otp_verified && " · one-time code required"}
            {lockdown.otp_verified && " · code verified"}
          </div>
          {status?.alerts_configured && (!lockdown.otp_verified || lockdown.level === 1) && (
            <button className="btn btn-light" onClick={() => setShowOtp(true)}>
              Enter code
            </button>
          )}
        </div>
      )}

      {status && (
        <section className="card card-protection">
          <h3>Protection</h3>
          <ProtectionCard s={status} />
        </section>
      )}

      {status && (
        <main className="grid">
          <section className="card card-gauge">
            <h3>Live trust</h3>
            <TrustGauge trust={status.trust} band={status.band} fastSampling={status.fast_sampling} paused={guestActive || status.stage === "ColdStart" || !status.protection_enabled || status.forced_off} />
          </section>

          <section className="card card-chart">
            <div className="card-head">
              <h3>Trust history</h3>
              <div className="card-head-right">
                <span className="muted small">{status.strikes_last_hour} strike(s) in the last hour</span>
                <div className="segmented segmented-sm" role="tablist" aria-label="Chart span">
                  {[1, 5].map((m) => (
                    <button key={m} role="tab" aria-selected={spanMin === m} className={spanMin === m ? "on" : ""} onClick={() => setSpanMin(m)}>
                      {m} min
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <TrustChart history={status.history} nowMs={now} spanMs={spanMin * 60_000} />
            <div className="legend">
              <span><i className="lg lg-ok" />80–100 trusted</span>
              <span><i className="lg lg-drift" />50–79 drift</span>
              <span><i className="lg lg-warn" />25–49 step-up</span>
              <span><i className="lg lg-bad" />0–24 lock</span>
            </div>
          </section>

          <section className="card card-context">
            <h3>Context</h3>
            <dl className="kv">
              <dt>Time slot</dt>
              <dd>
                {status.slot_label} · {status.weekend ? "weekend" : "weekday"}
                {status.dead_zone && <span className="pill pill-warn">dead zone</span>}
              </dd>
              <dt>Interaction mode</dt>
              <dd className="mono">{MODE_LABEL[status.mode]}</dd>
              <dt>Peripherals</dt>
              <dd>{status.hw_label}</dd>
              <dt>Password fields</dt>
              <dd>{status.secure_input_paused ? <span className="pill pill-drift">capture paused</span> : "not focused"}</dd>
              <dt>Keystrokes learned</dt>
              <dd className="mono">{status.keystrokes_total.toLocaleString()}</dd>
              <dt>Owner alerts</dt>
              <dd>{status.alerts_configured ? "configured" : <span className="pill pill-warn">not configured</span>}</dd>
            </dl>
          </section>

          <section className="card card-guest">
            <GuestModeCard guestUntil={status.guest_until_ms} nowMs={now} agentConnected={status.agent_connected} />
          </section>

          {status.stage === "ColdStart" && (
            <section className="card card-wide">
              <h3>Speed up enrollment</h3>
              <EnrollmentCard keystrokes={status.keystrokes_total} stage={status.stage} />
            </section>
          )}

          {calib && (
            <section className="card card-wide">
              <h3>8-slot circadian calibration</h3>
              <CalibrationGrid report={calib} currentSlot={status.slot_label} weekend={status.weekend} />
            </section>
          )}

          <section className="card card-wide">
            <h3>Intruder audit log</h3>
            <AuditLog refreshKey={auditKey} />
          </section>

          <section className="card card-wide">
            <button className="collapser" aria-expanded={showSettings} onClick={() => setShowSettings((v) => !v)}>
              <h3>Out-of-band alerts</h3>
              <span>{showSettings ? "▾" : "▸"}</span>
            </button>
            {showSettings && <AlertSettings configured={status.alerts_configured} />}
          </section>
        </main>
      )}

      {showOtp && (
        <OtpDialog
          deadlineMs={null}
          title="Owner verification"
          onDone={() => setShowOtp(false)}
          onClose={() => setShowOtp(false)}
        />
      )}

      <footer className="footer">
        No characters are ever recorded — keys are reduced to 8 spatial zones inside the OS hook. All data stays on this device.
      </footer>
    </div>
  );
}
