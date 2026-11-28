import { useEffect, useRef, useState } from "react";
import { api, errorText } from "../api";

interface Props {
  deadlineMs: number | null;
  title: string;
  onDone: () => void;
  onClose?: () => void;
}

export default function OtpDialog({ deadlineMs, title, onDone, onClose }: Props) {
  const [digits, setDigits] = useState<string[]>(Array(6).fill(""));
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(Date.now());
  const refs = useRef<(HTMLInputElement | null)[]>([]);

  useEffect(() => {
    refs.current[0]?.focus();
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, []);

  const remaining = deadlineMs ? Math.max(0, Math.ceil((deadlineMs - now) / 1000)) : null;

  function setDigit(i: number, v: string) {
    const clean = v.replace(/\D/g, "");
    if (clean.length > 1) {
      const next = clean.slice(0, 6).split("");
      setDigits([...next, ...Array(6 - next.length).fill("")]);
      refs.current[Math.min(next.length, 5)]?.focus();
      return;
    }
    const d = [...digits];
    d[i] = clean;
    setDigits(d);
    if (clean && i < 5) refs.current[i + 1]?.focus();
  }

  async function submit() {
    const code = digits.join("");
    if (code.length !== 6) return;
    setBusy(true);
    try {
      const r = await api.verifyOtp(code);
      setMsg({ ok: r.ok, text: r.message });
      if (r.ok) setTimeout(onDone, 900);
      else setDigits(Array(6).fill(""));
    } catch (e) {
      setMsg({ ok: false, text: errorText(e) });
    } finally {
      setBusy(false);
      refs.current[0]?.focus();
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="otp-title">
      <div className="modal">
        <div className="modal-icon" aria-hidden>
          ⛨
        </div>
        <h2 id="otp-title">{title}</h2>
        <p className="muted">Enter the 6-digit code sent to your registered e-mail. Codes expire after 10 minutes and allow 5 attempts.</p>
        <form
          className="otp-inputs"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          {digits.map((d, i) => (
            <input
              key={i}
              ref={(el) => (refs.current[i] = el)}
              value={d}
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              aria-label={`Digit ${i + 1}`}
              onChange={(e) => setDigit(i, e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Backspace" && !digits[i] && i > 0) refs.current[i - 1]?.focus();
              }}
            />
          ))}
          <button type="submit" hidden />
        </form>
        {remaining !== null && (
          <div className={`otp-timer ${remaining <= 10 ? "urgent" : ""}`}>
            {remaining > 0 ? `Device re-locks in ${remaining} s` : "Time is up — the device is being re-locked"}
          </div>
        )}
        {msg && <div className={`note ${msg.ok ? "note-ok" : "note-bad"}`}>{msg.text}</div>}
        <div className="modal-actions">
          {onClose && (
            <button className="btn btn-ghost" onClick={onClose}>
              Close
            </button>
          )}
          <button className="btn btn-primary" disabled={busy || digits.join("").length !== 6} onClick={submit}>
            Verify code
          </button>
        </div>
      </div>
    </div>
  );
}
