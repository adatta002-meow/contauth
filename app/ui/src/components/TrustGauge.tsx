import type { Band } from "../types";

export const BAND_COLOR: Record<Band, string> = {
  Trusted: "var(--ok)",
  Drift: "var(--drift)",
  Suspicious: "var(--warn)",
  Impostor: "var(--bad)",
};

const BAND_LABEL: Record<Band, string> = {
  Trusted: "Trusted — invisible operation",
  Drift: "Drift detected — sampling every 2 s",
  Suspicious: "Suspicious — step-up requested",
  Impostor: "Impostor — containment",
};

// Semicircular gauge: angle 180° (score 0) → 0° (score 100).
function polar(cx: number, cy: number, r: number, score: number) {
  const a = Math.PI * (1 - score / 100);
  return [cx + r * Math.cos(a), cy - r * Math.sin(a)];
}

function arc(cx: number, cy: number, r: number, from: number, to: number) {
  const [x1, y1] = polar(cx, cy, r, from);
  const [x2, y2] = polar(cx, cy, r, to);
  return `M ${x1} ${y1} A ${r} ${r} 0 0 1 ${x2} ${y2}`;
}

interface Props {
  trust: number;
  band: Band;
  fastSampling: boolean;
  paused: boolean;
}

export default function TrustGauge({ trust, band, fastSampling, paused }: Props) {
  const t = Math.max(0, Math.min(100, trust));
  const color = paused ? "var(--muted)" : BAND_COLOR[band];
  const cx = 150;
  const cy = 140;
  const r = 110;
  return (
    <div className="gauge">
      <svg viewBox="0 0 300 165" role="img" aria-label={`Trust score ${t.toFixed(0)} of 100`}>
        <path d={arc(cx, cy, r, 0, 25)} className="gauge-zone" stroke="var(--bad)" />
        <path d={arc(cx, cy, r, 25, 50)} className="gauge-zone" stroke="var(--warn)" />
        <path d={arc(cx, cy, r, 50, 80)} className="gauge-zone" stroke="var(--drift)" />
        <path d={arc(cx, cy, r, 80, 100)} className="gauge-zone" stroke="var(--ok)" />
        <path d={arc(cx, cy, r - 18, 0, 100)} className="gauge-track" />
        {t > 0.5 && <path d={arc(cx, cy, r - 18, 0, t)} className="gauge-value" stroke={color} />}
        {[25, 50, 80].map((v) => {
          const [x1, y1] = polar(cx, cy, r + 6, v);
          const [x2, y2] = polar(cx, cy, r - 30, v);
          const [tx, ty] = polar(cx, cy, r + 18, v);
          return (
            <g key={v}>
              <line x1={x1} y1={y1} x2={x2} y2={y2} className="gauge-tick" />
              <text x={tx} y={ty} className="gauge-tick-label" textAnchor="middle" dominantBaseline="middle">
                {v}
              </text>
            </g>
          );
        })}
        <text x={cx} y={cy - 22} textAnchor="middle" className="gauge-value-text" fill={color}>
          {t.toFixed(0)}
        </text>
        <text x={cx} y={cy + 4} textAnchor="middle" className="gauge-caption">
          TRUST SCORE
        </text>
      </svg>
      <div className="gauge-band" style={{ color }}>
        {paused ? "Enforcement paused" : BAND_LABEL[band]}
      </div>
      <div className="gauge-sub">
        <span className={`dot ${fastSampling ? "dot-drift" : "dot-ok"}`} />
        Window {fastSampling ? "2 s (fast)" : "5 s"} · EWMA
      </div>
    </div>
  );
}
