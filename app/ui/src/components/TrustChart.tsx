interface Props {
  history: [number, number][];
  nowMs: number;
  spanMs: number;
}

const W = 600;
const H = 170;

export default function TrustChart({ history, nowMs, spanMs }: Props) {
  const t0 = nowMs - spanMs;
  const x = (t: number) => ((t - t0) / spanMs) * W;
  const y = (v: number) => H - (v / 100) * H;
  const pts = history.filter(([t]) => t >= t0);
  const line = pts.map(([t, v]) => `${x(t).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const area = pts.length > 1 ? `${x(pts[0][0])},${H} ${line} ${x(pts[pts.length - 1][0])},${H}` : "";
  return (
    <svg className="chart" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label="Trust score history">
      <defs>
        <linearGradient id="trustFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.35" />
          <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
        </linearGradient>
      </defs>
      <rect x="0" y={y(100)} width={W} height={y(80) - y(100)} className="zone zone-ok" />
      <rect x="0" y={y(80)} width={W} height={y(50) - y(80)} className="zone zone-drift" />
      <rect x="0" y={y(50)} width={W} height={y(25) - y(50)} className="zone zone-warn" />
      <rect x="0" y={y(25)} width={W} height={y(0) - y(25)} className="zone zone-bad" />
      {[80, 50, 25].map((v) => (
        <line key={v} x1="0" x2={W} y1={y(v)} y2={y(v)} className="chart-threshold" />
      ))}
      {area && <polygon points={area} fill="url(#trustFill)" />}
      {pts.length > 1 && <polyline points={line} className="chart-line" />}
      {pts.length === 0 && (
        <text x={W / 2} y={H / 2} textAnchor="middle" className="chart-empty">
          Waiting for the first 5-second window…
        </text>
      )}
    </svg>
  );
}
