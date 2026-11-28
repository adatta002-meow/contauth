import type { CalibrationReport, Stage } from "../types";

const SLOT_LABELS = ["00–03", "03–06", "06–09", "09–12", "12–15", "15–18", "18–21", "21–24"];
const STAGES: { key: Stage; title: string; desc: string }[] = [
  { key: "ColdStart", title: "Cold start", desc: "< 2,000 keys · silent collection" },
  { key: "Calibration", title: "Calibration", desc: "IF + LOF · soft step-up only" },
  { key: "Production", title: "Production", desc: "CNN + Bi-GRU · full enforcement" },
];

export default function CalibrationGrid({ report, currentSlot, weekend }: { report: CalibrationReport; currentSlot: string; weekend: boolean }) {
  const stageIdx = STAGES.findIndex((s) => s.key === report.stage);
  const current = SLOT_LABELS.findIndex((l) => l.replace("–", "-") === currentSlot);
  return (
    <div className="calibration">
      <ol className="stepper">
        {STAGES.map((s, i) => (
          <li key={s.key} className={i < stageIdx ? "done" : i === stageIdx ? "active" : ""}>
            <span className="step-num">{i + 1}</span>
            <div>
              <div className="step-title">{s.title}</div>
              <div className="step-desc">{s.desc}</div>
            </div>
          </li>
        ))}
      </ol>
      <div className="slot-grid" role="table" aria-label="Circadian calibration progress">
        <div className="slot-row slot-head" role="row">
          <span />
          {SLOT_LABELS.map((l) => (
            <span key={l} role="columnheader">
              {l}
            </span>
          ))}
        </div>
        {["Weekday", "Weekend"].map((rowName, w) => (
          <div className="slot-row" role="row" key={rowName}>
            <span className="slot-row-label">{rowName}</span>
            {report.progress[w].map((p, s) => {
              const isNow = s === current && (w === 1) === weekend;
              const count = report.activity[w][s];
              return (
                <div
                  key={s}
                  role="cell"
                  className={`slot-cell ${isNow ? "now" : ""} ${count === 0 ? "empty" : ""}`}
                  title={`${rowName} ${SLOT_LABELS[s]}: ${count} verified windows (${Math.round(p * 100)}%)`}
                >
                  <div className="slot-fill" style={{ height: `${Math.max(p * 100, count > 0 ? 6 : 0)}%` }} />
                  <span className="slot-pct">{Math.round(p * 100)}</span>
                </div>
              );
            })}
          </div>
        ))}
      </div>
      <div className="calib-stats">
        <div>
          <b>{report.keystrokes.toLocaleString()}</b>
          <span>keystrokes learned</span>
        </div>
        <div>
          <b>{report.sessions}</b>
          <span>sessions</span>
        </div>
        <div>
          <b>{report.slots_covered}/8</b>
          <span>time slots covered</span>
        </div>
      </div>
      <p className="hint">{report.next_stage_hint}</p>
    </div>
  );
}
