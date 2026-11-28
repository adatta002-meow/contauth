import { useMemo, useState } from "react";

// Original practice passages: varied letters, punctuation, numbers and corrections so
// every keyboard zone and the error-recovery features get sampled quickly.
const PASSAGES = [
  "Morning light spilled across the river as the ferry pulled away from the old dock. A few passengers checked their phones, while others watched the city slowly shrink behind them.",
  "Please send the revised budget by Thursday; the review meeting moved to 3:30 pm in room 214. Bring printed copies, because the projector has been unreliable all week.",
  "She typed quickly, paused, deleted half a sentence, and started again. Good writing rarely arrives in one pass — it is shaped by small corrections and second thoughts.",
  "Our quiz has 12 questions about planets, rivers and famous inventions. Which is larger: Jupiter or Saturn? How long is the Padma? Who built the first practical telephone?",
  "After the rain stopped, the market filled with vendors selling mangoes, lychees, fresh fish and hot tea. Children ran between the stalls, shouting and laughing.",
];

interface Props {
  keystrokes: number;
  stage: string;
}

export default function EnrollmentCard({ keystrokes, stage }: Props) {
  const [i, setI] = useState(0);
  const [text, setText] = useState("");
  const passage = PASSAGES[i % PASSAGES.length];
  const goal = 2000;
  const pct = Math.min(100, (keystrokes / goal) * 100);
  const matched = useMemo(() => {
    let n = 0;
    while (n < text.length && n < passage.length && text[n] === passage[n]) n++;
    return n;
  }, [text, passage]);

  if (stage !== "ColdStart") {
    return (
      <div className="enroll">
        <p className="muted small">
          Initial enrollment complete. The profile keeps adapting to you automatically from trusted activity and after successful
          step-up checks.
        </p>
      </div>
    );
  }

  return (
    <div className="enroll">
      <p className="muted small">
        Protection starts after about 2,000 keystrokes of normal use. Typing a few passages here gets you there in minutes. The text
        is never stored or sent anywhere — like all typing, it is reduced to timing and keyboard zones.
      </p>
      <div className="enroll-progress" aria-label="Enrollment progress">
        <div style={{ width: `${pct}%` }} />
      </div>
      <div className="muted small">
        {keystrokes.toLocaleString()} / {goal.toLocaleString()} keystrokes
      </div>
      <blockquote className="enroll-passage">
        <span className="done">{passage.slice(0, matched)}</span>
        <span>{passage.slice(matched)}</span>
      </blockquote>
      <textarea
        className="enroll-input"
        rows={3}
        value={text}
        placeholder="Type the passage above naturally — mistakes are fine, correct them as you usually would."
        spellCheck={false}
        autoComplete="off"
        onChange={(e) => setText(e.target.value)}
      />
      <div className="row-actions">
        <button
          className="btn"
          onClick={() => {
            setText("");
            setI((v) => v + 1);
          }}
        >
          Next passage
        </button>
      </div>
    </div>
  );
}
