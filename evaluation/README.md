# Evaluation

| File | Purpose |
|---|---|
| `scripts/fetch_aalto.py` | Range-download participant files and metadata from the official archive |
| `scripts/prepare_pairs.py` | Build `subject,keycode,press_ms,release_ms` CSV (typed text never read) |
| `scripts/zonemap.py` | Python mirror of the 8-zone mapping (used only for the entropy measurement) |
| `scripts/eval_aalto.py` | Per-owner EER (scaled-Manhattan detector, 2/3 enroll / 1/3 test, 200 impostors per owner, seed 1), ablations, key-level baseline, entropy |
| `scripts/figs.py`, `scripts/eqs.py` | Regenerate the report figures and equation images |
| `results/results.json` | All aggregate results reported in Chapter 4 |
| `results/per_subject.json` | Per-owner EERs (zone features and key-level baseline) |
| `figures/` | Result figures used in the report |

Feature windows themselves are produced by the deployed extractor: `cadenced replay` in `app/`.
