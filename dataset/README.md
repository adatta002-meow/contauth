# Dataset: 136M Keystrokes (Aalto University)

## Source

V. Dhakal, A. M. Feit, P. O. Kristensson and A. Oulasvirta, "Observations on typing from 136 million keystrokes," in *Proc. ACM CHI Conf. Human Factors in Computing Systems*, 2018, doi: 10.1145/3173574.3174220.

- Project page and download: <https://userinterfaces.aalto.fi/136Mkeystrokes/>
- Archive used: `Keystrokes.zip` (≈1.4 GB), downloaded directly from the project page
- Terms: free for non-commercial research use, with citation of the paper above

## Why the raw data is not in this repository

The dataset belongs to its authors and is distributed by Aalto University under its own terms. This repository therefore **does not redistribute** any raw keystroke files. Instead it contains:

- `evaluation/scripts/fetch_aalto.py`, which downloads exactly the files used, directly from the official source, using HTTP range requests (no full 1.4 GB download needed)
- `evaluation/scripts/prepare_pairs.py`, the exact preprocessing used
- the derived, aggregate results in `evaluation/results/`

## Sample used in the report

| Step | Count |
|---|---|
| Participant files retrieved (first 600 in archive order) | 600 |
| Excluded: small (6) or on-screen (4) keyboards | 10 |
| Participants analyzed (309 full + 281 laptop keyboards) | **590** |
| Keystroke records | 426,939 (426,814 map to a zone) |
| Feature windows produced by `cadenced replay` | 21,133 (median 33 per participant) |

Selection was by archive order only, with no filtering on typing behavior.

## Privacy

Only the `KEYCODE`, `PRESS_TIME` and `RELEASE_TIME` columns are read. The typed sentences and characters are never read or stored, so the evaluation handles the data exactly as the deployed system would.
