# ContAUTH — Cadence Guard

**Continuous Authentication for Web Sessions Using Behavioral Biometrics and Zero Trust Controls**

CSE400C Capstone Project · Department of Computer Science and Engineering · East West University, Dhaka, Bangladesh

| Team | ID |
|---|---|
| Amit Datta | 2022-2-60-002 |
| Dina Mandol | 2023-1-60-153 |
| Abid Hossain Asif | 2022-1-60-042 |

**Supervisor:** Dr. Md. Hasanul Ferdaus, Assistant Professor, Department of CSE, East West University

---

## What it is

Cadence Guard is a cross-platform (Windows and macOS) service that keeps checking, while you work, that the person at the keyboard and mouse is still the device owner. It protects the desktop session and every signed-in web session in its browser, following zero-trust principles of continuous verification and graded response.

- **Zero-keylogger by design.** Inside the OS input hook, every key is reduced to one of 8 keyboard zones and the key code is discarded. No component can record what you type.
- **Four behavioral dimensions.** Keystroke dynamics, mouse kinematics, error recovery and application-switching cadence: 56 features per window, conditioned on an 8-slot time-of-day model.
- **On-device learning.** Isolation Forest and LOF first, then a 1D-CNN + Bi-GRU embedding (ONNX). Nothing leaves the device.
- **Trust score and safe response.** An EWMA trust score (0–100) drives step-up (Windows Hello / Touch ID) and locking. Every lock passes through one rate-limited safety gate.
- **Encrypted.** SQLCipher vault with its key sealed by DPAPI / Keychain; processes talk over a Noise_NK encrypted channel.

## Download the app

| Platform | Download |
|---|---|
| Windows 10/11 (x64) | [**CadenceGuard-Windows-x64.exe**](https://github.com/adatta002-meow/contauth/raw/main/downloads/CadenceGuard-Windows-x64.exe): single-file installer, accept the administrator prompt |
| Windows + macOS bundle | [**CadenceGuard-Windows-macOS.zip**](https://github.com/adatta002-meow/contauth/raw/main/downloads/CadenceGuard-Windows-macOS.zip): includes the macOS build-and-install scripts (the macOS app must be built on a Mac; see below) |

SHA-256 checksums are in [`downloads/SHA256SUMS.txt`](downloads/SHA256SUMS.txt).

> **Safety:** a fresh install runs in **monitor-only** mode and never locks. Protection turns on only after you enable it and confirm with Windows Hello / Touch ID. Emergency off switch: `cadenced disable`, or create a file named `DISABLE` in the state directory. The binaries are not code-signed, so Windows SmartScreen and macOS Gatekeeper will warn on first run.

## Key results (590 real typists, public dataset)

| Measure | Result |
|---|---|
| Information discarded per keystroke by the 8-zone mapping | **1.92 of 4.47 bits** (426,814 real keystrokes) |
| Mean EER, 1 window (≈35 keystrokes) | **13.7%** (key-level baseline: 43.2%) |
| Mean EER, 3 windows | **9.3%** (baseline: 38.6%) |
| Mean EER, 5 windows (≈175 keystrokes) | **6.2%** (baseline: 33.6%) |
| Automated tests | 55 passing |
| Service idle footprint | ≈11.5 MB RAM, ≈0% CPU |

EER = equal error rate (lower is better). These numbers measure the privacy-preserving zone representation with a scaled-Manhattan detector under short enrollment. The full deployed pipeline has **not** yet been evaluated on real users; see Chapter 5 of the report.

## Previous version (Capstone B)

The earlier Capstone B (CSE400B) web application (Flask + SQLite, browser capture, CMU keystroke benchmark) that used to live in this repository is preserved unchanged on the [`capstone-b`](https://github.com/adatta002-meow/contauth/tree/capstone-b) branch.

## Repository layout

```
app/          Cadence Guard source (Rust workspace + Tauri/React dashboard + installers)
  crates/cadence-core       OS-independent core: zones, features, ML, trust, strikes, IPC
  crates/cadence-platform   Windows hooks / macOS event tap, step-up, key stores
  crates/cadenced           service + agent binary, vault, ONNX, CLI
  ui/                       Tauri v2 + React dashboard
  installer/                single-file Windows installer
  packaging/                macOS (.dmg build, LaunchDaemon) and Windows scripts
  tools/train_embedding.py  offline embedding training
evaluation/   real-data evaluation: scripts, results (JSON) and figures
dataset/      dataset provenance and download instructions (raw data not redistributed)
report/       CSE400C report (PDF + Word), figures and the report generator
downloads/    ready-to-run Windows installer and Windows + macOS bundle
```

## Build from source

```bash
cd app
cargo test -p cadence-core -p cadence-platform -p cadenced   # 55 tests
cargo build --release -p cadenced                            # service/agent binary
cd ui && npm install && npm run tauri build                  # dashboard
# macOS package (on a Mac):  packaging/macos/build-dmg.sh
```

## Reproduce the evaluation

```bash
pip install remotezip numpy matplotlib
python3 evaluation/scripts/fetch_aalto.py data/aalto 600            # range-download 600 participants
python3 evaluation/scripts/prepare_pairs.py data/aalto data/aalto/aalto_pairs.csv
app/target/release/cadenced replay data/aalto/aalto_pairs.csv data/aalto/zones \
    --subject subject --keycode keycode --press press_ms --release release_ms
python3 evaluation/scripts/eval_aalto.py data/aalto                  # writes results.json
```

The evaluation uses a fixed random seed, so re-running it reproduces the numbers above.

## Dataset

Real typing data from the public **136M Keystrokes** dataset (Dhakal *et al.*, CHI 2018), Aalto University: <https://userinterfaces.aalto.fi/136Mkeystrokes/>. See [`dataset/README.md`](dataset/README.md) for provenance, sampling and licence terms.

## Report

- [`report/CSE400C_Report_ContAUTH.pdf`](report/CSE400C_Report_ContAUTH.pdf) — 44 pages, EWU CSE400C template, 36 IEEE references
- [`report/CSE400C_Report_ContAUTH.docx`](report/CSE400C_Report_ContAUTH.docx) — editable Word version
