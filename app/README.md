# Cadence Guard

Continuous behavioural-biometric authentication for Windows and macOS. Cadence Guard runs in the background, keeps checking that the person at the keyboard and mouse is the owner, and locks the session when it isn't. It never records typed characters.

> **Status.** This code is type-checked for `x86_64-pc-windows-msvc` and `aarch64-apple-darwin`. It is built and tested on Linux. It has **not** yet run on real Windows or macOS hardware. Check the items under [Validate on-device](#validate-on-device) before you rely on it.

---

## v0.3 safety redesign (after a real lock-out incident)

v0.2 could lock a user out repeatedly. It locked when Windows Hello wasn't set up, it treated a keyboard-language switch as new hardware, and it demanded an e-mail code that could never arrive. On a BitLocker PC with a failed-logon threshold, repeated sign-ins can push Windows into BitLocker recovery. v0.3 makes that impossible by design:

| Rule | Enforced in |
|---|---|
| **Monitor-only by default.** It learns and records *would-lock* events, but never locks or prompts until the owner turns locking on. | `Core::request_lock`, `protection_enabled` (vault) |
| **Turning locking on requires a successful Windows Hello / Touch ID check**, and locking pauses whenever Hello/Touch ID is unavailable. A check that can't be shown never causes a lock. | `SetProtection`, `StepUpPurpose::EnableProtection`, `enforcing()` |
| **Safety limit:** at most 3 automatic locks per 30 minutes. The next one is refused and locking switches itself off. | `MAX_LOCKS_PER_WINDOW` |
| **Unlock grace:** no behaviour-based lock for 2 minutes after the owner unlocks. | `UNLOCK_GRACE_MS` |
| **No lock loops:** at most 2 watchdog re-locks per cooldown. A one-time code is required only if e-mail alerts are configured. | `strike_engine.rs` (`MAX_RELOCKS_PER_LOCKDOWN`, `otp_deliverable`) |
| **Keyboard language is never "new hardware".** | `agent.rs::poll_devices` |
| **Emergency off switch:** `cadenced disable` (admin) creates `DISABLE` in the state dir, which blocks every lock within 1 s. Safe Mode also stops the service. | `run_watchdog`, `main.rs` |

**Before turning locking on, make sure you have your BitLocker recovery key** (aka.ms/myrecoverykey).

## Architecture

The spec asked for two processes. That can't work on either OS:

* A **Windows Service** runs in session 0. From there it can't install `WH_KEYBOARD_LL`/`WH_MOUSE_LL` hooks on the user's desktop, call `LockWorkStation` for that user, or show Windows Hello.
* A **macOS LaunchDaemon** can't create a session event tap or present LocalAuthentication.

So the same binary (`cadenced`) runs in two roles, and the UI is a third process:

```
┌──────────────────────────── user GUI session ────────────────────────────┐
│  cadenced agent (unprivileged)                 Cadence Guard UI (Tauri v2) │
│  • SetWindowsHookExW / CGEventTap              • live trust, calibration,  │
│  • key code → 8 zones *inside the callback*      guest mode, audit log,    │
│  • wait-free SPSC ring → 5 s feature windows     OTP prompt, alert setup   │
│  • LockWorkStation / SACLockScreenImmediate                                │
│  • Windows Hello / Touch ID step-up                                        │
└──────────────┬───────────────────────────────────────────┬────────────────┘
               │ Noise_NK_25519_ChaChaPoly_BLAKE2s          │ same channel
               │ over named pipe / Unix socket              │ (UI role)
┌──────────────┴────────────────── privileged ─────────────┴────────────────┐
│  cadenced service (LocalSystem service / root LaunchDaemon)                │
│  • SQLCipher vault (key sealed by DPAPI / System Keychain)                 │
│  • circadian context, IF + LOF, ONNX 1D-CNN+Bi-GRU, EWMA trust             │
│  • 3-strike engine + 1 Hz watchdog (persists across reboots)               │
│  • spawns/restarts the agent; session-0 lock fallback; SMTP alerts         │
└────────────────────────────────────────────────────────────────────────────┘
```

Raw events never leave the agent process. The only thing sent to the service is a 56-float window vector every 5 s (2 s while trust is drifting).

### Where each deliverable lives

| # | Deliverable | Files |
|---|---|---|
| 1 | Workspace | `Cargo.toml`, `crates/*/Cargo.toml`, `ui/src-tauri/Cargo.toml` |
| 2 | Input hooks | `crates/cadence-platform/src/hooks/{windows.rs,macos.rs,mod.rs}`, secure input: `windows/secure_input.rs`, `macos/mod.rs` |
| 3 | Features + circadian context | `crates/cadence-core/src/ml/features.rs`, `ml/context.rs` |
| 4 | ONNX + EWMA trust | `crates/cadence-core/src/ml/trust_engine.rs`, `ml/anomaly.rs` (IF/LOF), `crates/cadenced/src/ml/onnx.rs` |
| 5 | Vault, OS lock, strikes | `crates/cadenced/src/security/vault.rs`, `crates/cadence-core/src/security/{strike_engine.rs,otp.rs}`, lock: `cadence-platform/src/{windows,macos}/mod.rs` |
| 6 | Tauri bridge + dashboard | `ui/src-tauri/src/lib.rs`, `ui/src/App.tsx`, `ui/src/components/*` |
| – | Service/agent runtime | `crates/cadenced/src/runtime/{service.rs,agent.rs,ipc_server.rs}`, `src/main.rs` |
| – | Encrypted IPC | `crates/cadence-core/src/ipc/{transport.rs,protocol.rs}`, `cadence-platform/src/ipc_client.rs` |
| – | Embedding training | `tools/train_embedding.py` |
| – | Installers | `packaging/macos/*`, `packaging/windows/*` |

---

## Where this differs from the spec, and why

1. **Three processes, not two.** See the architecture section above.
2. **BadUSB isn't caught by `LLKHF_INJECTED`.** A BadUSB stick is a real HID keyboard, so its events aren't flagged as injected. The injected flags do reject software macros (`LLKHF_INJECTED`/`LLMHF_INJECTED` on Windows; on macOS, a non-HID event source or a posting PID). BadUSB is caught two other ways: (a) plugging in an unknown HID device forces a step-up, and (b) a detector flags inhumanly regular input: flight-time CV < 0.05, dwell σ < 1 ms, or zero-jitter constant-speed mouse strokes.
3. **The OTP is HMAC-SHA-256, not plain SHA-256.** A 6-digit code has only 10⁶ values, so a bare hash can be reversed instantly. Codes are stored as HMAC-SHA-256 with a 256-bit pepper kept inside the vault. Comparison is constant-time, codes expire after 10 min, and each allows 5 attempts.
4. **No "[Yes, That Was Me] / [No, Lock Device]" buttons.** Clickable buttons in an e-mail need a server the phone can reach, and this app has no cloud. The alert e-mail carries the OTP. "Yes" means entering the code in the on-device prompt. "No" means doing nothing: the device stays locked and further attempts escalate. If you want real buttons, you'll need to add a relay you control.
5. **macOS lock API.** `SACLockScreenImmediate` lives in the private `login.framework`, not SkyLight. It's loaded with `dlopen`. If it's missing, the fallback is `pmset displaysleepnow`.
6. **Windows has no global secure-input flag.** Password fields are detected by polling UI Automation's `IUIAutomationElement::CurrentIsPassword` at 10 Hz. If UIA can't start, capture **fails closed** (keystrokes paused).
7. **No pretrained embedding model is shipped.** I won't make up weights. Stage 3 runs the 1D-CNN+Bi-GRU once you train it on your own exported windows (see below). Until then Stage 3 enforces with Isolation Forest + LOF.
8. **Killing the agent counts as tampering.** On macOS the user can unload their own LaunchAgent. If the agent was online and disappears while the session is unlocked, the service locks right away (`agent_tamper`). During a strike lockdown, the service re-locks without the agent: `WTSDisconnectSession` on Windows, `launchctl asuser … lock-now` on macOS.
9. **The only network traffic** is the SMTP alert, sent through the user's own mail account and only once they've configured it. It carries no behavioural data. Changing alert settings requires a biometric step-up, so an intruder can't redirect alerts.

---

## v0.2 hardening: what each known limitation became

| Limitation | Fix | Where |
|---|---|---|
| No protection during cold start | Hard signals are enforced from the first minute: scripted input and any unknown keyboard/mouse after the baseline trigger a biometric step-up; failing it locks (no strike). Guided **enrollment** in the dashboard reaches the 2,000-keystroke threshold in minutes. | `trust_engine.rs` (Stage 1), `service.rs::on_device_change`, `EnrollmentCard.tsx` |
| False rejections (injury, new keyboard, tiredness) | **Drift recovery:** after a step-up that's answered within 20 s, the unusual windows from the minute before the prompt are learned, so the profile adapts instead of asking again. Windows answered late are not learned, so an intruder who walked away can't be learned by mistake. | `service.rs::adapt_after_verified_step_up` |
| Typing in another language looked like an impostor | The **keyboard layout / input language** is part of the context profile (e.g. `0409` English vs `0845` Bangla). Each layout gets its own baseline after one confirmation. | `cadence-platform` `keyboard_layout()`, `agent.rs::poll_devices` |
| Accuracy not measured | **`cadenced evaluate`** reports window-level EER, false locks/hour (owner stream through the real trust engine) and takeover lock rate / time-to-lock. **`cadenced replay`** converts recorded keystroke datasets (press/release or event logs with Windows VK codes) into the same feature windows, so you can measure on real people. | `ml/eval.rs`, `ml/replay.rs`, `runtime/tools.rs` |
| Never run on real Windows/macOS | **`cadenced selftest`** checks hooks, password-field detection, devices, layout, foreground app, lock-state query, Hello/Touch ID availability and the service connection on your machine (`--lock` also tests locking). A **GitHub Actions** workflow builds and tests on real `windows-latest` / `macos-latest` runners and publishes the installer. | `runtime/tools.rs`, `.github/workflows/ci.yml` |
| Hard to install | One-file **`CadenceGuard-Windows-x64.exe`**: elevates, installs to Program Files, registers the service, Start-menu shortcut, Settings › Apps uninstall entry. | `installer/` |

### Measuring accuracy

```sh
# your own data vs. consenting friends' exports
cadenced evaluate --owner me.csv --others friend1.csv friend2.csv --json report.json

# a public free-text keystroke dataset (check its column names first)
cadenced replay dataset.csv replayed/ --subject PARTICIPANT_ID --keycode KEYCODE --press PRESS_TIME --release RELEASE_TIME
cadenced evaluate --all replayed/          # leave-one-out: every person takes a turn as owner
```

Keyboard-only datasets measure only the keystroke and error components. Mouse and app features need exports from Cadence Guard itself.

### What still can't be fixed in code

* **Behavioural biometrics are probabilistic.** Two people with very similar habits, or brief mouse-only use, give less evidence. The system answers with a step-up rather than a lock, but it will never be as certain as a fingerprint. Use `evaluate` on your own data to pick settings you're comfortable with.
* **Some learning time is unavoidable.** Enrollment shortens it to minutes, not zero.
* **On-device behaviour still needs confirming** on your PC (`cadenced selftest`) or via the CI runners. I can't run Windows or macOS from this workspace.

## How it works

**Privacy boundary.** `zones::from_windows_vk` / `from_mac_keycode` run inside the hook callback. The key code is dropped and only one of 8 zones goes on: `LEFT_HOME, RIGHT_HOME, LEFT_TOP_BOT, RIGHT_TOP_BOT, MODIFIER, SPACE_ENTER, BACKSPACE_DEL, NAV_ARROWS`. Press and release are paired with an opaque sequence number. Capture pauses while a password field has focus.

**Features (56 dims per window)**, `features.rs`:

* **Keystrokes:** dwell per zone; release→press and press→press latency over 5 transition classes; rollover ratio. Everything is divided by the rolling 60 s median press→press interval to normalise for speed and fatigue.
* **Mouse:** speed mean and p90, acceleration, time-to-peak, accel/decel symmetry, trajectory efficiency, micro-jitter, click-hover latency, overshoot rate and snap-back angle.
* **Errors:** slip-zone histogram before Backspace, error-recognition latency, tap / hold / word-delete ratios.
* **Apps:** switches per minute, dwell, short-dwell (<5 s) fraction, keyboard-vs-click switching, share of file-manager/settings/terminal "recon" apps.

**Context**, `context.rs`: 8 three-hour slots × weekday/weekend, blended with Gaussian time weights (σ = 1.5 h). In a dead-zone slot (no history in a mature profile), trust starts at 55. A mode classifier picks WORK_ACTIVE, CASUAL_BROWSE or MEDIA_NIGHT. In MEDIA_NIGHT, keystroke-speed features are masked and idle decay is suspended. Each peripheral profile gets its own models.

**Stages**, `trust_engine.rs`:

| Stage | Entry condition | What happens |
|---|---|---|
| 1 | < 2,000 keystrokes | Collection only, never locks |
| 2 | ≥ 2,000 keystrokes | IF + LOF; step-up only (score floored at 25) |
| 3 | ≥ 10,000 keystrokes, ≥ 3 sessions, ≥ 3 slots | Embedding cosine against per-slot centroids (rolling 14 days) + IF/LOF, full enforcement |

**Trust.** `T ← α·100·S + (1−α)·T`, where α is up to 0.45 scaled by evidence.

| Score | Response |
|---|---|
| 80–100 | Invisible |
| 50–79 | 2 s windows |
| 25–49 | Step-up |
| 0–24 | Lock + strike |

The unit test `impostor_locked_within_15_seconds` checks that the lock lands inside 5–15 s.

**Containment.** The lock command goes out first. Then the ring buffer and the 30 s learning hold are discarded, learning freezes, the strike is recorded in SQLCipher, and an OTP plus alert e-mail are sent.

| Strike | Response |
|---|---|
| 1 | 2 min cooldown (owner OTP cancels it) |
| 2 | 5 min hard cooldown, then OS password + OTP |
| 3 | 15 min lockdown with a re-lock every 1 s, a recovery OTP and a critical alert |

Strikes older than 60 min drop off. Strike state survives reboots.

---

## Build

Prerequisites: Rust ≥ 1.87, Node ≥ 18. You also need Visual Studio Build Tools on Windows, or Xcode CLT on macOS.

```sh
# daemon (bundles SQLCipher; vendored OpenSSL avoids a system dependency)
cargo build --release -p cadenced --features vendored-openssl

# dashboard
cd ui && npm install && npm run tauri build
```

The Stage-3 model needs the ONNX Runtime shared library (`onnxruntime.dll` / `libonnxruntime.dylib`, version ≥ 1.20) from the official ONNX Runtime releases, placed in `vendor/`. The installers copy it next to `cadenced`. `ort` loads it dynamically, so nothing is downloaded at build time.

### macOS disk image (.dmg)

A `.dmg` can only be built on macOS: it needs Apple's SDK, `codesign` and `hdiutil`. You can build it two ways:

* **No Mac needed:** push this repository to GitHub. The `macos-release` job in `.github/workflows/ci.yml` runs on a free macOS runner. Download `CadenceGuard-macOS-dmg` from the run's *Artifacts*.
* **On any Mac:** run `packaging/macos/build-dmg.sh`. It produces `CadenceGuard-macOS-<version>.dmg`, a universal build for Apple Silicon and Intel.

The DMG contains `Cadence Guard.app` (dashboard, with the daemon embedded), an Applications shortcut, and `Install Cadence Guard.command`.

Without an Apple Developer ID the build is ad-hoc signed, so users right-click › Open the first time. For a Gatekeeper-clean download, set `APPLE_SIGNING_IDENTITY` plus `APPLE_ID` / `APPLE_TEAM_ID` / `APPLE_PASSWORD` (locally, or as repository secrets). The script then signs with the hardened runtime and notarizes.

### Install

* **macOS:** `sudo packaging/macos/install.sh`, then allow *Input Monitoring* for `cadenced`, and copy `Cadence Guard.app` to `/Applications`.
* **Windows** (elevated PowerShell): `packaging\windows\install.ps1`, then run the UI installer. Set up Windows Hello (PIN/face/fingerprint).

### Train the Stage-3 embedding (once you're in Stage 2 or later)

```sh
sudo cadenced export-training-data owner.csv          # real, verified windows from your vault
python tools/train_embedding.py --owner owner.csv [--others friend1.csv ...] --out embedding.onnx
sudo cp embedding.onnx "/Library/Application Support/CadenceGuard/models/"   # or C:\ProgramData\CadenceGuard\models\
```

With exports from other consenting people, training uses supervised contrastive loss and reports a held-out EER. With only the owner's data it uses a self-supervised objective, which separates people less well. The script verifies ONNX Runtime parity and latency after export.

---

## Verification done here

| Check | Result |
|---|---|
| `cargo test` (Linux) | **55 passed**, 0 failed. v0.3 adds: fresh install never locks/prompts, safety limit, unlock grace, kill switch, missing-Hello, enable-requires-verified-check, bounded relocks, no undeliverable OTP. Includes v0.2: cold-start bot/new-keyboard challenges, drift recovery (prompt vs stale step-up), EER/time-to-lock evaluation, dataset replay. Covers zones, ring buffer under concurrency, every feature family, bot detection, slot weights/dead zone, IF+LOF separation, owner-stays-trusted, impostor locked in 5–15 s, Stage 2 never locks, guest mode, centroid calibration, full strike ladder, OTP limits, Noise handshake + wrong-key rejection, SQLCipher vault (wrong key rejected, no plaintext header), and an end-to-end service test: impostor → lock first → strike → OTP → watchdog re-lock → persisted strike 3 |
| `cargo clippy` | Clean on Linux, Windows and macOS targets |
| Platform + Tauri crates | `cargo check` clean for Windows and macOS targets |
| Daemon on Windows/macOS | Type-checked with a temporary TLS-less config. Only the two TLS-gated `lettre` calls were unresolved, as expected; they compile with TLS on Linux |
| Live IPC smoke test | `crates/cadenced/examples/ipc_smoke.rs` against a running service: encrypted channel, role separation, guest-mode step-up, audit log |
| ONNX path | Training script → ONNX export → Rust `ort` load: 64-d L2-normalised output, worst-case 0.12 ms per inference (debug build). The model used was trained on a random-number fixture purely to exercise the code path; it is not a real model |
| Resources (Linux, release, service idle, ONNX not loaded) | 11.5 MB RSS, ~0 % CPU, 2 threads. Agent figures need measuring on target OSes |
| Frontend | `tsc --noEmit` + `vite build` clean |

### Validate on-device

* **Windows:**
  * The hook thread stays under `LowLevelHooksTimeout`.
  * UIA `IsPassword` covers browser and Electron password fields.
  * The Hello prompt shows up in front when parented to the foreground window.
  * `CreateProcessAsUserW` works after fast user switching.
* **macOS:**
  * Input Monitoring prompt and TCC persistence behave correctly.
  * `SACLockScreenImmediate` works on your macOS version.
  * LocalAuthentication works from a LaunchAgent.
  * System Keychain is accessible to the root daemon.
  * Code signing and notarization are done.
* **Budgets:** CPU < 1.5 % and RAM < 40 MB per process, measured with Activity Monitor / Process Explorer over a typing session.
* **False rejection rate:** tune it across your own days and nights before turning on Stage 3.
