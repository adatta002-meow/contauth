//! Privileged service: owns the vault, the trust engine, the strike engine and
//! the watchdog. Agents and UIs talk to it over the encrypted IPC channel.

use crate::runtime::ipc_server::{self, PeerIdentity, ServerStream};
use crate::security::alerts;
use crate::security::vault::Vault;
use cadence_core::ipc::protocol::*;
use cadence_core::ipc::transport::SecureChannel;
use cadence_core::ml::anomaly::{AnomalyModels, XorShift64};
use cadence_core::ml::context::{CircadianProfile, ContextSnapshot, InteractionMode, TimeSlot};
use cadence_core::ml::features::WindowFeatures;
use cadence_core::ml::trust_engine::*;
use cadence_core::now_ms;
use cadence_core::security::otp::{self, OtpCheck};
use cadence_core::security::strike_engine::{Enforcement, StrikeEngine, StrikeState};
use chrono::{Local, TimeZone};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use zeroize::Zeroizing;

pub const RETENTION_MS: i64 = 14 * 24 * 3600 * 1000;
const DEAD_ZONE_MIN_WINDOWS: u64 = 500;
const CALIBRATION_TARGET_PER_SLOT: u32 = 120;
const HISTORY_POINTS: usize = 300;
const AGENT_STALE_MS: i64 = 3_000;
const TRAIN_EVERY_SAMPLES: usize = 300;
/// Safety limit: at most this many automatic locks per [`LOCK_WINDOW_MS`]; exceeding it
/// switches protection off (monitor-only) so a misjudging model can never trap the owner.
pub const MAX_LOCKS_PER_WINDOW: usize = 3;
pub const LOCK_WINDOW_MS: i64 = 30 * 60_000;
/// After the owner unlocks, behaviour-based locks are suppressed for this long.
pub const UNLOCK_GRACE_MS: i64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockKind {
    Behaviour,
    Bot,
    StepUpFailed,
    Watchdog,
    Tamper,
}

/// Platform hooks the watchdog uses when the agent is not available.
pub trait Supervisor: Send {
    /// Make sure an agent is running in the active user session.
    fn ensure_agent(&mut self) {}
    /// Lock state of the active user session as seen from the service, if knowable.
    fn session_locked(&mut self) -> Option<bool> {
        None
    }
    /// Lock the active session without the agent's help.
    fn fallback_lock(&mut self) -> Result<(), String>;
    /// Whether a user is logged in at the console with an unlocked session
    /// (distinguishes a killed agent from a normal logout).
    fn user_session_active(&mut self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub state_dir: PathBuf,
    pub vault_path: PathBuf,
    pub model_path: PathBuf,
    /// Skip peer executable checks (development on non-target hosts only).
    pub dev_mode: bool,
}

struct PendingStepUp {
    purpose: StepUpPurpose,
    created_ms: i64,
}

struct Core {
    vault: Vault,
    engine: TrustEngine,
    policy: StagePolicy,
    strikes: StrikeEngine,
    profile: CircadianProfile,
    sessions: u32,
    learning: LearningBuffer,
    /// Recent windows that were *not* trusted; learned only if a prompt step-up confirms the owner.
    drift: VecDeque<PendingSample>,
    /// Owner opted in to locking (default false = monitor-only).
    protection: bool,
    /// Emergency off switch file present.
    forced_off: bool,
    step_up_available: bool,
    lock_times: VecDeque<i64>,
    would_locks: VecDeque<i64>,
    unlock_grace_until: i64,
    pending: VecDeque<AgentCommand>,
    mode: InteractionMode,
    hw_profile: u64,
    hw_label: String,
    known_hw: HashSet<u64>,
    agent_last_seen_ms: i64,
    agent_generation: u64,
    agent_armed: bool,
    session_locked: bool,
    secure_input: bool,
    idle_ms: i64,
    fast: bool,
    history: VecDeque<(i64, f32)>,
    step_ups: HashMap<u64, PendingStepUp>,
    next_step_up: u64,
    pending_alert_config: HashMap<u64, AlertConfig>,
    pepper: Zeroizing<[u8; 32]>,
    last_otp_prompt_deadline: i64,
    samples_since_train: usize,
    samples_since_profile_save: usize,
    guest_was_active: bool,
    last_lock_ms: i64,
}

pub struct Service {
    core: Mutex<Core>,
    noise_private: Zeroizing<Vec<u8>>,
    agent_exe: Option<PathBuf>,
    cfg: ServiceConfig,
}

fn local_now(ms: i64) -> chrono::DateTime<Local> {
    Local.timestamp_millis_opt(ms).single().unwrap_or_else(Local::now)
}

fn fmt_time(ms: i64) -> String {
    local_now(ms).format("%Y-%m-%d %H:%M:%S %Z").to_string()
}

impl Core {
    fn new(vault: Vault) -> Result<Self, String> {
        let profile: CircadianProfile = vault.get_meta("profile").ok().flatten().unwrap_or_default();
        let strikes: StrikeState = vault.get_meta("strikes").ok().flatten().unwrap_or_default();
        let sessions: u32 = vault.get_meta("sessions").ok().flatten().unwrap_or(0);
        let known_hw: HashSet<u64> = vault.get_meta("known_hw").ok().flatten().unwrap_or_default();
        let pepper = vault.secret32("otp_pepper").map_err(|e| e.to_string())?;
        let protection: bool = vault.get_meta("protection_enabled").ok().flatten().unwrap_or(false);
        let mut engine = TrustEngine::new(TrustConfig::default());
        if let Ok(Some(hws)) = vault.get_meta::<Vec<u64>>("model_profiles") {
            for hw in hws {
                if let Ok(Some(m)) = vault.get_meta::<AnomalyModels>(&format!("models:{hw}")) {
                    engine.set_models(hw, m);
                }
            }
        }
        Ok(Core {
            vault,
            engine,
            policy: StagePolicy::default(),
            strikes: StrikeEngine::new(strikes),
            profile,
            sessions,
            learning: LearningBuffer::new(30_000),
            drift: VecDeque::new(),
            protection,
            forced_off: false,
            step_up_available: false,
            lock_times: VecDeque::new(),
            would_locks: VecDeque::new(),
            unlock_grace_until: 0,
            pending: VecDeque::new(),
            mode: InteractionMode::CasualBrowse,
            hw_profile: 0,
            hw_label: "Built-in keyboard / trackpad".into(),
            known_hw,
            agent_last_seen_ms: 0,
            agent_generation: 0,
            agent_armed: false,
            session_locked: false,
            secure_input: false,
            idle_ms: 0,
            fast: false,
            history: VecDeque::with_capacity(HISTORY_POINTS),
            step_ups: HashMap::new(),
            next_step_up: 0,
            pending_alert_config: HashMap::new(),
            pepper,
            last_otp_prompt_deadline: 0,
            samples_since_train: 0,
            samples_since_profile_save: 0,
            guest_was_active: false,
            last_lock_ms: 0,
        })
    }

    fn audit(&self, kind: &str, sev: Severity, trust: Option<f32>, detail: &str) {
        if let Err(e) = self.vault.audit(now_ms(), kind, sev, trust, detail) {
            tracing::error!("audit write failed: {e}");
        }
        match sev {
            Severity::Critical => tracing::warn!(kind, detail, "audit"),
            _ => tracing::info!(kind, detail, "audit"),
        }
    }

    fn persist_strikes(&self) {
        if let Err(e) = self.vault.put_meta("strikes", &self.strikes.state) {
            tracing::error!("persisting strike state: {e}");
        }
    }

    fn persist_profile(&mut self) {
        let _ = self.vault.put_meta("profile", &self.profile);
        let _ = self.vault.put_meta("sessions", &self.sessions);
        self.samples_since_profile_save = 0;
    }

    fn recompute_stage(&mut self) {
        let st = self.policy.stage(self.profile.total_keystrokes(), self.sessions, self.profile.slots_covered(20));
        if st != self.engine.stage() {
            self.audit("stage_change", Severity::Info, None, &format!("{:?} → {:?}", self.engine.stage(), st));
            self.engine.set_stage(st);
        }
    }

    fn context(&self, now: i64) -> ContextSnapshot {
        ContextSnapshot::build(&local_now(now), self.mode, self.hw_profile, &self.profile, DEAD_ZONE_MIN_WINDOWS)
    }

    fn new_step_up(&mut self, purpose: StepUpPurpose, reason: String, now: i64) -> u64 {
        self.next_step_up += 1;
        let id = self.next_step_up;
        self.step_ups.retain(|_, p| now - p.created_ms < 120_000);
        self.step_ups.insert(id, PendingStepUp { purpose: purpose.clone(), created_ms: now });
        self.pending.push_back(AgentCommand::StepUp { id, reason, purpose });
        id
    }

    fn drain_learning(&mut self, now: i64) {
        let ready = self.learning.drain_ready(now);
        if ready.is_empty() {
            return;
        }
        for s in &ready {
            if let Err(e) = self.vault.insert_sample(s) {
                tracing::error!("storing sample: {e}");
                continue;
            }
            self.profile.record(s.slot, s.features.keystrokes);
            self.samples_since_train += 1;
            self.samples_since_profile_save += 1;
        }
        if self.samples_since_profile_save >= 20 {
            self.persist_profile();
        }
        self.recompute_stage();
    }

    /// Locking is live only when the owner enabled it, the off switch is absent and a
    /// biometric step-up is available (so a misjudgement can always be corrected).
    fn enforcing(&self) -> bool {
        self.protection && !self.forced_off && self.step_up_available
    }

    fn set_protection(&mut self, on: bool, why: &str, sev: Severity) {
        if self.protection != on {
            self.protection = on;
            let _ = self.vault.put_meta("protection_enabled", &on);
            self.audit("protection", sev, None, &format!("Locking {}: {why}", if on { "ENABLED" } else { "DISABLED (monitor-only)" }));
        }
        if !on {
            self.strikes.state.lockdown = None;
            self.persist_strikes();
            self.engine.set_enforcement_frozen(false);
        }
    }

    /// Single gate every automatic lock goes through. Returns whether a lock was issued.
    /// In monitor-only mode, and whenever a safety rule applies, it records what *would*
    /// have happened instead.
    fn request_lock(&mut self, kind: LockKind, why: &str, now: i64) -> bool {
        let refuse = |c: &mut Core, note: &str| {
            c.would_locks.retain(|&t| now - t < 24 * 3600 * 1000);
            c.would_locks.push_back(now);
            c.audit("would_lock", Severity::Info, Some(c.engine.trust()), &format!("{why} — not locked: {note}"));
            // Behave as if the owner unlocked again, so monitor-only data stays realistic.
            c.engine.on_locked();
            let ctx = c.context(now);
            c.engine.begin_session(&ctx);
            c.drift.clear();
            false
        };
        if !self.enforcing() {
            let note = if self.forced_off {
                "emergency off switch is active"
            } else if !self.protection {
                "monitor-only mode"
            } else {
                "Windows Hello / Touch ID unavailable"
            };
            return refuse(self, note);
        }
        if matches!(kind, LockKind::Behaviour | LockKind::Tamper) && now < self.unlock_grace_until {
            return refuse(self, "owner unlocked less than 2 minutes ago");
        }
        self.lock_times.retain(|&t| now - t < LOCK_WINDOW_MS);
        if self.lock_times.len() >= MAX_LOCKS_PER_WINDOW {
            self.set_protection(
                false,
                &format!("safety limit — {MAX_LOCKS_PER_WINDOW} locks within 30 minutes; the model may be misjudging you"),
                Severity::Critical,
            );
            return refuse(self, "safety limit reached; switched to monitor-only");
        }
        self.lock_times.push_back(now);
        self.pending.push_front(AgentCommand::DiscardBuffers);
        self.pending.push_front(AgentCommand::Lock { reason: why.to_string() });
        let n = self.learning.discard_all() + self.drift.len();
        self.drift.clear();
        self.engine.on_locked();
        self.last_lock_ms = now;
        self.audit(
            if kind == LockKind::Watchdog { "watchdog_relock" } else { "lock" },
            Severity::Warning,
            Some(self.engine.trust()),
            &format!("{why}; discarded {n} pending windows; locks in last 30 min: {}/{MAX_LOCKS_PER_WINDOW}", self.lock_times.len()),
        );
        true
    }

    fn lock_without_strike(&mut self, why: &str, now: i64) {
        self.request_lock(LockKind::StepUpFailed, why, now);
    }

    /// Impostor confirmed: lock (through the safety gate), escalate, alert.
    fn handle_impostor(&mut self, reason: LockReason, now: i64) {
        let (kind, text) = match &reason {
            LockReason::ImpostorConfirmed { trust } => (LockKind::Behaviour, format!("Impostor confirmed (trust {trust:.0})")),
            LockReason::BotInput(r) => (LockKind::Bot, format!("Injected / scripted input ({r})")),
            LockReason::StepUpFailed => (LockKind::StepUpFailed, "Step-up authentication failed".to_string()),
            LockReason::StepUpTimeout => (LockKind::StepUpFailed, "Step-up authentication not completed".to_string()),
        };
        if !self.request_lock(kind, &text, now) {
            return;
        }
        let alerts = matches!(self.vault.get_meta::<AlertConfig>("alerts"), Ok(Some(_)));
        let out = self.strikes.record_impostor(now, alerts);
        self.persist_strikes();
        self.engine.set_enforcement_frozen(true);
        let trust = self.engine.trust();
        self.audit(
            "impostor_lock",
            Severity::Critical,
            Some(trust),
            &format!(
                "{text}; strike {} of 3; cooldown {} min; one-time code required: {}",
                out.level,
                out.cooldown_ms / 60_000,
                out.requires_otp
            ),
        );
        if alerts {
            self.issue_otp_and_alert(out.level, out.cooldown_ms / 60_000, &text, Some(trust), now);
        }
    }

    fn issue_otp_and_alert(&mut self, level: u8, cooldown_min: i64, reason: &str, trust: Option<f32>, now: i64) {
        let (code, rec) = otp::issue(&self.pepper, "strike", now);
        if let Err(e) = self.vault.store_otp(&rec) {
            tracing::error!("storing OTP: {e}");
            return;
        }
        match self.vault.get_meta::<AlertConfig>("alerts") {
            Ok(Some(cfg)) => {
                let password = cfg.password.clone().unwrap_or_default();
                let alert = alerts::impostor_alert(level, cooldown_min, reason, trust, &code, &fmt_time(now));
                std::thread::spawn(move || match alerts::send(&cfg, &password, &alert) {
                    Ok(()) => tracing::info!("owner alert sent"),
                    Err(e) => tracing::error!("owner alert failed: {e}"),
                });
            }
            _ => {
                self.audit("alert_skipped", Severity::Warning, None, "No alert e-mail configured; OTP cannot be delivered out-of-band");
            }
        }
    }

    fn ensure_fresh_recovery_otp(&mut self, now: i64) {
        let needs = match self.vault.latest_otp("strike") {
            Ok(Some((_, r))) => r.consumed || now > r.expires_ms || r.attempts >= otp::OTP_MAX_ATTEMPTS,
            _ => true,
        };
        if needs {
            let level = self.strikes.state.lockdown.as_ref().map(|l| l.level).unwrap_or(1);
            self.audit("recovery_otp", Severity::Warning, None, &format!("Issued fresh recovery code for strike {level}"));
            self.issue_otp_and_alert(level, 0, "Recovery code requested after cooldown", None, now);
        }
    }

    /// Strike watchdog step with live lock state (from agent heartbeat or service-side query).
    fn enforce(&mut self, now: i64, session_locked: bool) -> Option<Enforcement> {
        if !self.enforcing() && self.strikes.state.lockdown.is_some() {
            self.strikes.state.lockdown = None;
            self.persist_strikes();
            self.engine.set_enforcement_frozen(false);
            self.audit("lockdown_cleared", Severity::Info, None, "Locking is off; cooldown cancelled");
        }
        let before = self.strikes.state.clone();
        let e = self.strikes.enforce(now, session_locked);
        if self.strikes.state != before {
            self.persist_strikes();
        }
        let in_lockdown = self.strikes.in_lockdown(now);
        self.engine.set_enforcement_frozen(in_lockdown);
        if before.lockdown.is_some() && self.strikes.state.lockdown.is_none() {
            self.audit("lockdown_cleared", Severity::Info, None, "Cooldown complete");
        }
        match &e {
            Enforcement::Allow => None,
            Enforcement::Relock { .. } => Some(e),
            Enforcement::RequireOtp { deadline_ms } => {
                if *deadline_ms != self.last_otp_prompt_deadline {
                    self.last_otp_prompt_deadline = *deadline_ms;
                    if self.strikes.remaining_ms(now) == 0 {
                        self.ensure_fresh_recovery_otp(now);
                    }
                    self.pending.push_back(AgentCommand::ShowOtpPrompt {
                        deadline_ms: *deadline_ms,
                        reason: "Enter the one-time code sent to your e-mail".into(),
                    });
                }
                Some(e)
            }
        }
    }

    // ------------------------------------------------------------------ agent

    fn on_window(&mut self, w: WindowFeatures, mode: InteractionMode, hw: u64) -> ServerMsg {
        let now = now_ms();
        self.mode = mode;
        self.hw_profile = hw;
        if self.strikes.in_lockdown(now) {
            // Containment: no scoring, no learning while a strike lockdown is active.
            return ServerMsg::Commands(self.pending.drain(..).collect());
        }
        let ctx = self.context(now);
        let d = self.engine.evaluate(&w, &ctx, now);
        if self.history.len() >= HISTORY_POINTS {
            self.history.pop_front();
        }
        self.history.push_back((now, d.trust));
        if d.fast_sampling != self.fast {
            self.fast = d.fast_sampling;
            self.pending.push_back(AgentCommand::SetSampling { fast: d.fast_sampling });
        }
        let sample = PendingSample { ts_ms: now, features: w, slot: ctx.slot, hw, mode, embedding: d.embedding.clone() };
        if d.learnable {
            self.learning.push(sample);
        } else if sample.features.bot.is_none() && self.engine.guest_until().is_none() {
            self.drift.retain(|s| now - s.ts_ms < 120_000);
            if self.drift.len() >= 24 {
                self.drift.pop_front();
            }
            self.drift.push_back(sample);
        }
        match d.action {
            Action::None => {}
            Action::StepUp { reason } => {
                let new_device = reason.starts_with("New input device");
                if self.enforcing() {
                    let purpose = if new_device { StepUpPurpose::NewDevice } else { StepUpPurpose::TrustDrift };
                    self.audit("step_up", Severity::Warning, Some(d.trust), &reason);
                    self.new_step_up(purpose, reason, now);
                } else {
                    // Monitor-only: never prompt; record what would have happened.
                    self.engine.cancel_step_up();
                    if new_device {
                        self.known_hw.insert(hw);
                        let _ = self.vault.put_meta("known_hw", &self.known_hw);
                    }
                    self.audit("would_step_up", Severity::Info, Some(d.trust), &reason);
                }
            }
            Action::Lock(r) => self.handle_impostor(r, now),
        }
        self.drain_learning(now);
        ServerMsg::Commands(self.pending.drain(..).collect())
    }

    #[allow(clippy::too_many_arguments)]
    fn on_heartbeat(
        &mut self,
        session_locked: bool,
        secure_input: bool,
        idle_ms: i64,
        mode: InteractionMode,
        dropped: u64,
        step_up_available: bool,
    ) -> ServerMsg {
        let now = now_ms();
        if self.step_up_available != step_up_available {
            self.step_up_available = step_up_available;
            if !step_up_available && self.protection {
                self.audit("protection", Severity::Warning, None, "Windows Hello / Touch ID unavailable — locking paused until it works again");
            }
        }
        let was_locked = self.session_locked;
        self.agent_last_seen_ms = now;
        self.agent_armed = true;
        self.session_locked = session_locked;
        self.secure_input = secure_input;
        self.idle_ms = idle_ms;
        self.mode = mode;
        if dropped > 0 {
            tracing::debug!(dropped, "agent ring buffer drops");
        }
        if was_locked && !session_locked {
            self.unlock_grace_until = now + UNLOCK_GRACE_MS;
            self.sessions = self.sessions.saturating_add(1);
            let ctx = self.context(now);
            self.engine.begin_session(&ctx);
            self.persist_profile();
            self.audit("session_unlock", Severity::Info, Some(self.engine.trust()), if ctx.dead_zone { "Dead-zone time slot: starting at reduced trust" } else { "" });
        }
        if let Some(Enforcement::Relock { reason }) = self.enforce(now, session_locked) {
            self.request_lock(LockKind::Watchdog, &reason, now);
        }
        if let Action::Lock(r) = self.engine.tick(now, idle_ms, mode) {
            self.handle_impostor(r, now);
        }
        let guest = self.engine.guest_until().is_some();
        if self.guest_was_active && !guest {
            self.audit("guest_mode", Severity::Info, None, "Guest mode expired; enforcement resumed");
        }
        self.guest_was_active = guest;
        self.drain_learning(now);
        ServerMsg::Commands(self.pending.drain(..).collect())
    }

    fn on_step_up_result(&mut self, id: u64, ok: bool, detail: String) -> ServerMsg {
        let now = now_ms();
        let Some(p) = self.step_ups.remove(&id) else {
            return ServerMsg::Commands(self.pending.drain(..).collect());
        };
        let unavailable = detail.starts_with("unavailable:");
        if unavailable {
            self.step_up_available = false;
        }
        match p.purpose {
            StepUpPurpose::EnableProtection => {
                if ok {
                    self.step_up_available = true;
                    self.unlock_grace_until = now + UNLOCK_GRACE_MS;
                    self.set_protection(true, "owner verified with Windows Hello / Touch ID", Severity::Info);
                } else {
                    self.audit("protection", Severity::Warning, None, &format!("Could not enable locking: {detail}"));
                }
            }
            StepUpPurpose::DisableProtection => {
                if ok {
                    self.set_protection(false, "turned off by the owner", Severity::Info);
                } else {
                    self.audit("protection", Severity::Warning, None, &format!("Turning locking off was not confirmed: {detail}"));
                }
            }
            StepUpPurpose::GuestMode { minutes } => {
                if ok {
                    let until = now + minutes.clamp(5, 240) as i64 * 60_000;
                    self.engine.set_guest(Some(until));
                    self.guest_was_active = true;
                    self.audit("guest_mode", Severity::Info, None, &format!("Guest mode on until {}", fmt_time(until)));
                } else {
                    self.audit("guest_mode", Severity::Warning, None, &format!("Guest mode refused: {detail}"));
                }
            }
            StepUpPurpose::TrustDrift | StepUpPurpose::NewDevice => {
                if ok {
                    if p.purpose == StepUpPurpose::NewDevice {
                        self.known_hw.insert(self.hw_profile);
                        let _ = self.vault.put_meta("known_hw", &self.known_hw);
                    }
                    self.engine.on_step_up_result(true);
                    let adapted = self.adapt_after_verified_step_up(p.created_ms, now);
                    let msg = if adapted > 0 {
                        format!("{detail}; profile adapted with {adapted} recent window(s)")
                    } else {
                        detail
                    };
                    self.audit("step_up_ok", Severity::Info, Some(self.engine.trust()), &msg);
                } else if unavailable {
                    // Never lock because the check itself can't be shown.
                    self.engine.on_step_up_result(true);
                    self.audit("protection", Severity::Warning, None, &format!("Step-up unavailable ({detail}); no lock — locking paused until Windows Hello / Touch ID works"));
                } else if let Action::Lock(r) = self.engine.on_step_up_result(false) {
                    if self.engine.stage() == Stage::ColdStart {
                        self.lock_without_strike(&format!("Step-up failed during cold start ({detail})"), now);
                    } else {
                        self.handle_impostor(r, now);
                    }
                }
            }
        }
        ServerMsg::Commands(self.pending.drain(..).collect())
    }

    /// False-rejection recovery: when the owner passes a step-up *promptly* (within 20 s
    /// of the prompt, so the same person was almost certainly at the keyboard), the
    /// windows from the minute before the prompt are learned. The profile then adapts to
    /// an injured hand, a new keyboard or a new language instead of prompting again.
    fn adapt_after_verified_step_up(&mut self, prompt_ms: i64, now: i64) -> usize {
        let fresh = now - prompt_ms <= 20_000;
        let samples: Vec<PendingSample> = self.drift.drain(..).filter(|s| fresh && s.ts_ms >= prompt_ms - 60_000).collect();
        let n = samples.len();
        for mut s in samples {
            s.ts_ms = now; // still passes through the 30 s hold
            self.learning.push(s);
        }
        n
    }

    fn on_device_change(&mut self, hw: u64, label: String, _new_unknown: bool) -> ServerMsg {
        let now = now_ms();
        self.hw_profile = hw;
        self.hw_label = label.clone();
        if !self.known_hw.contains(&hw) {
            if self.known_hw.is_empty() {
                // Very first setup seen on this machine becomes the baseline.
                self.known_hw.insert(hw);
                let _ = self.vault.put_meta("known_hw", &self.known_hw);
                self.audit("hardware", Severity::Info, None, &format!("Baseline peripheral profile: {label}"));
            } else {
                // Any later unknown keyboard/mouse/layout needs a biometric check — in
                // every stage, including cold start (BadUSB defence).
                self.engine.flag_new_device();
                self.audit("hardware", Severity::Warning, None, &format!("Unknown peripheral setup: {label}; step-up required"));
            }
        }
        let _ = now;
        ServerMsg::Commands(self.pending.drain(..).collect())
    }

    // --------------------------------------------------------------------- ui

    fn status(&self, agent_connected: bool) -> StatusReport {
        let now = now_ms();
        let ctx = self.context(now);
        StatusReport {
            now_ms: now,
            trust: self.engine.trust(),
            band: Band::of(self.engine.trust()),
            stage: self.engine.stage(),
            model_kind: self.engine.model_kind().to_string(),
            mode: self.mode,
            slot_label: ctx.slot.label(),
            weekend: ctx.slot.weekend,
            dead_zone: ctx.dead_zone,
            guest_until_ms: self.engine.guest_until(),
            lockdown: self.strikes.state.lockdown.as_ref().map(|l| LockdownInfo {
                level: l.level,
                until_ms: l.until_ms,
                requires_otp: l.requires_otp,
                otp_verified: l.otp_verified,
            }),
            strikes_last_hour: self.strikes.active_strikes(now) as u32,
            fast_sampling: self.fast,
            keystrokes_total: self.profile.total_keystrokes(),
            sessions: self.sessions,
            hw_label: self.hw_label.clone(),
            agent_connected,
            secure_input_paused: self.secure_input,
            alerts_configured: matches!(self.vault.get_meta::<AlertConfig>("alerts"), Ok(Some(_))),
            history: self.history.iter().copied().collect(),
            protection_enabled: self.protection,
            forced_off: self.forced_off,
            step_up_available: self.step_up_available,
            would_locks_24h: self.would_locks.iter().filter(|&&t| now - t < 24 * 3600 * 1000).count() as u32,
            locks_last_30min: self.lock_times.iter().filter(|&&t| now - t < LOCK_WINDOW_MS).count() as u32,
        }
    }

    fn calibration(&self) -> CalibrationReport {
        let k = self.profile.total_keystrokes();
        let slots = self.profile.slots_covered(20);
        let p = self.policy;
        let hint = match self.engine.stage() {
            Stage::ColdStart => format!("Learning silently: {} more keystrokes until calibration", p.calibration_keystrokes.saturating_sub(k)),
            Stage::Calibration => format!(
                "Calibrating: {} more keystrokes, {} more session(s), {} more time slot(s) until production",
                p.production_keystrokes.saturating_sub(k),
                p.production_min_sessions.saturating_sub(self.sessions),
                p.production_min_slots.saturating_sub(slots)
            ),
            Stage::Production => "Production: full enforcement active".into(),
        };
        CalibrationReport {
            progress: self.profile.progress(CALIBRATION_TARGET_PER_SLOT),
            activity: self.profile.activity,
            keystrokes: k,
            sessions: self.sessions,
            slots_covered: slots,
            stage: self.engine.stage(),
            target_windows_per_slot: CALIBRATION_TARGET_PER_SLOT,
            next_stage_hint: hint,
        }
    }

    fn verify_otp(&mut self, code: &str) -> ServerMsg {
        let now = now_ms();
        let Ok(Some((id, mut rec))) = self.vault.latest_otp("strike") else {
            return ServerMsg::OtpResult { ok: false, message: "No code is pending".into() };
        };
        let r = otp::verify(&self.pepper, &mut rec, code, now);
        let _ = self.vault.update_otp(id, &rec);
        match r {
            OtpCheck::Valid => {
                self.strikes.otp_verified(now);
                self.persist_strikes();
                let frozen = self.strikes.in_lockdown(now);
                self.engine.set_enforcement_frozen(frozen);
                if !frozen {
                    let ctx = self.context(now);
                    self.engine.begin_session(&ctx);
                }
                self.audit("otp_verified", Severity::Info, None, "Owner confirmed with one-time code");
                let msg = if frozen {
                    format!("Code accepted. Hard cooldown still runs for {} s.", self.strikes.remaining_ms(now) / 1000)
                } else {
                    "Code accepted. Welcome back.".into()
                };
                ServerMsg::OtpResult { ok: true, message: msg }
            }
            OtpCheck::Invalid { attempts_left } => {
                self.audit("otp_failed", Severity::Warning, None, &format!("Wrong code; {attempts_left} attempts left"));
                ServerMsg::OtpResult { ok: false, message: format!("Wrong code. {attempts_left} attempts left.") }
            }
            OtpCheck::Expired => ServerMsg::OtpResult { ok: false, message: "Code expired".into() },
            OtpCheck::Exhausted => {
                self.audit("otp_exhausted", Severity::Critical, None, "Too many wrong codes");
                ServerMsg::OtpResult { ok: false, message: "Too many attempts".into() }
            }
            OtpCheck::Consumed => ServerMsg::OtpResult { ok: false, message: "Code already used".into() },
        }
    }
}

impl Service {
    pub fn start(cfg: ServiceConfig) -> Result<Arc<Self>, String> {
        let key = cadence_platform::load_or_create_master_key().map_err(|e| format!("vault key: {e}"))?;
        if let Some(parent) = cfg.vault_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let vault = Vault::open(&cfg.vault_path, &key).map_err(|e| format!("opening vault: {e}"))?;
        drop(key);
        let kp = vault.noise_keypair().map_err(|e| e.to_string())?;
        publish_public_key(&cfg.state_dir, &kp.public)?;

        let mut core = Core::new(vault)?;
        load_embedder(&mut core.engine, &core.vault, &cfg.model_path);
        if core.engine.has_embedder() {
            core.engine.set_centroids(core.vault.get_meta::<CentroidBank>("centroids").ok().flatten());
        }
        core.recompute_stage();
        let now = now_ms();
        let lockdown = core.strikes.in_lockdown(now);
        core.engine.set_enforcement_frozen(lockdown);
        core.audit(
            "service_start",
            Severity::Info,
            None,
            &format!(
                "SQLCipher {}; stage {:?}; model {}; lockdown active: {lockdown}",
                core.vault.cipher_version().unwrap_or_default(),
                core.engine.stage(),
                core.engine.model_kind()
            ),
        );
        let agent_exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
        Ok(Arc::new(Self { core: Mutex::new(core), noise_private: kp.private, agent_exe, cfg }))
    }

    fn core(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn authorize(&self, role: Role, peer: &PeerIdentity) -> Result<(), String> {
        if self.cfg.dev_mode {
            return Ok(());
        }
        match role {
            Role::Agent => {
                let (Some(exe), Some(expected)) = (peer.exe.as_deref(), self.agent_exe.as_deref()) else {
                    return Err("cannot verify agent executable".into());
                };
                let got = Path::new(exe).canonicalize().unwrap_or_else(|_| PathBuf::from(exe));
                let same = if cfg!(windows) {
                    got.to_string_lossy().eq_ignore_ascii_case(&expected.to_string_lossy())
                } else {
                    got == expected
                };
                if same {
                    Ok(())
                } else {
                    Err(format!("agent role refused for {exe}"))
                }
            }
            Role::Ui => {
                #[cfg(target_os = "macos")]
                {
                    let console = cadence_platform::macos::session::console_uid();
                    match peer.uid {
                        Some(0) => return Ok(()),
                        Some(u) if Some(u) == console => return Ok(()),
                        _ => return Err("UI role is limited to the console user".into()),
                    }
                }
                #[allow(unreachable_code)]
                Ok(())
            }
        }
    }

    /// Run the IPC accept loop on a background thread.
    pub fn spawn_ipc(self: &Arc<Self>) -> std::io::Result<std::thread::JoinHandle<()>> {
        let me = self.clone();
        std::thread::Builder::new().name("cadence-ipc".into()).spawn(move || {
            let h: ipc_server::Handler = {
                let me = me.clone();
                Arc::new(move |s, p| me.handle_connection(s, p))
            };
            if let Err(e) = ipc_server::serve(h) {
                tracing::error!("IPC server stopped: {e}");
            }
        })
    }

    fn handle_connection(self: &Arc<Self>, stream: ServerStream, peer: PeerIdentity) {
        let mut ch = match SecureChannel::accept(stream, &self.noise_private) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("IPC handshake failed: {e}");
                return;
            }
        };
        let role = match ch.recv::<ClientMsg>() {
            Ok(ClientMsg::Hello { role, protocol }) if protocol == PROTOCOL_VERSION => role,
            Ok(ClientMsg::Hello { protocol, .. }) => {
                let _ = ch.send(&ServerMsg::Error { message: format!("protocol {protocol} unsupported") });
                return;
            }
            _ => return,
        };
        if let Err(e) = self.authorize(role, &peer) {
            self.core().audit("ipc_refused", Severity::Warning, None, &format!("{e}{}", peer.pid.map(|p| format!(" (pid {p})")).unwrap_or_default()));
            let _ = ch.send(&ServerMsg::Error { message: e });
            return;
        }
        let generation = {
            let mut c = self.core();
            if role == Role::Agent {
                c.agent_generation += 1;
                c.agent_last_seen_ms = now_ms();
                c.sessions = c.sessions.saturating_add(1);
                c.persist_profile();
                c.audit("agent_connected", Severity::Info, None, &peer.pid.map(|p| format!("pid {p}")).unwrap_or_default());
            }
            c.agent_generation
        };
        if ch.send(&ServerMsg::Welcome { protocol: PROTOCOL_VERSION }).is_err() {
            return;
        }
        loop {
            let msg = match ch.recv::<ClientMsg>() {
                Ok(m) => m,
                Err(e) => {
                    tracing::debug!("IPC connection closed: {e}");
                    break;
                }
            };
            if role == Role::Agent && self.core().agent_generation != generation {
                break; // superseded by a newer agent connection
            }
            let reply = self.dispatch(role, msg);
            if ch.send(&reply).is_err() {
                break;
            }
        }
        if role == Role::Agent {
            let c = self.core();
            if c.agent_generation == generation {
                c.audit("agent_disconnected", Severity::Warning, None, "");
            }
        }
    }

    fn dispatch(&self, role: Role, msg: ClientMsg) -> ServerMsg {
        let mut c = self.core();
        match (role, msg) {
            (Role::Agent, ClientMsg::Window { features, mode, hw_profile }) => c.on_window(features, mode, hw_profile),
            (Role::Agent, ClientMsg::Heartbeat { session_locked, secure_input, idle_ms, mode, dropped_events, step_up_available }) => {
                c.on_heartbeat(session_locked, secure_input, idle_ms, mode, dropped_events, step_up_available)
            }
            (Role::Agent, ClientMsg::StepUpResult { id, ok, detail }) => {
                if let Some(cfg) = c.pending_alert_config.remove(&id) {
                    // Settings change gated by step-up.
                    c.step_ups.remove(&id);
                    if ok {
                        let mut cfg = cfg;
                        if cfg.password.is_none() {
                            cfg.password = c.vault.get_meta::<AlertConfig>("alerts").ok().flatten().and_then(|o| o.password);
                        }
                        let _ = c.vault.put_meta("alerts", &cfg);
                        c.audit("settings", Severity::Info, None, &format!("Alert e-mail set to {}", cfg.to));
                    } else {
                        c.audit("settings", Severity::Warning, None, "Alert settings change refused (step-up failed)");
                    }
                    return ServerMsg::Commands(c.pending.drain(..).collect());
                }
                c.on_step_up_result(id, ok, detail)
            }
            (Role::Agent, ClientMsg::DeviceChange { hw_profile, label, new_unknown }) => c.on_device_change(hw_profile, label, new_unknown),
            (Role::Agent, ClientMsg::Locked { ok, latency_us, detail }) => {
                c.session_locked = ok || c.session_locked;
                if ok {
                    c.audit("os_lock", Severity::Info, None, &format!("Session locked in {:.1} ms", latency_us as f64 / 1000.0));
                } else {
                    c.audit("os_lock_failed", Severity::Critical, None, &detail);
                }
                ServerMsg::Commands(c.pending.drain(..).collect())
            }
            (Role::Ui, ClientMsg::GetStatus) => {
                let alive = now_ms() - c.agent_last_seen_ms < AGENT_STALE_MS;
                ServerMsg::Status(Box::new(c.status(alive)))
            }
            (Role::Ui, ClientMsg::GetAuditLog { limit, before_id }) => match c.vault.audit_page(limit, before_id) {
                Ok(v) => ServerMsg::AuditLog(v),
                Err(e) => ServerMsg::Error { message: e.to_string() },
            },
            (Role::Ui, ClientMsg::GetCalibration) => ServerMsg::Calibration(Box::new(c.calibration())),
            (Role::Ui, ClientMsg::SetGuestMode { enable, minutes }) => {
                let now = now_ms();
                if enable {
                    if now - c.agent_last_seen_ms > AGENT_STALE_MS {
                        return ServerMsg::Error { message: "Agent not running in this session".into() };
                    }
                    c.new_step_up(
                        StepUpPurpose::GuestMode { minutes },
                        format!("Enable Guest Mode for {minutes} minutes"),
                        now,
                    );
                    ServerMsg::Ok { message: "Confirm with Touch ID / Windows Hello".into() }
                } else {
                    c.engine.set_guest(None);
                    c.guest_was_active = false;
                    c.audit("guest_mode", Severity::Info, None, "Guest mode turned off");
                    ServerMsg::Ok { message: "Guest mode off".into() }
                }
            }
            (Role::Ui, ClientMsg::SetProtection { enabled }) => {
                let now = now_ms();
                let agent_alive = now - c.agent_last_seen_ms <= AGENT_STALE_MS;
                if enabled {
                    if c.forced_off {
                        return ServerMsg::Error { message: "The emergency off switch is active. Run `cadenced enable` as administrator first.".into() };
                    }
                    if !agent_alive {
                        return ServerMsg::Error { message: "Agent not running in this session".into() };
                    }
                    if !c.step_up_available {
                        return ServerMsg::Error {
                            message: "Set up Windows Hello (PIN, face or fingerprint) / Touch ID first — locking is only allowed when you can always prove it's you.".into(),
                        };
                    }
                    c.new_step_up(StepUpPurpose::EnableProtection, "Turn on Cadence Guard locking".into(), now);
                    ServerMsg::Ok { message: "Confirm with Windows Hello / Touch ID to turn locking on".into() }
                } else if c.protection && c.step_up_available && agent_alive {
                    c.new_step_up(StepUpPurpose::DisableProtection, "Turn off Cadence Guard locking".into(), now);
                    ServerMsg::Ok { message: "Confirm with Windows Hello / Touch ID to turn locking off".into() }
                } else {
                    c.set_protection(false, "turned off by the owner", Severity::Info);
                    ServerMsg::Ok { message: "Monitor-only: Cadence Guard will not lock".into() }
                }
            }
            (Role::Ui, ClientMsg::VerifyOtp { code }) => c.verify_otp(&code),
            (Role::Ui, ClientMsg::ConfigureAlerts(cfg)) => {
                let now = now_ms();
                if cfg.to.trim().is_empty() || cfg.smtp_host.trim().is_empty() {
                    return ServerMsg::Error { message: "SMTP host and recipient are required".into() };
                }
                let first_time = !matches!(c.vault.get_meta::<AlertConfig>("alerts"), Ok(Some(_)));
                if first_time && c.engine.stage() == Stage::ColdStart {
                    let _ = c.vault.put_meta("alerts", &cfg);
                    c.audit("settings", Severity::Info, None, &format!("Alert e-mail set to {}", cfg.to));
                    return ServerMsg::Ok { message: "Saved".into() };
                }
                if now - c.agent_last_seen_ms > AGENT_STALE_MS {
                    return ServerMsg::Error { message: "Agent not running in this session".into() };
                }
                let id = c.new_step_up(StepUpPurpose::TrustDrift, "Confirm change of alert settings".into(), now);
                c.pending_alert_config.insert(id, cfg);
                ServerMsg::Ok { message: "Confirm with Touch ID / Windows Hello to save".into() }
            }
            (Role::Ui, ClientMsg::SendTestAlert) => match c.vault.get_meta::<AlertConfig>("alerts") {
                Ok(Some(cfg)) => {
                    let pw = cfg.password.clone().unwrap_or_default();
                    let alert = alerts::Alert {
                        subject: format!("Cadence Guard test alert from {}", alerts::hostname()),
                        body: "Alerts are configured correctly.\n".into(),
                    };
                    drop(c);
                    match alerts::send(&cfg, &pw, &alert) {
                        Ok(()) => ServerMsg::Ok { message: format!("Test e-mail sent to {}", cfg.to) },
                        Err(e) => ServerMsg::Error { message: e },
                    }
                }
                _ => ServerMsg::Error { message: "No alert e-mail configured".into() },
            },
            (r, m) => {
                let name = serde_json::to_value(&m).ok().and_then(|v| v.get("t").and_then(|t| t.as_str()).map(String::from)).unwrap_or_default();
                ServerMsg::Error { message: format!("{name} not permitted for role {r:?}") }
            }
        }
    }

    /// 1 Hz watchdog. Runs until `stop` returns true.
    pub fn run_watchdog(self: &Arc<Self>, sup: &mut dyn Supervisor, stop: &dyn Fn() -> bool) {
        let mut tick: u64 = 0;
        while !stop() {
            std::thread::sleep(Duration::from_secs(1));
            tick += 1;
            let now = now_ms();
            let forced = self.cfg.state_dir.join("DISABLE").exists();
            let (agent_alive, need_fallback) = {
                let mut c = self.core();
                if c.forced_off != forced {
                    c.forced_off = forced;
                    c.audit(
                        "protection",
                        if forced { Severity::Warning } else { Severity::Info },
                        None,
                        if forced { "Emergency off switch ON — Cadence Guard will not lock" } else { "Emergency off switch removed" },
                    );
                    if forced {
                        c.strikes.state.lockdown = None;
                        c.persist_strikes();
                        c.engine.set_enforcement_frozen(false);
                    }
                }
                c.drain_learning(now);
                let alive = now - c.agent_last_seen_ms < AGENT_STALE_MS;
                let mut fallback = false;
                if !alive && c.strikes.in_lockdown(now) {
                    let locked = sup.session_locked().unwrap_or(false);
                    if let Some(Enforcement::Relock { reason }) = c.enforce(now, locked) {
                        fallback = c.request_lock(LockKind::Watchdog, &reason, now);
                        c.pending.clear(); // no agent to deliver it; the supervisor locks instead
                    }
                }
                // Agent was online and vanished while the user session is still open:
                // treat as tampering (an intruder killing the monitor) and lock.
                if !alive && c.agent_armed {
                    c.agent_armed = false;
                    let enforcing = c.engine.stage() >= Stage::Calibration && c.engine.guest_until().is_none();
                    if enforcing && sup.user_session_active() {
                        c.audit("agent_tamper", Severity::Critical, Some(c.engine.trust()), "Agent stopped while the session was unlocked");
                        if c.request_lock(LockKind::Tamper, "Monitoring agent was stopped", now) {
                            c.pending.clear();
                            fallback = true;
                        }
                    }
                }
                (alive, fallback)
            };
            if need_fallback {
                if let Err(e) = sup.fallback_lock() {
                    self.core().audit("fallback_lock_failed", Severity::Critical, None, &e);
                }
            }
            if !agent_alive || tick.is_multiple_of(10) {
                sup.ensure_agent();
            }
            if tick.is_multiple_of(60) {
                self.maybe_train(false);
            }
            if tick.is_multiple_of(3600) {
                let c = self.core();
                match c.vault.prune_samples(now - RETENTION_MS) {
                    Ok(n) if n > 0 => c.audit("retention", Severity::Info, None, &format!("Pruned {n} samples older than 14 days")),
                    _ => {}
                }
            }
        }
        let mut c = self.core();
        c.persist_profile();
        c.persist_strikes();
        c.audit("service_stop", Severity::Info, None, "");
    }

    /// Retrain Stage-2 models (per hardware profile) and Stage-3 centroids from the
    /// rolling 14-day window of verified windows. Heavy work runs without the lock.
    pub fn maybe_train(&self, force: bool) {
        let now = now_ms();
        let (datasets, emb_samples) = {
            let mut c = self.core();
            let need = force
                || c.samples_since_train >= TRAIN_EVERY_SAMPLES
                || (!c.engine.has_models() && c.engine.stage() >= Stage::Calibration);
            if !need {
                return;
            }
            c.samples_since_train = 0;
            let since = now - RETENTION_MS;
            let mut ds = Vec::new();
            for (hw, n) in c.vault.hardware_profiles_with_samples(since).unwrap_or_default() {
                if n >= AnomalyModels::MIN_SAMPLES {
                    if let Ok(s) = c.vault.samples_since(since, Some(hw), 4096) {
                        ds.push((hw, s.into_iter().map(|x| x.vector).collect::<Vec<_>>()));
                    }
                }
            }
            let emb: Vec<(TimeSlot, u64, Vec<f32>)> = if c.engine.has_embedder() {
                c.vault
                    .samples_since(since, None, 20_000)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|s| s.embedding.map(|e| (s.slot, s.hw, e)))
                    .collect()
            } else {
                vec![]
            };
            (ds, emb)
        };
        let mut rng = XorShift64::from_os();
        let trained: Vec<(u64, AnomalyModels)> =
            datasets.iter().filter_map(|(hw, d)| AnomalyModels::train(d, &mut rng).map(|m| (*hw, m))).collect();
        let bank = CentroidBank::build(&emb_samples);
        let mut c = self.core();
        let hws: Vec<u64> = trained.iter().map(|(h, _)| *h).collect();
        for (hw, m) in trained {
            let _ = c.vault.put_meta(&format!("models:{hw}"), &m);
            c.engine.set_models(hw, m);
        }
        if !hws.is_empty() {
            let _ = c.vault.put_meta("model_profiles", &hws);
        }
        if let Some(b) = bank {
            let _ = c.vault.put_meta("centroids", &b);
            c.engine.set_centroids(Some(b));
        }
        let detail = format!(
            "Isolation Forest + LOF retrained for {} hardware profile(s); centroids from {} embeddings",
            hws.len(),
            emb_samples.len()
        );
        c.audit("model_update", Severity::Info, None, &detail);
    }

    /// Export verified owner windows for offline embedding-model training.
    pub fn export_training_csv(&self, out: &Path) -> Result<usize, String> {
        let c = self.core();
        let rows = c.vault.samples_since(now_ms() - RETENTION_MS, None, 100_000).map_err(|e| e.to_string())?;
        let mut s = String::from("ts_ms,slot,weekend,hw,keystrokes");
        for i in 0..cadence_core::ml::features::FEATURE_DIM {
            s.push_str(&format!(",f{i}"));
        }
        s.push('\n');
        let mut rows = rows;
        rows.sort_by_key(|r| r.ts_ms);
        for r in &rows {
            s.push_str(&format!("{},{},{},{},{}", r.ts_ms, r.slot.slot, r.slot.weekend as u8, r.hw, r.keystrokes));
            for v in &r.vector {
                s.push_str(&format!(",{v}"));
            }
            s.push('\n');
        }
        std::fs::write(out, s).map_err(|e| e.to_string())?;
        Ok(rows.len())
    }
}

fn publish_public_key(state_dir: &Path, public: &[u8]) -> Result<(), String> {
    std::fs::create_dir_all(state_dir).map_err(|e| format!("creating {}: {e}", state_dir.display()))?;
    let path = state_dir.join("service.pub");
    let tmp = state_dir.join("service.pub.tmp");
    std::fs::write(&tmp, public).map_err(|e| format!("writing public key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("publishing public key: {e}"))
}

#[cfg(feature = "onnx")]
fn load_embedder(engine: &mut TrustEngine, vault: &Vault, path: &Path) {
    if !path.exists() {
        tracing::info!("no embedding model at {}; Stage 3 uses Isolation Forest + LOF", path.display());
        return;
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!("reading model: {e}");
            return;
        }
    };
    // Model changed → stored embeddings/centroids are from a different space.
    let fingerprint = format!("{:016x}-{}", fnv64(&bytes), bytes.len());
    if vault.get_meta::<String>("embedder_fingerprint").ok().flatten().as_deref() != Some(fingerprint.as_str()) {
        let _ = vault.clear_embeddings();
        let _ = vault.put_meta("embedder_fingerprint", &fingerprint);
    }
    match crate::ml::onnx::OnnxEmbedder::load(path) {
        Ok(e) => {
            tracing::info!("embedding model loaded (T = {})", e.seq_len());
            engine.set_embedder(Box::new(e));
        }
        Err(e) => tracing::warn!("embedding model unavailable: {e}"),
    }
}

#[cfg(not(feature = "onnx"))]
fn load_embedder(_engine: &mut TrustEngine, _vault: &Vault, _path: &Path) {}

#[cfg_attr(not(feature = "onnx"), allow(dead_code))]
fn fnv64(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &x in b {
        h ^= x as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_core::ml::features::{idx, FEATURE_DIM};

    fn window(rng: &mut XorShift64, shift: f32) -> WindowFeatures {
        let mut v = vec![0.0; FEATURE_DIM];
        for (i, x) in v.iter_mut().enumerate() {
            *x = 0.5 + 0.02 * i as f32 + shift + 0.05 * (rng.unit() - 0.5);
        }
        v[idx::HAS_KEYS] = 1.0;
        v[idx::HAS_MOUSE] = 1.0;
        v[idx::A_SWITCH_RATE] = 0.1;
        v[idx::A_RECON] = 0.0;
        WindowFeatures {
            start_us: 0,
            end_us: 5_000_000,
            vector: v,
            keystrokes: 35,
            mouse_events: 150,
            clicks: 3,
            scrolls: 0,
            space_nav_frac: 0.2,
            fullscreen_frac: 0.0,
            switches_per_min: 2.0,
            bot: None,
        }
    }

    fn production_core() -> (Core, XorShift64) {
        let mut rng = XorShift64::new(11);
        let mut c = Core::new(Vault::open_in_memory(&[3u8; 32]).unwrap()).unwrap();
        let data: Vec<Vec<f32>> = (0..400).map(|_| window(&mut rng, 0.0).vector).collect();
        c.engine.set_models(0, AnomalyModels::train(&data, &mut rng).unwrap());
        for s in 0..8u8 {
            for _ in 0..60 {
                c.profile.record(TimeSlot { slot: s, weekend: false }, 35);
                c.profile.record(TimeSlot { slot: s, weekend: true }, 35);
            }
        }
        c.sessions = 5;
        c.known_hw.insert(0);
        c.recompute_stage();
        assert_eq!(c.engine.stage(), Stage::Production);
        // Tests of the locking path: owner has opted in and Windows Hello works.
        c.protection = true;
        c.step_up_available = true;
        (c, rng)
    }

    fn commands(m: ServerMsg) -> Vec<AgentCommand> {
        match m {
            ServerMsg::Commands(c) => c,
            other => panic!("{other:?}"),
        }
    }

    fn run_impostor_until_lock(c: &mut Core, rng: &mut XorShift64) -> Vec<AgentCommand> {
        for _ in 0..12 {
            let cmds = commands(c.on_window(window(rng, 0.7), InteractionMode::WorkActive, 0));
            if cmds.iter().any(|c| matches!(c, AgentCommand::Lock { .. })) {
                return cmds;
            }
        }
        panic!("impostor never locked");
    }

    #[test]
    fn impostor_lock_strikes_otp_and_watchdog() {
        let (mut c, mut rng) = production_core();
        c.vault
            .put_meta(
                "alerts",
                &AlertConfig {
                    smtp_host: "smtp.invalid".into(),
                    smtp_port: 587,
                    username: "u".into(),
                    password: Some("p".into()),
                    from: "a@invalid.test".into(),
                    to: "b@invalid.test".into(),
                    starttls: true,
                },
            )
            .unwrap();
        for _ in 0..5 {
            let cmds = commands(c.on_window(window(&mut rng, 0.0), InteractionMode::WorkActive, 0));
            assert!(!cmds.iter().any(|c| matches!(c, AgentCommand::Lock { .. })), "owner locked: {cmds:?}");
        }

        // Strike 1: lock is the very first command, buffers discarded, OTP issued.
        let cmds = run_impostor_until_lock(&mut c, &mut rng);
        assert!(matches!(cmds[0], AgentCommand::Lock { .. }), "{cmds:?}");
        assert!(cmds.contains(&AgentCommand::DiscardBuffers));
        assert_eq!(c.strikes.active_strikes(now_ms()), 1);
        assert!(c.learning.is_empty());
        assert!(c.vault.latest_otp("strike").unwrap().is_some());
        let kinds: Vec<String> = c.vault.audit_page(50, None).unwrap().into_iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&"impostor_lock".to_string()));

        // Windows during lockdown are ignored (containment, no learning).
        let cmds = commands(c.on_window(window(&mut rng, 0.0), InteractionMode::WorkActive, 0));
        assert!(cmds.is_empty());

        // Owner unlocks during strike-1 cooldown → OTP prompt, then OTP clears the cooldown.
        let cmds = commands(c.on_heartbeat(false, false, 0, InteractionMode::WorkActive, 0, true));
        assert!(cmds.iter().any(|c| matches!(c, AgentCommand::ShowOtpPrompt { .. })), "{cmds:?}");
        let (code, rec) = otp::issue(&c.pepper, "strike", now_ms());
        c.vault.store_otp(&rec).unwrap();
        match c.verify_otp(&code) {
            ServerMsg::OtpResult { ok: true, .. } => {}
            other => panic!("{other:?}"),
        }
        assert!(!c.strikes.in_lockdown(now_ms()));

        // Strikes 2 and 3, then the safety limit: the 4th automatic lock within 30 minutes
        // is refused and locking switches itself off.
        run_impostor_until_lock(&mut c, &mut rng);
        c.strikes.state.lockdown.as_mut().unwrap().until_ms = now_ms() - 1; // skip strike-2 wait
        c.strikes.otp_verified(now_ms());
        c.engine.set_enforcement_frozen(false);
        run_impostor_until_lock(&mut c, &mut rng);
        assert_eq!(c.strikes.state.lockdown.clone().unwrap().level, 3);
        assert_eq!(c.lock_times.len(), MAX_LOCKS_PER_WINDOW);
        let cmds = commands(c.on_heartbeat(false, false, 0, InteractionMode::WorkActive, 0, true));
        assert!(!cmds.iter().any(|c| matches!(c, AgentCommand::Lock { .. })), "safety limit must refuse a 4th lock: {cmds:?}");
        assert!(!c.protection, "locking must switch itself off after the safety limit");
        assert!(c.strikes.state.lockdown.is_none());
        let persisted: StrikeState = c.vault.get_meta("strikes").unwrap().unwrap();
        assert_eq!(persisted.strikes.len(), 3);
        assert_eq!(c.vault.get_meta::<bool>("protection_enabled").unwrap(), Some(false));
    }

    #[test]
    fn failed_step_up_locks_and_unavailable_falls_back_without_strike() {
        let (mut c, _) = production_core();
        let now = now_ms();
        let id = c.new_step_up(StepUpPurpose::TrustDrift, "test".into(), now);
        c.pending.clear();
        let cmds = commands(c.on_step_up_result(id, false, "unavailable: no Hello".into()));
        assert!(!cmds.iter().any(|c| matches!(c, AgentCommand::Lock { .. })), "unavailable Hello must never lock");
        assert_eq!(c.strikes.active_strikes(now), 0);
        assert!(!c.enforcing(), "locking pauses while Hello is unavailable");
        c.step_up_available = true;
        let id = c.new_step_up(StepUpPurpose::TrustDrift, "test".into(), now);
        c.pending.clear();
        let cmds = commands(c.on_step_up_result(id, false, "Canceled".into()));
        assert!(matches!(cmds[0], AgentCommand::Lock { .. }));
        assert_eq!(c.strikes.active_strikes(now), 1);
    }

    #[test]
    fn unknown_hardware_triggers_step_up_after_cold_start() {
        let (mut c, mut rng) = production_core();
        c.on_device_change(42, "USB keyboard 046d:c31c".into(), true);
        let cmds = commands(c.on_window(window(&mut rng, 0.0), InteractionMode::WorkActive, 42));
        assert!(
            cmds.iter().any(|c| matches!(c, AgentCommand::StepUp { purpose: StepUpPurpose::NewDevice, .. })),
            "{cmds:?}"
        );
    }

    #[test]
    fn verified_step_up_adapts_profile_but_stale_one_does_not() {
        let (mut c, mut rng) = production_core();
        // Owner types differently (e.g. injured hand) → drift → step-up.
        let mut step = None;
        for _ in 0..10 {
            for cmd in commands(c.on_window(window(&mut rng, 0.25), InteractionMode::WorkActive, 0)) {
                if let AgentCommand::StepUp { id, .. } = cmd {
                    step = Some(id);
                }
            }
            if step.is_some() {
                break;
            }
        }
        let id = step.expect("drift should trigger a step-up");
        assert!(!c.drift.is_empty());
        let before = c.learning.len();
        commands(c.on_step_up_result(id, true, "verified".into()));
        assert!(c.learning.len() > before, "drift windows should be learned after a prompt verification");
        assert!(c.drift.is_empty());

        // A step-up answered long after the prompt does not teach the model.
        let now = now_ms();
        c.drift.push_back(PendingSample {
            ts_ms: now,
            features: window(&mut rng, 0.25),
            slot: TimeSlot { slot: 3, weekend: false },
            hw: 0,
            mode: InteractionMode::WorkActive,
            embedding: None,
        });
        let before = c.learning.len();
        assert_eq!(c.adapt_after_verified_step_up(now - 60_000, now), 0);
        assert_eq!(c.learning.len(), before);
    }

    #[test]
    fn cold_start_protects_against_new_keyboards_without_strikes() {
        let mut c = Core::new(Vault::open_in_memory(&[5u8; 32]).unwrap()).unwrap();
        let mut rng = XorShift64::new(3);
        assert_eq!(c.engine.stage(), Stage::ColdStart);
        c.protection = true;
        c.step_up_available = true;
        c.on_device_change(1, "Built-in".into(), false); // baseline
        commands(c.on_window(window(&mut rng, 0.0), InteractionMode::WorkActive, 1));
        c.on_device_change(99, "USB keyboard (unknown)".into(), true);
        let cmds = commands(c.on_window(window(&mut rng, 0.0), InteractionMode::WorkActive, 99));
        let id = cmds
            .iter()
            .find_map(|c| if let AgentCommand::StepUp { id, .. } = c { Some(*id) } else { None })
            .expect("unknown keyboard must be challenged during cold start");
        let cmds = commands(c.on_step_up_result(id, false, "Canceled".into()));
        assert!(matches!(cmds[0], AgentCommand::Lock { .. }));
        assert_eq!(c.strikes.active_strikes(now_ms()), 0, "cold-start locks are not strikes");
    }

    #[test]
    fn fresh_install_is_monitor_only_and_never_locks_or_prompts() {
        let (mut c, mut rng) = production_core();
        c.protection = false; // the real default
        let fresh = Core::new(Vault::open_in_memory(&[8u8; 32]).unwrap()).unwrap();
        assert!(!fresh.protection, "new installs must default to monitor-only");
        for _ in 0..20 {
            let cmds = commands(c.on_window(window(&mut rng, 0.7), InteractionMode::WorkActive, 0));
            assert!(
                !cmds.iter().any(|c| matches!(c, AgentCommand::Lock { .. } | AgentCommand::StepUp { .. })),
                "monitor-only issued {cmds:?}"
            );
        }
        assert_eq!(c.strikes.active_strikes(now_ms()), 0);
        assert!(c.status(true).would_locks_24h >= 1, "would-lock events must be recorded");
    }

    #[test]
    fn safety_limit_unlock_grace_kill_switch_and_missing_hello() {
        let (mut c, _) = production_core();
        let now = now_ms();
        for _ in 0..MAX_LOCKS_PER_WINDOW {
            assert!(c.request_lock(LockKind::Bot, "test", now));
        }
        assert!(!c.request_lock(LockKind::Bot, "test", now), "4th lock in 30 min must be refused");
        assert!(!c.protection);

        let (mut c, _) = production_core();
        commands(c.on_heartbeat(true, false, 0, InteractionMode::WorkActive, 0, true));
        commands(c.on_heartbeat(false, false, 0, InteractionMode::WorkActive, 0, true)); // owner unlocks
        assert!(!c.request_lock(LockKind::Behaviour, "test", now_ms()), "no behaviour lock right after an unlock");

        let (mut c, _) = production_core();
        c.forced_off = true;
        assert!(!c.request_lock(LockKind::Bot, "test", now_ms()), "emergency off switch must block every lock");

        let (mut c, _) = production_core();
        commands(c.on_heartbeat(false, false, 0, InteractionMode::WorkActive, 0, false)); // Hello gone
        assert!(!c.request_lock(LockKind::Bot, "test", now_ms()), "no lock without a working Hello / Touch ID");
    }

    #[test]
    fn enabling_protection_requires_a_successful_biometric_check() {
        let mut c = Core::new(Vault::open_in_memory(&[9u8; 32]).unwrap()).unwrap();
        let now = now_ms();
        let id = c.new_step_up(StepUpPurpose::EnableProtection, "t".into(), now);
        commands(c.on_step_up_result(id, false, "Canceled".into()));
        assert!(!c.protection);
        assert_eq!(c.strikes.active_strikes(now), 0, "a cancelled enable never locks or strikes");
        let id = c.new_step_up(StepUpPurpose::EnableProtection, "t".into(), now);
        let cmds = commands(c.on_step_up_result(id, true, "verified".into()));
        assert!(c.protection && c.step_up_available);
        assert!(!cmds.iter().any(|c| matches!(c, AgentCommand::Lock { .. })));
    }
}
