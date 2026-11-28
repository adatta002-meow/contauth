//! Phased model selection, EWMA trust score and enforcement decisions.
//!
//! The engine is deliberately free of I/O: the daemon feeds it windows, a
//! context snapshot and (optionally) an ONNX embedder, and acts on the
//! returned [`Decision`].

use crate::ml::anomaly::AnomalyModels;
use crate::ml::context::{gaussian_slot_weights, ContextSnapshot, InteractionMode, TimeSlot, SLOTS};
use crate::ml::features::{idx, WindowFeatures, FEATURE_DIM};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

// ---------------------------------------------------------------------------
// Stages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Stage {
    /// < 2,000 keystrokes: silent collection, never locks.
    ColdStart,
    /// 2,000 – 10,000 keystrokes: Isolation Forest + LOF, soft step-up only.
    Calibration,
    /// 10,000+ keystrokes across ≥3 slots and ≥3 sessions: embedding model, full enforcement.
    Production,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct StagePolicy {
    pub calibration_keystrokes: u64,
    pub production_keystrokes: u64,
    pub production_min_sessions: u32,
    pub production_min_slots: usize,
}

impl Default for StagePolicy {
    fn default() -> Self {
        Self {
            calibration_keystrokes: 2_000,
            production_keystrokes: 10_000,
            production_min_sessions: 3,
            production_min_slots: 3,
        }
    }
}

impl StagePolicy {
    pub fn stage(&self, keystrokes: u64, sessions: u32, slots_covered: usize) -> Stage {
        if keystrokes < self.calibration_keystrokes {
            Stage::ColdStart
        } else if keystrokes >= self.production_keystrokes
            && sessions >= self.production_min_sessions
            && slots_covered >= self.production_min_slots
        {
            Stage::Production
        } else {
            Stage::Calibration
        }
    }
}

// ---------------------------------------------------------------------------
// Bands & decisions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Band {
    Trusted,
    Drift,
    Suspicious,
    Impostor,
}

impl Band {
    pub fn of(score: f32) -> Band {
        if score >= 80.0 {
            Band::Trusted
        } else if score >= 50.0 {
            Band::Drift
        } else if score >= 25.0 {
            Band::Suspicious
        } else {
            Band::Impostor
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum LockReason {
    ImpostorConfirmed { trust: f32 },
    BotInput(String),
    StepUpFailed,
    StepUpTimeout,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Action {
    None,
    StepUp { reason: String },
    Lock(LockReason),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub trust: f32,
    pub band: Band,
    pub stage: Stage,
    pub similarity: Option<f32>,
    pub ensemble_similarity: Option<f32>,
    pub embedding_similarity: Option<f32>,
    pub action: Action,
    pub fast_sampling: bool,
    /// Whether this window may be used to update the owner profile (after the 30 s hold).
    pub learnable: bool,
    pub embedding: Option<Vec<f32>>,
}

// ---------------------------------------------------------------------------
// Embedder (implemented by the daemon with ONNX Runtime)
// ---------------------------------------------------------------------------

pub trait Embedder: Send {
    /// Sequence length T the model expects (input shape [1, T, FEATURE_DIM]).
    fn seq_len(&self) -> usize;
    fn embed(&mut self, seq: &[Vec<f32>]) -> Result<Vec<f32>, String>;
}

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (x, y) in a.iter().zip(b) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    if na <= 0.0 || nb <= 0.0 {
        return 0.0;
    }
    dot / (na.sqrt() * nb.sqrt())
}

// ---------------------------------------------------------------------------
// Per-slot centroids of owner embeddings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CentroidEntry {
    pub slot: TimeSlot,
    pub hw: u64,
    pub centroid: Vec<f32>,
    pub count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CentroidBank {
    pub entries: Vec<CentroidEntry>,
    pub global: HashMap<u64, Vec<f32>>,
    pub cos_lo: f32,
    pub cos_hi: f32,
}

fn l2_normalise(v: &mut [f32]) {
    let n: f32 = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if n > 0.0 {
        v.iter_mut().for_each(|x| *x /= n);
    }
}

impl CentroidBank {
    /// Build from verified owner embeddings (the daemon passes the rolling 14-day window).
    pub fn build(samples: &[(TimeSlot, u64, Vec<f32>)]) -> Option<Self> {
        if samples.len() < 32 {
            return None;
        }
        let dim = samples[0].2.len();
        let mut acc: HashMap<(TimeSlot, u64), (Vec<f32>, u32)> = HashMap::new();
        let mut glob: HashMap<u64, (Vec<f32>, u32)> = HashMap::new();
        for (slot, hw, e) in samples {
            let mut e = e.clone();
            l2_normalise(&mut e);
            let a = acc.entry((*slot, *hw)).or_insert_with(|| (vec![0.0; dim], 0));
            a.0.iter_mut().zip(&e).for_each(|(s, x)| *s += x);
            a.1 += 1;
            let g = glob.entry(*hw).or_insert_with(|| (vec![0.0; dim], 0));
            g.0.iter_mut().zip(&e).for_each(|(s, x)| *s += x);
            g.1 += 1;
        }
        let entries = acc
            .into_iter()
            .map(|((slot, hw), (mut c, n))| {
                c.iter_mut().for_each(|x| *x /= n as f32);
                CentroidEntry { slot, hw, centroid: c, count: n }
            })
            .collect();
        let global = glob
            .into_iter()
            .map(|(hw, (mut c, n))| {
                c.iter_mut().for_each(|x| *x /= n as f32);
                (hw, c)
            })
            .collect();
        let mut bank = CentroidBank { entries, global, cos_lo: 0.0, cos_hi: 1.0 };
        // Calibrate the owner's own cosine distribution.
        let mut cos: Vec<f32> = samples
            .iter()
            .filter_map(|(slot, hw, e)| {
                let hour = slot.slot as f32 * 3.0 + 1.5;
                bank.blended(&gaussian_slot_weights(hour), slot.weekend, *hw).map(|c| cosine(e, &c))
            })
            .collect();
        cos.sort_by(|a, b| a.total_cmp(b));
        let q = |p: f32| cos[((cos.len() - 1) as f32 * p) as usize];
        bank.cos_lo = q(0.05);
        bank.cos_hi = q(0.5);
        Some(bank)
    }

    /// Gaussian-time-weighted centroid for the current context.
    pub fn blended(&self, weights: &[f32; SLOTS], weekend: bool, hw: u64) -> Option<Vec<f32>> {
        let dim = self.global.values().next()?.len();
        let mut out = vec![0.0f32; dim];
        let mut wsum = 0.0f32;
        for e in self.entries.iter().filter(|e| e.hw == hw && e.slot.weekend == weekend) {
            // Down-weight sparsely populated slots.
            let w = weights[e.slot.slot as usize] * (e.count as f32 / 50.0).min(1.0);
            out.iter_mut().zip(&e.centroid).for_each(|(o, c)| *o += w * c);
            wsum += w;
        }
        if wsum >= 0.05 {
            out.iter_mut().for_each(|o| *o /= wsum);
            return Some(out);
        }
        self.global
            .get(&hw)
            .or_else(|| self.global.get(&0))
            .or_else(|| self.global.values().next())
            .cloned()
    }

    /// Map a cosine to owner-similarity: 1.0 at/above the owner's median cosine,
    /// 0.7 at the owner's 5th percentile, falling linearly to 0 below that.
    pub fn similarity(&self, cos: f32) -> f32 {
        let spread = (self.cos_hi - self.cos_lo).max(0.01);
        (1.0 - 0.3 * (self.cos_hi - cos) / spread).clamp(0.0, 1.0)
    }
}

// ---------------------------------------------------------------------------
// 30-second learning hold
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSample {
    pub ts_ms: i64,
    pub features: WindowFeatures,
    pub slot: TimeSlot,
    pub hw: u64,
    pub mode: InteractionMode,
    pub embedding: Option<Vec<f32>>,
}

/// Verified windows wait here before they may update the profile. A lock
/// discards everything still held, so an impostor's last 30 s never leaks
/// into the owner model.
#[derive(Debug, Default)]
pub struct LearningBuffer {
    q: VecDeque<PendingSample>,
    hold_ms: i64,
}

impl LearningBuffer {
    pub fn new(hold_ms: i64) -> Self {
        Self { q: VecDeque::new(), hold_ms }
    }
    pub fn push(&mut self, s: PendingSample) {
        if self.q.len() >= 64 {
            self.q.pop_front();
        }
        self.q.push_back(s);
    }
    pub fn drain_ready(&mut self, now_ms: i64) -> Vec<PendingSample> {
        let mut out = Vec::new();
        while let Some(f) = self.q.front() {
            if now_ms - f.ts_ms >= self.hold_ms {
                out.push(self.q.pop_front().unwrap());
            } else {
                break;
            }
        }
        out
    }
    pub fn discard_all(&mut self) -> usize {
        let n = self.q.len();
        self.q.clear();
        n
    }
    pub fn len(&self) -> usize {
        self.q.len()
    }
    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }
}

/// Features that are uninformative for this window (missing modality, context
/// flags, or typing speed while watching media) and must be neutralised.
pub fn feature_mask(v: &[f32], mode: InteractionMode) -> [bool; FEATURE_DIM] {
    let mut m = [false; FEATURE_DIM];
    m[idx::HAS_KEYS] = true;
    m[idx::HAS_MOUSE] = true;
    m[idx::FULLSCREEN] = true;
    let has_keys = v[idx::HAS_KEYS] > 0.5;
    let has_mouse = v[idx::HAS_MOUSE] > 0.5;
    if !has_keys || mode == InteractionMode::MediaNight {
        idx::KEYSTROKE.for_each(|i| m[i] = true);
    }
    if !has_keys {
        idx::ERROR.for_each(|i| m[i] = true);
    }
    if !has_mouse {
        (idx::M_SPEED_MEAN..=idx::M_OVERSHOOT_ANGLE).for_each(|i| m[i] = true);
    }
    m
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustConfig {
    pub initial_trust: f32,
    pub dead_zone_trust: f32,
    pub alpha_max: f32,
    pub new_session_gap_ms: i64,
    pub idle_decay_after_ms: i64,
    pub idle_decay_per_s: f32,
    pub idle_floor: f32,
    pub step_up_timeout_ms: i64,
    pub step_up_success_trust: f32,
}

impl Default for TrustConfig {
    fn default() -> Self {
        Self {
            initial_trust: 95.0,
            dead_zone_trust: 55.0,
            alpha_max: 0.45,
            new_session_gap_ms: 10 * 60_000,
            idle_decay_after_ms: 120_000,
            idle_decay_per_s: 0.05,
            idle_floor: 70.0,
            step_up_timeout_ms: 45_000,
            step_up_success_trust: 90.0,
        }
    }
}

pub struct TrustEngine {
    cfg: TrustConfig,
    score: f32,
    stage: Stage,
    models: HashMap<u64, AnomalyModels>,
    centroids: Option<CentroidBank>,
    embedder: Option<Box<dyn Embedder>>,
    history: VecDeque<Vec<f32>>,
    last_window_ms: Option<i64>,
    last_tick_ms: Option<i64>,
    guest_until_ms: Option<i64>,
    step_up_pending_since: Option<i64>,
    force_step_up: Option<String>,
    enforcement_frozen: bool,
}

impl TrustEngine {
    pub fn new(cfg: TrustConfig) -> Self {
        let score = cfg.initial_trust;
        Self {
            cfg,
            score,
            stage: Stage::ColdStart,
            models: HashMap::new(),
            centroids: None,
            embedder: None,
            history: VecDeque::with_capacity(32),
            last_window_ms: None,
            last_tick_ms: None,
            guest_until_ms: None,
            step_up_pending_since: None,
            force_step_up: None,
            enforcement_frozen: false,
        }
    }

    pub fn trust(&self) -> f32 {
        self.score
    }
    pub fn stage(&self) -> Stage {
        self.stage
    }
    pub fn set_stage(&mut self, s: Stage) {
        self.stage = s;
    }
    pub fn set_models(&mut self, hw: u64, m: AnomalyModels) {
        self.models.insert(hw, m);
    }
    pub fn set_centroids(&mut self, bank: Option<CentroidBank>) {
        self.centroids = bank;
    }
    pub fn has_models(&self) -> bool {
        !self.models.is_empty()
    }
    pub fn set_embedder(&mut self, e: Box<dyn Embedder>) {
        self.embedder = Some(e);
    }
    pub fn has_embedder(&self) -> bool {
        self.embedder.is_some()
    }
    pub fn model_kind(&self) -> &'static str {
        match (self.stage, self.embedder.is_some() && self.centroids.is_some(), !self.models.is_empty()) {
            (Stage::ColdStart, _, _) => "collecting",
            (Stage::Production, true, _) => "1D-CNN+BiGRU embedding + IF/LOF",
            (_, _, true) => "IsolationForest + LOF",
            _ => "training",
        }
    }

    pub fn guest_until(&self) -> Option<i64> {
        self.guest_until_ms
    }
    pub fn set_guest(&mut self, until_ms: Option<i64>) {
        self.guest_until_ms = until_ms;
        if until_ms.is_none() {
            self.score = self.score.max(self.cfg.step_up_success_trust);
        }
    }
    fn guest_active(&self, now_ms: i64) -> bool {
        self.guest_until_ms.map(|u| now_ms < u).unwrap_or(false)
    }

    /// Freeze/unfreeze enforcement (e.g. during an active strike lockdown).
    pub fn set_enforcement_frozen(&mut self, frozen: bool) {
        self.enforcement_frozen = frozen;
    }

    /// A new, never-seen HID device appeared.
    pub fn flag_new_device(&mut self) {
        self.force_step_up = Some("New input device connected".into());
    }

    pub fn begin_session(&mut self, ctx: &ContextSnapshot) {
        self.score = if ctx.dead_zone { self.cfg.dead_zone_trust } else { self.cfg.initial_trust };
        self.history.clear();
        self.step_up_pending_since = None;
    }

    /// Called after the OS session was locked by us.
    pub fn on_locked(&mut self) {
        self.history.clear();
        self.step_up_pending_since = None;
        self.force_step_up = None;
        self.last_window_ms = None;
    }

    /// Drop a pending step-up without changing trust (monitor-only mode never shows prompts).
    pub fn cancel_step_up(&mut self) {
        self.step_up_pending_since = None;
    }

    pub fn on_step_up_result(&mut self, ok: bool) -> Action {
        self.step_up_pending_since = None;
        if ok {
            self.score = self.score.max(self.cfg.step_up_success_trust);
            Action::None
        } else {
            // In every stage a failed biometric check locks; the daemon decides
            // whether it counts as a strike (not during cold start).
            Action::Lock(LockReason::StepUpFailed)
        }
    }

    fn mask_for(&self, w: &WindowFeatures, mode: InteractionMode) -> [bool; FEATURE_DIM] {
        feature_mask(&w.vector, mode)
    }

    /// Reconnaissance multiplier: rapid scan-and-jump switching through file
    /// managers / settings / terminals that is unlike the owner's baseline.
    fn recon_factor(&self, w: &WindowFeatures, model: Option<&AnomalyModels>) -> f32 {
        let owner_spm = model.map(|m| m.scaler.mean[idx::A_SWITCH_RATE] * 30.0).unwrap_or(4.0);
        let recon = w.vector[idx::A_RECON];
        let short = w.vector[idx::A_SHORT_DWELL];
        if owner_spm < 8.0 && w.switches_per_min >= 12.0 && recon >= 0.5 && short >= 0.6 {
            if w.switches_per_min >= 20.0 {
                0.3
            } else {
                0.5
            }
        } else {
            1.0
        }
    }

    /// Periodic tick (1 Hz): idle decay and step-up timeout.
    pub fn tick(&mut self, now_ms: i64, idle_ms: i64, mode: InteractionMode) -> Action {
        let dt_s = self.last_tick_ms.map(|t| ((now_ms - t) as f32 / 1000.0).clamp(0.0, 5.0)).unwrap_or(0.0);
        self.last_tick_ms = Some(now_ms);
        if let Some(t0) = self.step_up_pending_since {
            if now_ms - t0 > self.cfg.step_up_timeout_ms {
                self.step_up_pending_since = None;
                if self.stage >= Stage::Calibration && !self.guest_active(now_ms) && !self.enforcement_frozen {
                    return Action::Lock(LockReason::StepUpTimeout);
                }
            }
        }
        if mode != InteractionMode::MediaNight && idle_ms > self.cfg.idle_decay_after_ms && self.score > self.cfg.idle_floor
        {
            self.score = (self.score - self.cfg.idle_decay_per_s * dt_s).max(self.cfg.idle_floor);
        }
        if let Some(u) = self.guest_until_ms {
            if now_ms >= u {
                self.guest_until_ms = None;
            }
        }
        Action::None
    }

    pub fn evaluate(&mut self, w: &WindowFeatures, ctx: &ContextSnapshot, now_ms: i64) -> Decision {
        if let Some(last) = self.last_window_ms {
            if now_ms - last > self.cfg.new_session_gap_ms {
                self.begin_session(ctx);
            }
        } else {
            self.begin_session(ctx);
        }
        self.last_window_ms = Some(now_ms);

        if self.history.len() >= 32 {
            self.history.pop_front();
        }
        self.history.push_back(w.vector.clone());

        let guest = self.guest_active(now_ms);

        // ----- Stage 1: collect only — but hard signals are still enforced -----
        // A brand-new profile can't judge behaviour yet, yet scripted input and an
        // unknown keyboard are suspicious on their own, so they trigger a step-up
        // (never an automatic lock) even during cold start.
        if self.stage == Stage::ColdStart {
            let mut action = Action::None;
            if !guest && !self.enforcement_frozen && self.step_up_pending_since.is_none() {
                if let Some(reason) = w.bot {
                    self.step_up_pending_since = Some(now_ms);
                    action = Action::StepUp { reason: format!("Inhuman input pattern ({reason:?})") };
                } else if let Some(r) = self.force_step_up.take() {
                    self.step_up_pending_since = Some(now_ms);
                    action = Action::StepUp { reason: r };
                }
            }
            return Decision {
                trust: self.score,
                band: Band::of(self.score),
                stage: self.stage,
                similarity: None,
                ensemble_similarity: None,
                embedding_similarity: None,
                action,
                fast_sampling: false,
                learnable: !guest && w.bot.is_none() && self.step_up_pending_since.is_none(),
                embedding: None,
            };
        }

        // ----- Similarity -----
        let model = self.models.get(&ctx.hw_profile).or_else(|| self.models.values().max_by_key(|m| m.trained_on));
        let mask = self.mask_for(w, ctx.mode);
        let ens = model.map(|m| m.similarity(&w.vector, &mask));

        // Embeddings are computed from Stage 2 on (so verified windows carry them and
        // per-slot centroids can be built); they are *scored* only in Stage 3.
        let mut embedding = None;
        let mut emb_sim = None;
        if let Some(e) = self.embedder.as_mut() {
            let t = e.seq_len();
            if self.history.len() >= t.min(4) {
                let mut seq: Vec<Vec<f32>> = self.history.iter().rev().take(t).rev().cloned().collect();
                while seq.len() < t {
                    seq.insert(0, seq[0].clone());
                }
                if let Ok(emb) = e.embed(&seq) {
                    if self.stage == Stage::Production {
                        if let Some(bank) = self.centroids.as_ref() {
                            if let Some(c) = bank.blended(&ctx.weights, ctx.slot.weekend, ctx.hw_profile) {
                                emb_sim = Some(bank.similarity(cosine(&emb, &c)));
                            }
                        }
                    }
                    embedding = Some(emb);
                }
            }
        }

        let (w_emb, w_ens) = if ctx.mode == InteractionMode::MediaNight { (0.2, 0.8) } else { (0.6, 0.4) };
        let mut sim = match (emb_sim, ens) {
            (Some(a), Some(b)) => Some(w_emb * a + w_ens * b),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(s) = sim.as_mut() {
            *s *= self.recon_factor(w, model);
        }

        // ----- EWMA update -----
        if let Some(reason) = w.bot {
            self.score = self.score.min(5.0);
            let action = if guest || self.enforcement_frozen {
                Action::None
            } else if self.stage == Stage::Production {
                Action::Lock(LockReason::BotInput(format!("{reason:?}")))
            } else {
                self.step_up_pending_since.get_or_insert(now_ms);
                Action::StepUp { reason: format!("Inhuman input pattern ({reason:?})") }
            };
            return self.decision(now_ms, sim, ens, emb_sim, action, false, embedding);
        }
        if let Some(s) = sim {
            let evidence = (w.keystrokes as f32 / 35.0 + w.mouse_events as f32 / 150.0).clamp(0.25, 1.0);
            let alpha = self.cfg.alpha_max * evidence;
            self.score = alpha * (100.0 * s) + (1.0 - alpha) * self.score;
        }
        if self.stage == Stage::Calibration {
            self.score = self.score.max(25.0); // Stage 2 never auto-locks.
        }

        // ----- Enforcement -----
        let band = Band::of(self.score);
        let mut action = Action::None;
        if !guest && !self.enforcement_frozen {
            if let Some(r) = self.force_step_up.take() {
                if self.step_up_pending_since.is_none() {
                    self.step_up_pending_since = Some(now_ms);
                    action = Action::StepUp { reason: r };
                }
            }
            match band {
                Band::Impostor if self.stage == Stage::Production => {
                    action = Action::Lock(LockReason::ImpostorConfirmed { trust: self.score });
                }
                Band::Suspicious | Band::Impostor if self.step_up_pending_since.is_none() => {
                    self.step_up_pending_since = Some(now_ms);
                    action = Action::StepUp { reason: format!("Behaviour drift (trust {:.0})", self.score) };
                }
                _ => {}
            }
        }
        let learnable = !guest && band == Band::Trusted && self.step_up_pending_since.is_none();
        self.decision(now_ms, sim, ens, emb_sim, action, learnable, embedding)
    }

    #[allow(clippy::too_many_arguments)]
    fn decision(
        &self,
        _now_ms: i64,
        sim: Option<f32>,
        ens: Option<f32>,
        emb: Option<f32>,
        action: Action,
        learnable: bool,
        embedding: Option<Vec<f32>>,
    ) -> Decision {
        let band = Band::of(self.score);
        Decision {
            trust: self.score,
            band,
            stage: self.stage,
            similarity: sim,
            ensemble_similarity: ens,
            embedding_similarity: emb,
            action,
            fast_sampling: band != Band::Trusted,
            learnable,
            embedding,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml::anomaly::XorShift64;
    use crate::ml::context::{gaussian_slot_weights, TimeSlot};

    fn ctx(dead: bool) -> ContextSnapshot {
        ContextSnapshot {
            slot: TimeSlot { slot: 3, weekend: false },
            hour: 10.5,
            weights: gaussian_slot_weights(10.5),
            mode: InteractionMode::WorkActive,
            hw_profile: 0,
            dead_zone: dead,
        }
    }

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

    fn trained_engine(stage: Stage) -> (TrustEngine, XorShift64) {
        let mut rng = XorShift64::new(9);
        let data: Vec<Vec<f32>> = (0..400).map(|_| window(&mut rng, 0.0).vector).collect();
        let mut e = TrustEngine::new(TrustConfig::default());
        e.set_models(0, AnomalyModels::train(&data, &mut rng).unwrap());
        e.set_stage(stage);
        (e, rng)
    }

    #[test]
    fn owner_stays_trusted() {
        let (mut e, mut rng) = trained_engine(Stage::Production);
        for i in 0..40 {
            let d = e.evaluate(&window(&mut rng, 0.0), &ctx(false), i * 5000);
            assert_eq!(d.action, Action::None, "window {i} trust {}", d.trust);
        }
        assert!(e.trust() > 80.0, "trust {}", e.trust());
    }

    #[test]
    fn impostor_locked_within_15_seconds() {
        let (mut e, mut rng) = trained_engine(Stage::Production);
        let mut t = 0i64;
        for _ in 0..5 {
            e.evaluate(&window(&mut rng, 0.0), &ctx(false), t);
            t += 5000;
        }
        let start = t;
        let mut locked_at = None;
        let mut window_ms = 5000;
        for _ in 0..20 {
            t += window_ms;
            let d = e.evaluate(&window(&mut rng, 0.6), &ctx(false), t);
            window_ms = if d.fast_sampling { 2000 } else { 5000 };
            if let Action::Lock(_) = d.action {
                locked_at = Some(t);
                break;
            }
        }
        let dt = locked_at.expect("never locked") - start;
        assert!((5000..=15000).contains(&dt), "locked after {dt} ms");
    }

    #[test]
    fn calibration_stage_never_locks() {
        let (mut e, mut rng) = trained_engine(Stage::Calibration);
        let mut saw_step_up = false;
        for i in 0..20 {
            let d = e.evaluate(&window(&mut rng, 0.8), &ctx(false), i * 2000);
            assert!(!matches!(d.action, Action::Lock(_)));
            saw_step_up |= matches!(d.action, Action::StepUp { .. });
        }
        assert!(saw_step_up);
        assert!(e.trust() >= 25.0);
    }

    #[test]
    fn dead_zone_starts_low_and_guest_mode_pauses() {
        let (mut e, mut rng) = trained_engine(Stage::Production);
        let d = e.evaluate(&window(&mut rng, 0.0), &ctx(true), 0);
        assert!(d.trust < 80.0, "dead-zone start {}", d.trust);
        e.set_guest(Some(1_000_000));
        for i in 1..20 {
            let d = e.evaluate(&window(&mut rng, 0.8), &ctx(false), i * 2000);
            assert_eq!(d.action, Action::None);
            assert!(!d.learnable);
        }
    }

    #[test]
    fn cold_start_still_challenges_bots_and_new_devices() {
        let mut e = TrustEngine::new(TrustConfig::default());
        let mut rng = XorShift64::new(4);
        let mut w = window(&mut rng, 0.0);
        assert_eq!(e.evaluate(&w, &ctx(false), 0).action, Action::None);
        w.bot = Some(crate::ml::features::BotReason::ScriptedMouse);
        let d = e.evaluate(&w, &ctx(false), 5000);
        assert!(matches!(d.action, Action::StepUp { .. }));
        assert!(!d.learnable);
        assert!(matches!(e.on_step_up_result(false), Action::Lock(LockReason::StepUpFailed)));
        e.flag_new_device();
        let d = e.evaluate(&window(&mut rng, 0.0), &ctx(false), 10_000);
        assert!(matches!(d.action, Action::StepUp { .. }));
    }

    #[test]
    fn bot_window_locks_in_production() {
        let (mut e, mut rng) = trained_engine(Stage::Production);
        let mut w = window(&mut rng, 0.0);
        w.bot = Some(crate::ml::features::BotReason::RoboticKeyCadence);
        let d = e.evaluate(&w, &ctx(false), 0);
        assert!(matches!(d.action, Action::Lock(LockReason::BotInput(_))));
    }

    #[test]
    fn learning_buffer_holds_30s_and_discards() {
        let mut b = LearningBuffer::new(30_000);
        let mut rng = XorShift64::new(1);
        for t in [0i64, 10_000, 20_000] {
            b.push(PendingSample {
                ts_ms: t,
                features: window(&mut rng, 0.0),
                slot: TimeSlot { slot: 0, weekend: false },
                hw: 0,
                mode: InteractionMode::WorkActive,
                embedding: None,
            });
        }
        assert_eq!(b.drain_ready(35_000).len(), 1);
        assert_eq!(b.discard_all(), 2);
    }

    #[test]
    fn centroid_bank_blends_and_calibrates() {
        let mut rng = XorShift64::new(5);
        let samples: Vec<(TimeSlot, u64, Vec<f32>)> = (0..200)
            .map(|i| {
                let slot = TimeSlot { slot: (i % 3) as u8 + 2, weekend: false };
                let e: Vec<f32> = (0..16).map(|j| 1.0 + j as f32 * 0.1 + 0.1 * rng.unit()).collect();
                (slot, 0u64, e)
            })
            .collect();
        let bank = CentroidBank::build(&samples).unwrap();
        let c = bank.blended(&gaussian_slot_weights(10.5), false, 0).unwrap();
        let own: Vec<f32> = (0..16).map(|j| 1.05 + j as f32 * 0.1).collect();
        let other: Vec<f32> = (0..16).map(|j| if j % 2 == 0 { 1.0 } else { -1.0 }).collect();
        assert!(bank.similarity(cosine(&own, &c)) > 0.9);
        assert!(bank.similarity(cosine(&other, &c)) < 0.1);
    }
}
