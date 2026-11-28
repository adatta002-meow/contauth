//! Offline accuracy evaluation on **real** recorded data.
//!
//! Given the owner's windows and other people's windows (exports from
//! `cadenced export-training-data` or replayed public keystroke datasets), this
//! measures exactly what matters for continuous authentication:
//!
//! * window-level **EER** (equal error rate of the Stage-2 IF+LOF similarity);
//! * **false locks / hour** and step-ups / hour when the *owner* uses the device
//!   (held-out chronological 30 %), streaming through the real [`TrustEngine`];
//! * **time-to-lock** and **lock rate** when *someone else* takes over a warm
//!   owner session (1-minute takeovers, step-ups failed as an intruder would).

use crate::ml::anomaly::{AnomalyModels, XorShift64};
use crate::ml::context::{gaussian_slot_weights, ContextSnapshot, InteractionMode, TimeSlot};
use crate::ml::features::{idx, WindowFeatures};
use crate::ml::trust_engine::{feature_mask, Action, Stage, TrustConfig, TrustEngine};
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct SubjectData {
    pub name: String,
    /// Chronological (vector, keystrokes) windows.
    pub windows: Vec<(Vec<f32>, u32)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImpostorResult {
    pub subject: String,
    pub windows: usize,
    pub window_far_at_eer: f32,
    pub sessions: usize,
    pub locked_sessions: usize,
    pub median_time_to_lock_s: Option<f32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvalReport {
    pub owner: String,
    pub owner_train_windows: usize,
    pub owner_test_windows: usize,
    pub impostor_windows: usize,
    pub window_eer: f32,
    pub eer_similarity_threshold: f32,
    pub owner_hours_simulated: f64,
    pub false_locks_per_hour: f64,
    pub step_ups_per_hour: f64,
    pub impostor_sessions: usize,
    pub impostor_lock_rate: f32,
    pub median_time_to_lock_s: Option<f32>,
    pub p90_time_to_lock_s: Option<f32>,
    pub per_impostor: Vec<ImpostorResult>,
}

fn window(v: &[f32], keys: u32, fast: bool) -> WindowFeatures {
    let dur_us = if fast { 2_000_000 } else { 5_000_000 };
    WindowFeatures {
        start_us: 0,
        end_us: dur_us,
        vector: v.to_vec(),
        keystrokes: keys,
        mouse_events: if v[idx::HAS_MOUSE] > 0.5 { 150 } else { 0 },
        clicks: 0,
        scrolls: 0,
        space_nav_frac: 0.0,
        fullscreen_frac: 0.0,
        switches_per_min: v[idx::A_SWITCH_RATE] * 30.0,
        bot: None,
    }
}

fn ctx() -> ContextSnapshot {
    ContextSnapshot {
        slot: TimeSlot { slot: 3, weekend: false },
        hour: 10.5,
        weights: gaussian_slot_weights(10.5),
        mode: InteractionMode::WorkActive,
        hw_profile: 0,
        dead_zone: false,
    }
}

fn engine(models: &AnomalyModels) -> TrustEngine {
    let mut e = TrustEngine::new(TrustConfig::default());
    e.set_models(0, models.clone());
    e.set_stage(Stage::Production);
    e
}

fn quantile(v: &mut [f32], q: f32) -> Option<f32> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    Some(v[((v.len() - 1) as f32 * q).round() as usize])
}

/// Equal error rate between genuine and impostor similarity scores.
pub fn eer(genuine: &[f32], impostor: &[f32]) -> (f32, f32) {
    let mut thr: Vec<f32> = genuine.iter().chain(impostor).copied().collect();
    thr.sort_by(|a, b| a.total_cmp(b));
    thr.dedup();
    let mut best = (1.0f32, 0.0f32, f32::MAX);
    for &t in &thr {
        let frr = genuine.iter().filter(|&&s| s < t).count() as f32 / genuine.len() as f32;
        let far = impostor.iter().filter(|&&s| s >= t).count() as f32 / impostor.len() as f32;
        let gap = (frr - far).abs();
        if gap < best.2 {
            best = ((frr + far) / 2.0, t, gap);
        }
    }
    (best.0, best.1)
}

/// Evaluate one owner against everyone else. Returns `None` if there is too little data.
pub fn evaluate(owner: &SubjectData, others: &[SubjectData], seed: u64) -> Option<EvalReport> {
    let n = owner.windows.len();
    let split = (n as f32 * 0.7) as usize;
    if split < AnomalyModels::MIN_SAMPLES || n - split < 12 || others.iter().all(|o| o.windows.is_empty()) {
        return None;
    }
    let train: Vec<Vec<f32>> = owner.windows[..split].iter().map(|w| w.0.clone()).collect();
    let test = &owner.windows[split..];
    let mut rng = XorShift64::new(seed.max(1));
    let models = AnomalyModels::train(&train, &mut rng)?;
    let sim = |v: &[f32]| models.similarity(v, &feature_mask(v, InteractionMode::WorkActive));

    // ---- window level ----
    let genuine: Vec<f32> = test.iter().map(|w| sim(&w.0)).collect();
    let mut impostor_all = Vec::new();
    let mut per_sim: Vec<Vec<f32>> = Vec::new();
    for o in others {
        let s: Vec<f32> = o.windows.iter().map(|w| sim(&w.0)).collect();
        impostor_all.extend_from_slice(&s);
        per_sim.push(s);
    }
    let (window_eer, thr) = eer(&genuine, &impostor_all);

    // ---- owner stream: false locks ----
    let mut e = engine(&models);
    let (mut t_ms, mut fast, mut locks, mut steps, mut secs) = (0i64, false, 0u32, 0u32, 0f64);
    for (v, k) in test {
        let d = e.evaluate(&window(v, *k, fast), &ctx(), t_ms);
        let dt = if fast { 2000 } else { 5000 };
        t_ms += dt;
        secs += dt as f64 / 1000.0;
        fast = d.fast_sampling;
        match d.action {
            Action::StepUp { .. } => {
                steps += 1;
                e.on_step_up_result(true); // the owner passes Hello / Touch ID
            }
            Action::Lock(_) => {
                locks += 1;
                e.on_locked();
                e.begin_session(&ctx());
                fast = false;
            }
            Action::None => {}
        }
    }
    let hours = secs / 3600.0;

    // ---- impostor takeovers of a warm owner session ----
    let warm: Vec<&(Vec<f32>, u32)> = owner.windows[..split].iter().rev().take(5).collect();
    let mut ttl_all = Vec::new();
    let mut sessions_all = 0;
    let mut per_impostor = Vec::new();
    for (o, sims) in others.iter().zip(&per_sim) {
        let mut ttl = Vec::new();
        let mut sessions = 0;
        for chunk in o.windows.chunks(12).take(50) {
            if chunk.len() < 6 {
                continue;
            }
            sessions += 1;
            let mut e = engine(&models);
            let mut t = 0i64;
            for (v, k) in &warm {
                e.evaluate(&window(v, *k, false), &ctx(), t);
                t += 5000;
            }
            let start = t;
            let mut fast = false;
            for (v, k) in chunk {
                t += if fast { 2000 } else { 5000 };
                let d = e.evaluate(&window(v, *k, fast), &ctx(), t);
                fast = d.fast_sampling;
                let locked = match d.action {
                    Action::Lock(_) => true,
                    Action::StepUp { .. } => matches!(e.on_step_up_result(false), Action::Lock(_)),
                    Action::None => false,
                };
                if locked {
                    ttl.push((t - start) as f32 / 1000.0);
                    break;
                }
            }
        }
        sessions_all += sessions;
        ttl_all.extend_from_slice(&ttl);
        per_impostor.push(ImpostorResult {
            subject: o.name.clone(),
            windows: o.windows.len(),
            window_far_at_eer: if sims.is_empty() { 0.0 } else { sims.iter().filter(|&&s| s >= thr).count() as f32 / sims.len() as f32 },
            sessions,
            locked_sessions: ttl.len(),
            median_time_to_lock_s: quantile(&mut ttl.clone(), 0.5),
        });
    }

    Some(EvalReport {
        owner: owner.name.clone(),
        owner_train_windows: split,
        owner_test_windows: test.len(),
        impostor_windows: impostor_all.len(),
        window_eer,
        eer_similarity_threshold: thr,
        owner_hours_simulated: hours,
        false_locks_per_hour: if hours > 0.0 { locks as f64 / hours } else { 0.0 },
        step_ups_per_hour: if hours > 0.0 { steps as f64 / hours } else { 0.0 },
        impostor_sessions: sessions_all,
        impostor_lock_rate: if sessions_all > 0 { ttl_all.len() as f32 / sessions_all as f32 } else { 0.0 },
        median_time_to_lock_s: quantile(&mut ttl_all.clone(), 0.5),
        p90_time_to_lock_s: quantile(&mut ttl_all, 0.9),
        per_impostor,
    })
}

/// Leave-one-out: every subject takes a turn as the owner.
pub fn evaluate_all(subjects: &[SubjectData], seed: u64) -> Vec<EvalReport> {
    (0..subjects.len())
        .filter_map(|i| {
            let others: Vec<SubjectData> = subjects.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, s)| s.clone()).collect();
            evaluate(&subjects[i], &others, seed + i as u64)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ml::features::FEATURE_DIM;

    fn subject(name: &str, shift: f32, n: usize, seed: u64) -> SubjectData {
        let mut rng = XorShift64::new(seed);
        let windows = (0..n)
            .map(|_| {
                let mut v: Vec<f32> =
                    (0..FEATURE_DIM).map(|i| 0.5 + 0.02 * i as f32 + shift * ((i % 3) as f32 - 1.0) + 0.05 * (rng.unit() - 0.5)).collect();
                v[idx::HAS_KEYS] = 1.0;
                v[idx::HAS_MOUSE] = 1.0;
                v[idx::A_SWITCH_RATE] = 0.1;
                v[idx::A_RECON] = 0.0;
                (v, 35)
            })
            .collect();
        SubjectData { name: name.into(), windows }
    }

    #[test]
    fn eer_basic() {
        let (e, _) = eer(&[0.9, 0.8, 0.85, 0.95], &[0.1, 0.2, 0.15, 0.3]);
        assert_eq!(e, 0.0);
        let (e, _) = eer(&[0.5, 0.5], &[0.5, 0.5]);
        assert!(e >= 0.5);
    }

    #[test]
    fn separable_subjects_give_low_eer_and_fast_locks() {
        let subjects = vec![subject("a", 0.0, 400, 1), subject("b", 0.4, 200, 2), subject("c", -0.4, 200, 3)];
        let r = evaluate(&subjects[0], &subjects[1..], 7).unwrap();
        assert!(r.window_eer < 0.05, "eer {}", r.window_eer);
        assert!(r.false_locks_per_hour < 0.5, "false locks/h {}", r.false_locks_per_hour);
        assert!(r.impostor_lock_rate > 0.9, "lock rate {}", r.impostor_lock_rate);
        assert!(r.median_time_to_lock_s.unwrap() <= 15.0);
        assert_eq!(evaluate_all(&subjects, 1).len(), 3, "every subject has enough data to act as owner");
    }
}
