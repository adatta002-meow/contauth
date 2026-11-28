//! Multi-modal feature extraction over sliding windows.
//!
//! A window closes every `window_ms` (5 s normally, 2 s while trust is
//! drifting), or early after 35 keystrokes / 150 mouse events. Each window
//! produces one fixed-length [`FEATURE_DIM`] vector across four behavioural
//! dimensions: keystroke dynamics, mouse kinematics, error-recovery
//! signatures and application-switching cadence.
//!
//! All latencies are divided by the rolling 60-second median press-to-press
//! interval so a tired, slower owner keeps the same *ratios* between fingers.

use crate::event::{AppCategory, InputEvent};
use crate::zones::{Hand, ModMask, Zone, ZONE_COUNT};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub const FEATURE_DIM: usize = 56;

/// Index layout of the feature vector.
pub mod idx {
    use std::ops::Range;
    pub const DWELL: Range<usize> = 0..8;
    pub const FLIGHT_RP: Range<usize> = 8..13;
    pub const FLIGHT_PP: Range<usize> = 13..18;
    pub const ROLLOVER: usize = 18;
    pub const KEYS_PER_SEC: usize = 19;
    pub const SPEED_MEDIAN: usize = 20;
    pub const FLIGHT_CV: usize = 21;
    pub const KEYSTROKE: Range<usize> = 0..22;

    pub const M_SPEED_MEAN: usize = 22;
    pub const M_SPEED_P90: usize = 23;
    pub const M_ACCEL: usize = 24;
    pub const M_TIME_TO_PEAK: usize = 25;
    pub const M_ACC_DEC_RATIO: usize = 26;
    pub const M_EFFICIENCY: usize = 27;
    pub const M_JITTER: usize = 28;
    pub const M_HOVER: usize = 29;
    pub const M_OVERSHOOT_RATE: usize = 30;
    pub const M_OVERSHOOT_ANGLE: usize = 31;
    pub const M_SCROLL_RATE: usize = 32;
    pub const M_CLICK_RATE: usize = 33;
    pub const MOUSE: Range<usize> = 22..34;
    pub const MOUSE_GEOMETRY: Range<usize> = 25..32;

    pub const SLIP: Range<usize> = 34..42;
    pub const ERR_LATENCY: usize = 42;
    pub const DEL_SINGLE: usize = 43;
    pub const DEL_HOLD: usize = 44;
    pub const DEL_WORD: usize = 45;
    pub const BS_RATE: usize = 46;
    pub const ERROR: Range<usize> = 34..47;

    pub const A_SWITCH_RATE: usize = 47;
    pub const A_DWELL: usize = 48;
    pub const A_SHORT_DWELL: usize = 49;
    pub const A_KEYBOARD_RATIO: usize = 50;
    pub const A_MOUSE_RATIO: usize = 51;
    pub const A_RECON: usize = 52;
    pub const APP: Range<usize> = 47..53;

    pub const HAS_KEYS: usize = 53;
    pub const HAS_MOUSE: usize = 54;
    pub const FULLSCREEN: usize = 55;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BotReason {
    RoboticKeyCadence,
    UniformDwell,
    ScriptedMouse,
}

/// One closed window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowFeatures {
    pub start_us: u64,
    pub end_us: u64,
    /// NaN marks a feature with no observation yet (serialised as JSON `null`).
    #[serde(with = "nan_as_null")]
    pub vector: Vec<f32>,
    pub keystrokes: u32,
    pub mouse_events: u32,
    pub clicks: u32,
    pub scrolls: u32,
    /// Fraction of keystrokes that were Space/Enter/Nav (media-watching signal).
    pub space_nav_frac: f32,
    pub fullscreen_frac: f32,
    pub switches_per_min: f32,
    pub bot: Option<BotReason>,
}

impl WindowFeatures {
    pub fn duration_s(&self) -> f32 {
        (self.end_us.saturating_sub(self.start_us)) as f32 / 1e6
    }
}

mod nan_as_null {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(v: &[f32], s: S) -> Result<S::Ok, S::Error> {
        let o: Vec<Option<f32>> = v.iter().map(|x| x.is_finite().then_some(*x)).collect();
        o.serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<f32>, D::Error> {
        let o: Vec<Option<f32>> = Vec::deserialize(d)?;
        Ok(o.into_iter().map(|x| x.unwrap_or(f32::NAN)).collect())
    }
}

#[derive(Debug, Clone)]
pub struct ExtractorConfig {
    pub window_ms: u32,
    pub fast_window_ms: u32,
    pub max_keys: u32,
    pub max_mouse: u32,
    pub min_window_ms: u32,
    pub stroke_pause_ms: u32,
    pub mouse_decimate_us: u64,
}

impl Default for ExtractorConfig {
    fn default() -> Self {
        Self {
            window_ms: 5000,
            fast_window_ms: 2000,
            max_keys: 35,
            max_mouse: 150,
            min_window_ms: 1000,
            stroke_pause_ms: 150,
            mouse_decimate_us: 4000,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Acc {
    n: u32,
    sum: f64,
    sumsq: f64,
}

impl Acc {
    fn merge(&mut self, o: &Acc) {
        self.n += o.n;
        self.sum += o.sum;
        self.sumsq += o.sumsq;
    }
    #[inline]
    fn add(&mut self, x: f64) {
        self.n += 1;
        self.sum += x;
        self.sumsq += x * x;
    }
    fn mean(&self) -> Option<f64> {
        (self.n > 0).then(|| self.sum / self.n as f64)
    }
    fn cv(&self) -> Option<f64> {
        if self.n < 2 {
            return None;
        }
        let m = self.sum / self.n as f64;
        let var = (self.sumsq / self.n as f64 - m * m).max(0.0);
        (m.abs() > 1e-9).then(|| var.sqrt() / m)
    }
    fn std(&self) -> Option<f64> {
        if self.n < 2 {
            return None;
        }
        let m = self.sum / self.n as f64;
        Some((self.sumsq / self.n as f64 - m * m).max(0.0).sqrt())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwitchMethod {
    Keyboard,
    Mouse,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct SwitchRec {
    ts_us: u64,
    method: SwitchMethod,
    category: AppCategory,
    prev_dwell_s: f32,
}

/// Digraph transition class between two zones.
fn transition_class(a: Zone, b: Zone) -> usize {
    if a == Zone::SpaceEnter || b == Zone::SpaceEnter {
        return 3;
    }
    if matches!(a, Zone::Modifier | Zone::BackspaceDel | Zone::NavArrows)
        || matches!(b, Zone::Modifier | Zone::BackspaceDel | Zone::NavArrows)
    {
        return 4;
    }
    if a == b {
        return 0;
    }
    match (a.hand(), b.hand()) {
        (Hand::Left, Hand::Left) | (Hand::Right, Hand::Right) => 1,
        _ => 2,
    }
}

/// Per-second accumulator bucket. A window is the merge of the buckets that
/// fall inside the trailing 5-second span, so "fast sampling" (every 2 s)
/// still scores full 5-second spans and stays comparable with the training data.
#[derive(Debug, Clone, Default)]
struct WindowAcc {
    dwell: [Acc; ZONE_COUNT],
    dwell_all: Acc,
    rp: [Acc; 5],
    pp: [Acc; 5],
    pp_all: Acc,
    digraphs: u32,
    rollovers: u32,
    keys: u32,
    space_nav: u32,
    slip_hist: [u32; ZONE_COUNT],
    err_latency: Acc,
    del_single: u32,
    del_hold: u32,
    del_word: u32,
    bs_count: u32,
    speed: Acc,
    speeds: Vec<f32>,
    accel: Acc,
    ttp: Acc,
    accdec: Acc,
    eff: Acc,
    jitter: Acc,
    hover: Acc,
    overshoots: u32,
    click_strokes: u32,
    over_angle: Acc,
    scrolls: u32,
    clicks: u32,
    mouse_events: u32,
    long_strokes: u32,
    robotic_strokes: u32,
    fs_us: u64,
}

impl WindowAcc {
    fn merge(&mut self, o: &WindowAcc) {
        for z in 0..ZONE_COUNT {
            self.dwell[z].merge(&o.dwell[z]);
            self.slip_hist[z] += o.slip_hist[z];
        }
        for c in 0..5 {
            self.rp[c].merge(&o.rp[c]);
            self.pp[c].merge(&o.pp[c]);
        }
        for (a, b) in [
            (&mut self.dwell_all, &o.dwell_all),
            (&mut self.pp_all, &o.pp_all),
            (&mut self.err_latency, &o.err_latency),
            (&mut self.speed, &o.speed),
            (&mut self.accel, &o.accel),
            (&mut self.ttp, &o.ttp),
            (&mut self.accdec, &o.accdec),
            (&mut self.eff, &o.eff),
            (&mut self.jitter, &o.jitter),
            (&mut self.hover, &o.hover),
            (&mut self.over_angle, &o.over_angle),
        ] {
            a.merge(b);
        }
        self.digraphs += o.digraphs;
        self.rollovers += o.rollovers;
        self.keys += o.keys;
        self.space_nav += o.space_nav;
        self.del_single += o.del_single;
        self.del_hold += o.del_hold;
        self.del_word += o.del_word;
        self.bs_count += o.bs_count;
        self.speeds.extend_from_slice(&o.speeds);
        self.overshoots += o.overshoots;
        self.click_strokes += o.click_strokes;
        self.scrolls += o.scrolls;
        self.clicks += o.clicks;
        self.mouse_events += o.mouse_events;
        self.long_strokes += o.long_strokes;
        self.robotic_strokes += o.robotic_strokes;
        self.fs_us += o.fs_us;
    }
}

const BUCKET_US: u64 = 1_000_000;

pub struct FeatureExtractor {
    cfg: ExtractorConfig,
    /// Hop between emitted windows (5 s normally, 2 s in fast sampling).
    window_ms: u32,
    first_ts: Option<u64>,
    last_emit_us: Option<u64>,
    buckets: VecDeque<(u64, WindowAcc)>,
    keys_since: u32,
    mouse_since: u32,

    // --- keystroke state (persists across windows) ---
    pending: Vec<(u16, Zone, u64)>,
    last_down: Option<(Zone, u64, u16)>,
    recent_releases: VecDeque<(u16, u64)>,
    awaiting_rp: Option<(u16, usize, u64)>,
    pp_hist: VecDeque<(u64, f32)>,
    speed_median_ms: f32,

    // --- error recovery state ---
    last_non_bs: Option<(Zone, u64)>,
    in_bs_burst: bool,
    burst_repeat: bool,
    burst_word: bool,

    // --- mouse state ---
    stroke: Vec<(u64, f32, f32)>,
    last_move_us: u64,
    last_kept_move_us: u64,

    // --- applications ---
    switches: VecDeque<SwitchRec>,
    cur_app: Option<(u32, AppCategory, u64)>,
    last_chord_us: u64,
    last_click_us: u64,
    fullscreen: bool,
    fs_mark_us: u64,

    // --- imputation of sparse features (long-run EMA of this stream) ---
    ema: [f32; FEATURE_DIM],
    ema_set: [bool; FEATURE_DIM],
}

impl FeatureExtractor {
    pub fn new(cfg: ExtractorConfig) -> Self {
        let window_ms = cfg.window_ms;
        Self {
            cfg,
            window_ms,
            first_ts: None,
            last_emit_us: None,
            buckets: VecDeque::with_capacity(8),
            keys_since: 0,
            mouse_since: 0,
            pending: Vec::with_capacity(16),
            last_down: None,
            recent_releases: VecDeque::with_capacity(8),
            awaiting_rp: None,
            pp_hist: VecDeque::with_capacity(1024),
            speed_median_ms: 200.0,
            last_non_bs: None,
            in_bs_burst: false,
            burst_repeat: false,
            burst_word: false,
            stroke: Vec::with_capacity(256),
            last_move_us: 0,
            last_kept_move_us: 0,
            switches: VecDeque::with_capacity(64),
            cur_app: None,
            last_chord_us: 0,
            last_click_us: 0,
            fullscreen: false,
            fs_mark_us: 0,
            ema: [0.0; FEATURE_DIM],
            ema_set: [false; FEATURE_DIM],
        }
    }

    /// Accumulator bucket for timestamp `t` (created on demand; old ones pruned).
    fn acc(&mut self, t: u64) -> &mut WindowAcc {
        let key = t / BUCKET_US;
        if self.buckets.back().map(|b| b.0) != Some(key) {
            if let Some(pos) = self.buckets.iter().position(|b| b.0 == key) {
                return &mut self.buckets[pos].1;
            }
            self.buckets.push_back((key, WindowAcc::default()));
            let span_buckets = (self.cfg.window_ms as u64 * 1000).div_ceil(BUCKET_US) + 2;
            while let Some(f) = self.buckets.front() {
                if key.saturating_sub(f.0) > span_buckets {
                    self.buckets.pop_front();
                } else {
                    break;
                }
            }
        }
        &mut self.buckets.back_mut().expect("just pushed").1
    }

    /// Merge the buckets inside the trailing span ending at `now_us`.
    fn merged(&self, now_us: u64) -> (WindowAcc, u64) {
        let span_us = self.cfg.window_ms as u64 * 1000;
        let start = now_us.saturating_sub(span_us).max(self.first_ts.unwrap_or(0));
        let first_key = start / BUCKET_US;
        let last_key = now_us.saturating_sub(1) / BUCKET_US;
        let mut a = WindowAcc::default();
        for (k, b) in &self.buckets {
            if *k >= first_key && *k <= last_key {
                a.merge(b);
            }
        }
        (a, start)
    }

    /// Switch between normal (5 s) and fast (2 s) sampling.
    pub fn set_fast_sampling(&mut self, fast: bool) {
        self.window_ms = if fast { self.cfg.fast_window_ms } else { self.cfg.window_ms };
    }

    pub fn window_ms(&self) -> u32 {
        self.window_ms
    }

    /// Throw away the current partially-filled window (after a lock).
    pub fn discard_window(&mut self) {
        self.buckets.clear();
        self.first_ts = None;
        self.last_emit_us = None;
        self.keys_since = 0;
        self.mouse_since = 0;
        self.stroke.clear();
        self.pending.clear();
        self.last_down = None;
        self.awaiting_rp = None;
        self.in_bs_burst = false;
    }

    pub fn ingest(&mut self, ev: &InputEvent) {
        let ts = ev.ts_us();
        if self.first_ts.is_none() {
            self.first_ts = Some(ts);
            self.last_emit_us = Some(ts);
            self.fs_mark_us = ts;
        }
        match *ev {
            InputEvent::Key { ts_us, zone, down, repeat, press_id, mods, .. } => {
                if down {
                    self.key_down(ts_us, zone, repeat, press_id, mods)
                } else {
                    self.key_up(ts_us, press_id)
                }
            }
            InputEvent::MouseMove { ts_us, x, y } => self.mouse_move(ts_us, x, y),
            InputEvent::MouseButton { ts_us, down, .. } => {
                if down {
                    self.mouse_down(ts_us)
                }
            }
            InputEvent::Scroll { ts_us, .. } => {
                let a = self.acc(ts_us);
                a.scrolls += 1;
                a.mouse_events += 1;
                self.mouse_since += 1;
            }
            InputEvent::SwitchChord { ts_us } => self.last_chord_us = ts_us,
            InputEvent::AppSwitch { ts_us, category, app_hash, fullscreen } => {
                self.app_switch(ts_us, category, app_hash, fullscreen)
            }
        }
    }

    fn key_down(&mut self, t: u64, zone: Zone, repeat: bool, press_id: u16, mods: ModMask) {
        if repeat {
            if zone == Zone::BackspaceDel && self.in_bs_burst {
                self.burst_repeat = true;
            }
            return;
        }
        self.acc(t).keys += 1;
        self.keys_since += 1;
        if matches!(zone, Zone::SpaceEnter | Zone::NavArrows) {
            self.acc(t).space_nav += 1;
        }

        // Digraph latencies relative to the previous press.
        if let Some((pz, pt, pid)) = self.last_down {
            let pp_ms = (t.saturating_sub(pt)) as f64 / 1000.0;
            if pp_ms < 1500.0 {
                let class = transition_class(pz, zone);
                self.acc(t).pp[class].add(pp_ms);
                self.acc(t).pp_all.add(pp_ms);
                self.pp_hist.push_back((t, pp_ms as f32));
                self.acc(t).digraphs += 1;
                if let Some(&(_, tr)) = self.recent_releases.iter().rev().find(|(id, _)| *id == pid) {
                    self.acc(t).rp[class].add((t as f64 - tr as f64) / 1000.0);
                } else if self.pending.iter().any(|(id, _, _)| *id == pid) {
                    // Previous key still held: rollover. Release-to-press is negative and
                    // becomes known when the previous key is released.
                    self.acc(t).rollovers += 1;
                    self.awaiting_rp = Some((pid, class, t));
                }
            }
        }
        self.last_down = Some((zone, t, press_id));

        // Pending press for dwell measurement.
        self.pending.retain(|&(_, _, td)| t.saturating_sub(td) < 2_000_000);
        if self.pending.len() >= 16 {
            self.pending.remove(0);
        }
        self.pending.push((press_id, zone, t));

        // Error-recovery signatures.
        if zone == Zone::BackspaceDel {
            self.acc(t).bs_count += 1;
            if !self.in_bs_burst {
                self.in_bs_burst = true;
                self.burst_repeat = false;
                self.burst_word = mods.has(ModMask::CTRL) || mods.has(ModMask::ALT) || mods.has(ModMask::META);
                if let Some((sz, st)) = self.last_non_bs {
                    let lat = t.saturating_sub(st);
                    if lat < 3_000_000 {
                        self.acc(t).slip_hist[sz.idx()] += 1;
                        self.acc(t).err_latency.add(lat as f64 / 1000.0);
                    }
                }
            } else if mods.has(ModMask::CTRL) || mods.has(ModMask::ALT) || mods.has(ModMask::META) {
                self.burst_word = true;
            }
        } else if zone != Zone::Modifier {
            self.close_bs_burst(t);
            self.last_non_bs = Some((zone, t));
        }
    }

    fn close_bs_burst(&mut self, t: u64) {
        if self.in_bs_burst {
            if self.burst_word {
                self.acc(t).del_word += 1;
            } else if self.burst_repeat {
                self.acc(t).del_hold += 1;
            } else {
                self.acc(t).del_single += 1;
            }
            self.in_bs_burst = false;
        }
    }

    fn key_up(&mut self, t: u64, press_id: u16) {
        if let Some(pos) = self.pending.iter().position(|(id, _, _)| *id == press_id) {
            let (_, zone, td) = self.pending.swap_remove(pos);
            let dwell_ms = (t.saturating_sub(td)) as f64 / 1000.0;
            if dwell_ms < 2000.0 {
                self.acc(t).dwell[zone.idx()].add(dwell_ms);
                self.acc(t).dwell_all.add(dwell_ms);
            }
        }
        if let Some((pid, class, t_next)) = self.awaiting_rp {
            if pid == press_id {
                self.acc(t).rp[class].add((t_next as f64 - t as f64) / 1000.0);
                self.awaiting_rp = None;
            }
        }
        if self.recent_releases.len() >= 8 {
            self.recent_releases.pop_front();
        }
        self.recent_releases.push_back((press_id, t));
    }

    fn mouse_move(&mut self, t: u64, x: f32, y: f32) {
        if t.saturating_sub(self.last_kept_move_us) < self.cfg.mouse_decimate_us {
            self.last_move_us = t;
            return;
        }
        if !self.stroke.is_empty() && t.saturating_sub(self.last_move_us) > self.cfg.stroke_pause_ms as u64 * 1000 {
            self.finish_stroke(false);
        }
        self.acc(t).mouse_events += 1;
        self.mouse_since += 1;
        self.last_move_us = t;
        self.last_kept_move_us = t;
        if self.stroke.len() < 2048 {
            self.stroke.push((t, x, y));
        }
    }

    fn mouse_down(&mut self, t: u64) {
        self.acc(t).clicks += 1;
        self.acc(t).mouse_events += 1;
        self.mouse_since += 1;
        self.last_click_us = t;
        if self.last_move_us > 0 {
            let lat = t.saturating_sub(self.last_move_us);
            if lat < 2_000_000 {
                self.acc(t).hover.add(lat as f64 / 1e6);
            }
        }
        self.finish_stroke(true);
    }

    fn finish_stroke(&mut self, clicked: bool) {
        let pts = std::mem::take(&mut self.stroke);
        if pts.len() >= 4 {
            self.analyse_stroke(&pts, clicked);
        }
        self.stroke = pts;
        self.stroke.clear();
    }

    fn analyse_stroke(&mut self, pts: &[(u64, f32, f32)], clicked: bool) {
        let (t0, x0, y0) = pts[0];
        let (tn, xn, yn) = pts[pts.len() - 1];
        let dx = xn - x0;
        let dy = yn - y0;
        let straight = (dx * dx + dy * dy).sqrt();

        let mut path = 0.0f32;
        let mut speeds: Vec<(u64, f32)> = Vec::with_capacity(pts.len());
        for w in pts.windows(2) {
            let (ta, xa, ya) = w[0];
            let (tb, xb, yb) = w[1];
            let d = ((xb - xa).powi(2) + (yb - ya).powi(2)).sqrt();
            path += d;
            let dt = (tb.saturating_sub(ta)) as f32 / 1e6;
            if dt > 0.0 {
                speeds.push((tb, d / dt));
            }
        }
        if path > 20.0 {
            self.acc(tn).eff.add((straight / path).min(1.0) as f64);
        }

        let mut sp = Acc::default();
        for &(_, v) in &speeds {
            sp.add(v as f64);
            self.acc(tn).speed.add(v as f64);
            if self.acc(tn).speeds.len() < 4096 {
                self.acc(tn).speeds.push(v);
            }
        }

        // Acceleration profile.
        let mut acc_pos = Acc::default();
        let mut acc_neg = Acc::default();
        let mut peak_i = 0usize;
        let mut peak_v = 0.0f32;
        for (i, &(_, v)) in speeds.iter().enumerate() {
            if v > peak_v {
                peak_v = v;
                peak_i = i;
            }
        }
        for (i, w) in speeds.windows(2).enumerate() {
            let dt = (w[1].0.saturating_sub(w[0].0)) as f32 / 1e6;
            if dt <= 0.0 {
                continue;
            }
            let a = (w[1].1 - w[0].1) / dt;
            self.acc(tn).accel.add(a.abs() as f64);
            if i < peak_i {
                if a > 0.0 {
                    acc_pos.add(a as f64)
                }
            } else if a < 0.0 {
                acc_neg.add(-a as f64)
            }
        }
        let dur = (tn.saturating_sub(t0)) as f32 / 1e6;
        if dur > 0.05 && !speeds.is_empty() {
            let tp = (speeds[peak_i].0.saturating_sub(t0)) as f32 / 1e6;
            self.acc(tn).ttp.add((tp / dur).clamp(0.0, 1.0) as f64);
        }
        if let (Some(p), Some(n)) = (acc_pos.mean(), acc_neg.mean()) {
            if n > 1e-6 {
                self.acc(tn).accdec.add((p / n).min(10.0));
            }
        }

        // Micro-jitter: magnitude of the second difference of position during slow
        // phases. Human hands always produce some; replayed/scripted paths produce 0.
        let mut jit = Acc::default();
        for (i, w) in pts.windows(3).enumerate() {
            let v = speeds.get(i).map(|s| s.1).unwrap_or(0.0);
            if v < 300.0 {
                let ax = w[2].1 - 2.0 * w[1].1 + w[0].1;
                let ay = w[2].2 - 2.0 * w[1].2 + w[0].2;
                jit.add(((ax * ax + ay * ay).sqrt()) as f64);
            }
        }
        if let Some(j) = jit.mean() {
            self.acc(tn).jitter.add(j);
        }

        // Overshoot & snap-back toward click targets.
        if clicked && straight > 30.0 {
            self.acc(tn).click_strokes += 1;
            let ux = dx / straight;
            let uy = dy / straight;
            let mut max_s = f32::MIN;
            let mut max_pt = (x0, y0);
            for &(_, x, y) in pts {
                let s = (x - x0) * ux + (y - y0) * uy;
                if s > max_s {
                    max_s = s;
                    max_pt = (x, y);
                }
            }
            if max_s > straight + 3.0 {
                self.acc(tn).overshoots += 1;
                let cx = xn - max_pt.0;
                let cy = yn - max_pt.1;
                let cl = (cx * cx + cy * cy).sqrt();
                if cl > 0.0 {
                    let cosang = (-(cx * ux + cy * uy) / cl).clamp(-1.0, 1.0);
                    self.acc(tn).over_angle.add((cosang.acos() / std::f32::consts::PI) as f64);
                }
            }
        }

        // Scripted-mouse detector: long stroke, perfectly constant speed, zero jitter.
        if pts.len() >= 15 {
            self.acc(tn).long_strokes += 1;
            let jitter_zero = jit.mean().map(|j| j < 1e-3).unwrap_or(true);
            let flat_speed = sp.cv().map(|c| c < 0.03).unwrap_or(false);
            if jitter_zero && flat_speed {
                self.acc(tn).robotic_strokes += 1;
            }
        }
    }

    fn app_switch(&mut self, t: u64, category: AppCategory, app_hash: u32, fullscreen: bool) {
        self.update_fullscreen(t, fullscreen);
        if let Some((h, _, start)) = self.cur_app {
            if h == app_hash {
                return;
            }
            let method = if t.saturating_sub(self.last_chord_us) < 1_500_000 {
                SwitchMethod::Keyboard
            } else if t.saturating_sub(self.last_click_us) < 700_000 {
                SwitchMethod::Mouse
            } else {
                SwitchMethod::Other
            };
            self.switches.push_back(SwitchRec {
                ts_us: t,
                method,
                category,
                prev_dwell_s: (t.saturating_sub(start)) as f32 / 1e6,
            });
        }
        self.cur_app = Some((app_hash, category, t));
        while let Some(f) = self.switches.front() {
            if t.saturating_sub(f.ts_us) > 60_000_000 {
                self.switches.pop_front();
            } else {
                break;
            }
        }
    }

    fn update_fullscreen(&mut self, t: u64, fullscreen: bool) {
        if self.fullscreen {
            let d = t.saturating_sub(self.fs_mark_us);
            self.acc(t).fs_us += d;
        }
        self.fs_mark_us = t;
        self.fullscreen = fullscreen;
    }

    /// Whether the current window should close at `now_us`.
    pub fn should_emit(&self, now_us: u64) -> bool {
        let Some(last) = self.last_emit_us else { return false };
        let elapsed = now_us.saturating_sub(last);
        if elapsed >= self.window_ms as u64 * 1000 {
            return true;
        }
        elapsed >= self.cfg.min_window_ms as u64 * 1000
            && (self.keys_since >= self.cfg.max_keys || self.mouse_since >= self.cfg.max_mouse)
    }

    /// Close the current window. Returns `None` if there was no meaningful activity.
    pub fn emit(&mut self, now_us: u64) -> Option<WindowFeatures> {
        self.last_emit_us?;
        // Bring rolling state up to date.
        self.update_fullscreen(now_us, self.fullscreen);
        while let Some(&(ts, _)) = self.pp_hist.front() {
            if now_us.saturating_sub(ts) > 60_000_000 {
                self.pp_hist.pop_front();
            } else {
                break;
            }
        }
        if self.pp_hist.len() >= 10 {
            let mut v: Vec<f32> = self.pp_hist.iter().map(|p| p.1).collect();
            let mid = v.len() / 2;
            v.select_nth_unstable_by(mid, |a, b| a.total_cmp(b));
            self.speed_median_ms = v[mid].clamp(40.0, 1500.0);
        }
        let (mut a, start) = self.merged(now_us);
        let dur_s = ((now_us.saturating_sub(start)) as f32 / 1e6).max(0.001);
        let active = a.keys > 0 || a.mouse_events >= 5 || a.scrolls > 0;
        if !active {
            self.after_emit(now_us);
            return None;
        }

        let norm = self.speed_median_ms as f64;
        let mut raw: [Option<f32>; FEATURE_DIM] = [None; FEATURE_DIM];
        let has_keys = a.keys >= 3;
        let has_mouse = a.mouse_events >= 10;

        if has_keys {
            for z in 0..ZONE_COUNT {
                raw[idx::DWELL.start + z] = a.dwell[z].mean().map(|m| (m / norm) as f32);
            }
            for c in 0..5 {
                raw[idx::FLIGHT_RP.start + c] = a.rp[c].mean().map(|m| (m / norm) as f32);
                raw[idx::FLIGHT_PP.start + c] = a.pp[c].mean().map(|m| (m / norm) as f32);
            }
            if a.digraphs > 0 {
                raw[idx::ROLLOVER] = Some(a.rollovers as f32 / a.digraphs as f32);
            }
            raw[idx::KEYS_PER_SEC] = Some(a.keys as f32 / dur_s);
            raw[idx::SPEED_MEDIAN] = Some(self.speed_median_ms / 1000.0);
            raw[idx::FLIGHT_CV] = a.pp_all.cv().map(|c| c as f32);
        }
        if has_mouse {
            raw[idx::M_SPEED_MEAN] = a.speed.mean().map(|m| (m / 1000.0) as f32);
            if !a.speeds.is_empty() {
                let k = (a.speeds.len() as f32 * 0.9) as usize;
                let k = k.min(a.speeds.len() - 1);
                a.speeds.select_nth_unstable_by(k, |x, y| x.total_cmp(y));
                raw[idx::M_SPEED_P90] = Some(a.speeds[k] / 1000.0);
            }
            raw[idx::M_ACCEL] = a.accel.mean().map(|m| (m / 1e5) as f32);
            raw[idx::M_TIME_TO_PEAK] = a.ttp.mean().map(|m| m as f32);
            raw[idx::M_ACC_DEC_RATIO] = a.accdec.mean().map(|m| m as f32);
            raw[idx::M_EFFICIENCY] = a.eff.mean().map(|m| m as f32);
            raw[idx::M_JITTER] = a.jitter.mean().map(|m| m as f32);
            raw[idx::M_HOVER] = a.hover.mean().map(|m| m as f32);
            if a.click_strokes > 0 {
                raw[idx::M_OVERSHOOT_RATE] = Some(a.overshoots as f32 / a.click_strokes as f32);
            }
            raw[idx::M_OVERSHOOT_ANGLE] = a.over_angle.mean().map(|m| m as f32);
        }
        raw[idx::M_SCROLL_RATE] = Some(a.scrolls as f32 / dur_s);
        raw[idx::M_CLICK_RATE] = Some(a.clicks as f32 / dur_s);

        let slips: u32 = a.slip_hist.iter().sum();
        if slips > 0 {
            for z in 0..ZONE_COUNT {
                raw[idx::SLIP.start + z] = Some(a.slip_hist[z] as f32 / slips as f32);
            }
        }
        raw[idx::ERR_LATENCY] = a.err_latency.mean().map(|m| (m / norm) as f32);
        let bursts = a.del_single + a.del_hold + a.del_word;
        if bursts > 0 {
            raw[idx::DEL_SINGLE] = Some(a.del_single as f32 / bursts as f32);
            raw[idx::DEL_HOLD] = Some(a.del_hold as f32 / bursts as f32);
            raw[idx::DEL_WORD] = Some(a.del_word as f32 / bursts as f32);
        }
        if has_keys {
            raw[idx::BS_RATE] = Some(a.bs_count as f32 / a.keys as f32);
        }

        // Application cadence over the trailing 60 s.
        let n_sw = self.switches.len();
        let span_min = 1.0f32; // switches deque holds exactly the last 60 s
        let spm = n_sw as f32 / span_min;
        raw[idx::A_SWITCH_RATE] = Some(spm / 30.0);
        if n_sw > 0 {
            let dw: f32 = self.switches.iter().map(|s| s.prev_dwell_s.min(600.0)).sum::<f32>() / n_sw as f32;
            raw[idx::A_DWELL] = Some((dw / 60.0).min(10.0));
            raw[idx::A_SHORT_DWELL] =
                Some(self.switches.iter().filter(|s| s.prev_dwell_s < 5.0).count() as f32 / n_sw as f32);
            raw[idx::A_KEYBOARD_RATIO] =
                Some(self.switches.iter().filter(|s| s.method == SwitchMethod::Keyboard).count() as f32 / n_sw as f32);
            raw[idx::A_MOUSE_RATIO] =
                Some(self.switches.iter().filter(|s| s.method == SwitchMethod::Mouse).count() as f32 / n_sw as f32);
            raw[idx::A_RECON] =
                Some(self.switches.iter().filter(|s| s.category.is_recon_target()).count() as f32 / n_sw as f32);
        } else {
            raw[idx::A_SHORT_DWELL] = Some(0.0);
            raw[idx::A_RECON] = Some(0.0);
        }
        let fs_frac = (a.fs_us as f32 / 1e6 / dur_s).clamp(0.0, 1.0);
        raw[idx::HAS_KEYS] = Some(has_keys as u8 as f32);
        raw[idx::HAS_MOUSE] = Some(has_mouse as u8 as f32);
        raw[idx::FULLSCREEN] = Some(fs_frac);

        // Impute sparse entries from this stream's long-run EMA.
        let mut vector = vec![0.0f32; FEATURE_DIM];
        for i in 0..FEATURE_DIM {
            match raw[i] {
                Some(v) if v.is_finite() => {
                    vector[i] = v;
                    if self.ema_set[i] {
                        self.ema[i] = 0.9 * self.ema[i] + 0.1 * v;
                    } else {
                        self.ema[i] = v;
                        self.ema_set[i] = true;
                    }
                }
                // Never observed on this stream yet: NaN = "unknown"; scored at the owner mean.
                _ => vector[i] = if self.ema_set[i] { self.ema[i] } else { f32::NAN },
            }
        }

        // Bot / injected-hardware detection (BadUSB devices are *real* HID devices,
        // so OS injection flags cannot catch them; inhuman regularity can).
        let mut bot = None;
        if a.pp_all.n >= 20 && a.pp_all.cv().map(|c| c < 0.05).unwrap_or(false) {
            bot = Some(BotReason::RoboticKeyCadence);
        } else if a.dwell_all.n >= 15 && a.dwell_all.std().map(|s| s < 1.0).unwrap_or(false) {
            bot = Some(BotReason::UniformDwell);
        } else if a.long_strokes >= 3 && a.robotic_strokes * 2 >= a.long_strokes {
            bot = Some(BotReason::ScriptedMouse);
        }

        let wf = WindowFeatures {
            start_us: start,
            end_us: now_us,
            vector,
            keystrokes: a.keys,
            mouse_events: a.mouse_events,
            clicks: a.clicks,
            scrolls: a.scrolls,
            space_nav_frac: if a.keys > 0 { a.space_nav as f32 / a.keys as f32 } else { 0.0 },
            fullscreen_frac: fs_frac,
            switches_per_min: spm,
            bot,
        };
        self.after_emit(now_us);
        Some(wf)
    }

    fn after_emit(&mut self, now_us: u64) {
        self.last_emit_us = Some(now_us);
        self.keys_since = 0;
        self.mouse_since = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zones::Zone;

    fn key(ts_ms: u64, zone: Zone, down: bool, id: u16) -> InputEvent {
        InputEvent::Key { ts_us: ts_ms * 1000, zone, modk: None, down, repeat: false, press_id: id, mods: ModMask(0) }
    }

    /// Deterministic pseudo-random jitter so tests don't depend on an RNG crate.
    fn lcg(seed: &mut u64) -> f64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((*seed >> 33) as f64) / (1u64 << 31) as f64
    }

    #[test]
    fn dwell_flight_and_rollover() {
        let mut fx = FeatureExtractor::new(ExtractorConfig::default());
        // Press A(LeftHome) at 0, press J(RightHome) at 80 while A still held, release A at 100, J at 170.
        fx.ingest(&key(0, Zone::LeftHome, true, 1));
        fx.ingest(&key(80, Zone::RightHome, true, 2));
        fx.ingest(&key(100, Zone::LeftHome, false, 1));
        fx.ingest(&key(170, Zone::RightHome, false, 2));
        fx.ingest(&key(300, Zone::SpaceEnter, true, 3));
        fx.ingest(&key(360, Zone::SpaceEnter, false, 3));
        let w = fx.emit(5_000_000).expect("window");
        assert_eq!(w.keystrokes, 3);
        // Never-seen features are unknown (NaN) and survive a JSON round trip.
        assert!(w.vector[idx::DEL_WORD].is_nan());
        let back: WindowFeatures = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
        assert!(back.vector[idx::DEL_WORD].is_nan());
        assert_eq!(back.vector[idx::ROLLOVER], w.vector[idx::ROLLOVER]);
        assert!(w.vector[idx::ROLLOVER] > 0.49 && w.vector[idx::ROLLOVER] < 0.51);
        // speed median falls back to 200 ms (<10 digraphs) -> dwell(A)=100/200
        assert!((w.vector[idx::DWELL.start + Zone::LeftHome.idx()] - 0.5).abs() < 1e-4);
        // RP for cross-hand class: 80 - 100 = -20 ms -> -0.1
        assert!((w.vector[idx::FLIGHT_RP.start + 2] + 0.1).abs() < 1e-4);
    }

    #[test]
    fn fast_sampling_slides_a_full_five_second_span() {
        let mut fx = FeatureExtractor::new(ExtractorConfig::default());
        fx.set_fast_sampling(true);
        let mut id = 0u16;
        let mut emitted = vec![];
        for ms in (0..12_000u64).step_by(150) {
            id += 1;
            fx.ingest(&key(ms, Zone::ALL[(id % 4) as usize], true, id));
            fx.ingest(&key(ms + 70 + (id as u64 % 5) * 7, Zone::ALL[(id % 4) as usize], false, id));
            let now = (ms + 100) * 1000;
            if fx.should_emit(now) {
                if let Some(w) = fx.emit(now) {
                    emitted.push(w);
                }
            }
        }
        // Hop ≈ 2 s (or earlier at 35 keys), but every window after warm-up spans ~5 s.
        let late: Vec<&WindowFeatures> = emitted.iter().filter(|w| w.end_us > 6_000_000).collect();
        assert!(late.len() >= 3);
        for w in late {
            assert!((w.duration_s() - 5.0).abs() < 0.2, "span {}", w.duration_s());
            assert!(w.keystrokes >= 30, "keys in span {}", w.keystrokes);
        }
    }

    #[test]
    fn backspace_error_signatures() {
        let mut fx = FeatureExtractor::new(ExtractorConfig::default());
        fx.ingest(&key(0, Zone::LeftTopBot, true, 1));
        fx.ingest(&key(60, Zone::LeftTopBot, false, 1));
        fx.ingest(&key(400, Zone::BackspaceDel, true, 2));
        fx.ingest(&key(460, Zone::BackspaceDel, false, 2));
        fx.ingest(&key(600, Zone::RightHome, true, 3));
        fx.ingest(&key(660, Zone::RightHome, false, 3));
        let w = fx.emit(5_000_000).unwrap();
        assert_eq!(w.vector[idx::SLIP.start + Zone::LeftTopBot.idx()], 1.0);
        assert_eq!(w.vector[idx::DEL_SINGLE], 1.0);
        assert!((w.vector[idx::ERR_LATENCY] - 2.0).abs() < 1e-4); // 400ms / 200ms
    }

    #[test]
    fn robotic_typing_flagged_human_not() {
        let mut bot = FeatureExtractor::new(ExtractorConfig::default());
        for i in 0..30u16 {
            let t = i as u64 * 100;
            bot.ingest(&key(t, Zone::LeftHome, true, i));
            bot.ingest(&key(t + 50, Zone::LeftHome, false, i));
        }
        assert_eq!(bot.emit(5_000_000).unwrap().bot, Some(BotReason::RoboticKeyCadence));

        let mut human = FeatureExtractor::new(ExtractorConfig::default());
        let mut seed = 7u64;
        let mut t = 0u64;
        for i in 0..30u16 {
            t += 90 + (lcg(&mut seed) * 120.0) as u64;
            let dwell = 60 + (lcg(&mut seed) * 50.0) as u64;
            human.ingest(&key(t, Zone::ALL[(i % 4) as usize], true, i));
            human.ingest(&key(t + dwell, Zone::ALL[(i % 4) as usize], false, i));
        }
        assert_eq!(human.emit(5_000_000).unwrap().bot, None);
    }

    #[test]
    fn scripted_mouse_detected() {
        let mut fx = FeatureExtractor::new(ExtractorConfig::default());
        let mut t = 0u64;
        for s in 0..4 {
            for i in 0..30 {
                t += 8_000;
                fx.ingest(&InputEvent::MouseMove { ts_us: t, x: i as f32 * 5.0, y: s as f32 * 100.0 });
            }
            t += 300_000; // pause ends the stroke
        }
        fx.ingest(&InputEvent::MouseMove { ts_us: t, x: 0.0, y: 0.0 });
        let w = fx.emit(t + 1000).unwrap();
        assert_eq!(w.bot, Some(BotReason::ScriptedMouse));
        assert!((w.vector[idx::M_EFFICIENCY] - 1.0).abs() < 1e-3);
    }

    #[test]
    fn overshoot_detected() {
        let mut fx = FeatureExtractor::new(ExtractorConfig::default());
        let mut t = 0;
        let mut seed = 3u64;
        // Move right to x=220 (past target at 200) then back, then click.
        for i in 0..=22 {
            t += 8000;
            let j = (lcg(&mut seed) as f32 - 0.5) * 1.5;
            fx.ingest(&InputEvent::MouseMove { ts_us: t, x: i as f32 * 10.0, y: j });
        }
        for i in 0..4 {
            t += 8000;
            fx.ingest(&InputEvent::MouseMove { ts_us: t, x: 215.0 - i as f32 * 5.0, y: 0.3 });
        }
        fx.ingest(&InputEvent::MouseButton { ts_us: t + 120_000, button: 0, down: true });
        let w = fx.emit(t + 200_000).unwrap();
        assert_eq!(w.vector[idx::M_OVERSHOOT_RATE], 1.0);
        assert!(w.vector[idx::M_HOVER] > 0.11 && w.vector[idx::M_HOVER] < 0.13);
    }

    #[test]
    fn app_switch_cadence() {
        let mut fx = FeatureExtractor::new(ExtractorConfig::default());
        let mut t = 0u64;
        for i in 0..20u32 {
            t += 3_000_000;
            fx.ingest(&InputEvent::SwitchChord { ts_us: t - 200_000 });
            let cat = if i % 2 == 0 { AppCategory::FileManager } else { AppCategory::Settings };
            fx.ingest(&InputEvent::AppSwitch { ts_us: t, category: cat, app_hash: i, fullscreen: false });
            fx.ingest(&key(t / 1000, Zone::LeftHome, true, i as u16));
        }
        let w = fx.emit(t + 1).unwrap();
        assert!(w.switches_per_min >= 18.0);
        assert_eq!(w.vector[idx::A_KEYBOARD_RATIO], 1.0);
        assert_eq!(w.vector[idx::A_RECON], 1.0);
        assert_eq!(w.vector[idx::A_SHORT_DWELL], 1.0);
    }
}
