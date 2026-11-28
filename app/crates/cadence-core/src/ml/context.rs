//! 8-slot circadian profile, interaction-mode classifier and hardware context.

use crate::ml::features::WindowFeatures;
use chrono::{DateTime, Datelike, Local, Timelike, Weekday};
use serde::{Deserialize, Serialize};

pub const SLOTS: usize = 8;
pub const SLOT_HOURS: f32 = 3.0;
/// Gaussian blending width in hours.
pub const SLOT_SIGMA_H: f32 = 1.5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeSlot {
    pub slot: u8,
    pub weekend: bool,
}

impl TimeSlot {
    pub fn from_datetime(dt: &DateTime<Local>) -> Self {
        let slot = (dt.hour() / 3) as u8;
        let weekend = matches!(dt.weekday(), Weekday::Sat | Weekday::Sun);
        Self { slot, weekend }
    }
    pub fn label(self) -> String {
        let s = self.slot as u32 * 3;
        format!("{:02}-{:02}", s, s + 3)
    }
}

pub fn hour_of_day(dt: &DateTime<Local>) -> f32 {
    dt.hour() as f32 + dt.minute() as f32 / 60.0 + dt.second() as f32 / 3600.0
}

/// Smooth weights over the 8 slots for a time of day, using circular distance
/// between `hour` and each slot centre (1.5, 4.5, ... 22.5).
pub fn gaussian_slot_weights(hour: f32) -> [f32; SLOTS] {
    let mut w = [0.0f32; SLOTS];
    let mut sum = 0.0;
    for (i, wi) in w.iter_mut().enumerate() {
        let centre = i as f32 * SLOT_HOURS + SLOT_HOURS / 2.0;
        let mut d = (hour - centre).abs();
        if d > 12.0 {
            d = 24.0 - d;
        }
        *wi = (-0.5 * (d / SLOT_SIGMA_H).powi(2)).exp();
        sum += *wi;
    }
    for wi in &mut w {
        *wi /= sum;
    }
    w
}

/// Owner activity histogram: verified windows per (weekend, slot).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CircadianProfile {
    pub activity: [[u32; SLOTS]; 2],
    pub keystrokes: [[u64; SLOTS]; 2],
}

impl CircadianProfile {
    pub fn record(&mut self, slot: TimeSlot, keystrokes: u32) {
        let w = slot.weekend as usize;
        self.activity[w][slot.slot as usize] = self.activity[w][slot.slot as usize].saturating_add(1);
        self.keystrokes[w][slot.slot as usize] += keystrokes as u64;
    }

    pub fn total_windows(&self) -> u64 {
        self.activity.iter().flatten().map(|&c| c as u64).sum()
    }

    pub fn total_keystrokes(&self) -> u64 {
        self.keystrokes.iter().flatten().sum()
    }

    /// Distinct (weekday/weekend-merged) slots with meaningful data.
    pub fn slots_covered(&self, min_windows: u32) -> usize {
        (0..SLOTS).filter(|&s| self.activity[0][s] + self.activity[1][s] >= min_windows).count()
    }

    /// Dead zone: profile is mature and the owner has *never* been active in this slot
    /// (for this weekday/weekend kind, falling back to the merged count when the
    /// specific kind has little data overall).
    pub fn is_dead_zone(&self, slot: TimeSlot, min_total_windows: u64) -> bool {
        if self.total_windows() < min_total_windows {
            return false;
        }
        let w = slot.weekend as usize;
        let kind_total: u64 = self.activity[w].iter().map(|&c| c as u64).sum();
        let s = slot.slot as usize;
        if kind_total >= min_total_windows / 4 {
            self.activity[w][s] == 0
        } else {
            self.activity[0][s] + self.activity[1][s] == 0
        }
    }

    /// Calibration progress per slot in [0, 1], for the dashboard.
    pub fn progress(&self, target_windows_per_slot: u32) -> [[f32; SLOTS]; 2] {
        let mut p = [[0.0; SLOTS]; 2];
        for (row, counts) in p.iter_mut().zip(&self.activity) {
            for (cell, &c) in row.iter_mut().zip(counts) {
                *cell = (c as f32 / target_windows_per_slot as f32).min(1.0);
            }
        }
        p
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InteractionMode {
    WorkActive,
    CasualBrowse,
    MediaNight,
}

/// Rule-based interaction-mode classifier with hysteresis.
#[derive(Debug, Clone)]
pub struct ModeClassifier {
    current: InteractionMode,
    candidate: InteractionMode,
    streak: u8,
}

impl Default for ModeClassifier {
    fn default() -> Self {
        Self { current: InteractionMode::CasualBrowse, candidate: InteractionMode::CasualBrowse, streak: 0 }
    }
}

impl ModeClassifier {
    pub fn classify_window(w: &WindowFeatures) -> InteractionMode {
        let dur = w.duration_s().max(0.5);
        let kps = w.keystrokes as f32 / dur;
        let clicks_ps = w.clicks as f32 / dur;
        if w.fullscreen_frac > 0.7 && kps < 0.6 && (w.keystrokes == 0 || w.space_nav_frac > 0.6) {
            InteractionMode::MediaNight
        } else if kps > 1.5 || clicks_ps > 0.4 {
            InteractionMode::WorkActive
        } else {
            InteractionMode::CasualBrowse
        }
    }

    /// Feed one window; mode changes after two consecutive agreeing windows.
    pub fn update(&mut self, w: &WindowFeatures) -> InteractionMode {
        let m = Self::classify_window(w);
        if m == self.current {
            self.streak = 0;
        } else if m == self.candidate {
            self.streak += 1;
            if self.streak >= 2 {
                self.current = m;
                self.streak = 0;
            }
        } else {
            self.candidate = m;
            self.streak = 1;
        }
        self.current
    }

    pub fn current(&self) -> InteractionMode {
        self.current
    }
}

/// Peripheral configuration. `id` is a stable hash of the sorted set of
/// *external* HID keyboards/pointers; 0 means built-in only.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub id: u64,
    pub label: String,
}

impl HardwareProfile {
    pub fn builtin() -> Self {
        Self { id: 0, label: "Built-in keyboard / trackpad".into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextSnapshot {
    pub slot: TimeSlot,
    pub hour: f32,
    pub weights: [f32; SLOTS],
    pub mode: InteractionMode,
    pub hw_profile: u64,
    pub dead_zone: bool,
}

impl ContextSnapshot {
    pub fn build(
        now: &DateTime<Local>,
        mode: InteractionMode,
        hw_profile: u64,
        profile: &CircadianProfile,
        min_total_windows: u64,
    ) -> Self {
        let slot = TimeSlot::from_datetime(now);
        let hour = hour_of_day(now);
        Self {
            slot,
            hour,
            weights: gaussian_slot_weights(hour),
            mode,
            hw_profile,
            dead_zone: profile.is_dead_zone(slot, min_total_windows),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn weights_peak_in_own_slot_and_wrap() {
        let w = gaussian_slot_weights(10.5); // centre of 09-12
        let max = w.iter().cloned().fold(f32::MIN, f32::max);
        assert_eq!(w[3], max);
        assert!((w.iter().sum::<f32>() - 1.0).abs() < 1e-5);
        let w = gaussian_slot_weights(23.9); // near midnight: slots 7 and 0 both heavy
        assert!(w[7] > 0.3 && w[0] > 0.2);
    }

    #[test]
    fn slot_and_weekend() {
        let dt = Local.with_ymd_and_hms(2026, 11, 21, 4, 30, 0).unwrap(); // Saturday
        let s = TimeSlot::from_datetime(&dt);
        assert_eq!(s, TimeSlot { slot: 1, weekend: true });
        assert_eq!(s.label(), "03-06");
    }

    #[test]
    fn dead_zone_only_when_mature() {
        let mut p = CircadianProfile::default();
        let night = TimeSlot { slot: 1, weekend: false };
        assert!(!p.is_dead_zone(night, 100));
        for s in [2u8, 3, 4, 5, 6] {
            for _ in 0..40 {
                p.record(TimeSlot { slot: s, weekend: false }, 30);
            }
        }
        assert!(p.is_dead_zone(night, 100));
        assert!(!p.is_dead_zone(TimeSlot { slot: 3, weekend: false }, 100));
    }
}
