//! Low-level input capture.
//!
//! Each platform hook runs on its own thread, converts raw OS events into
//! [`InputEvent`]s **inside the callback** (key code → zone, then the code is
//! dropped) and pushes them into a wait-free SPSC ring.

#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "macos")]
pub mod macos;

use crate::MonoClock;
use cadence_core::ring::Producer;
use cadence_core::zones::{KeyClass, ModMask};
use cadence_core::InputEvent;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;

#[derive(Clone)]
pub struct HookConfig {
    pub clock: MonoClock,
    /// Set by the secure-input watcher; while true keystrokes are discarded.
    pub secure_input: Arc<AtomicBool>,
    /// While true (strike lockdown, guest mode with learning paused) nothing is queued.
    pub paused: Arc<AtomicBool>,
    pub app_salt: u32,
    pub stats: Arc<HookStats>,
}

#[derive(Debug, Default)]
pub struct HookStats {
    pub injected_rejected: AtomicU64,
    pub secure_dropped: AtomicU64,
    pub queue_dropped: AtomicU64,
}

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
/// Translates press/release of physical keys into events with opaque press ids,
/// OS-independent auto-repeat detection and a held-modifier mask.
pub(crate) struct KeyTracker {
    down: [u16; 256],
    next: u16,
    mods: ModMask,
}

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
impl KeyTracker {
    pub(crate) fn new() -> Self {
        Self { down: [0; 256], next: 1, mods: ModMask(0) }
    }

    /// `slot` is an index in 0..256 derived from the OS key code *only* for
    /// pairing press/release; it is never emitted.
    pub(crate) fn on_key(
        &mut self,
        slot: usize,
        class: KeyClass,
        is_down: bool,
        os_repeat: bool,
        ts_us: u64,
        out: &mut impl FnMut(InputEvent),
    ) {
        let slot = slot & 0xFF;
        if is_down {
            let repeat = os_repeat || self.down[slot] != 0;
            let press_id = if self.down[slot] != 0 {
                self.down[slot]
            } else {
                let id = self.next;
                self.next = self.next.wrapping_add(1).max(1);
                id
            };
            self.down[slot] = press_id;
            if let Some(k) = class.modk {
                self.mods.set(ModMask::bit_for(k), true);
            }
            if class.is_tab && !repeat && (self.mods.has(ModMask::ALT) || self.mods.has(ModMask::META)) {
                out(InputEvent::SwitchChord { ts_us });
            }
            out(InputEvent::Key { ts_us, zone: class.zone, modk: class.modk, down: true, repeat, press_id, mods: self.mods });
        } else {
            let press_id = std::mem::replace(&mut self.down[slot], 0);
            if let Some(k) = class.modk {
                self.mods.set(ModMask::bit_for(k), false);
            }
            if press_id != 0 {
                out(InputEvent::Key {
                    ts_us,
                    zone: class.zone,
                    modk: class.modk,
                    down: false,
                    repeat: false,
                    press_id,
                    mods: self.mods,
                });
            }
        }
    }

    /// Forget all held keys (e.g. when secure input starts mid-press).
    pub(crate) fn reset(&mut self) {
        self.down = [0; 256];
        self.mods = ModMask(0);
    }
}

#[cfg(windows)]
pub use self::windows::{start_input_hooks, HookHandle};
#[cfg(target_os = "macos")]
pub use self::macos::{start_input_hooks, HookHandle};

#[cfg(not(any(windows, target_os = "macos")))]
pub struct HookHandle;

#[cfg(not(any(windows, target_os = "macos")))]
pub fn start_input_hooks(_producer: Producer<InputEvent>, _cfg: HookConfig) -> crate::Result<HookHandle> {
    Err(crate::PlatformError::Unsupported("input hooks are implemented for Windows and macOS only"))
}

#[allow(dead_code)]
pub(crate) fn push(producer: &mut Producer<InputEvent>, stats: &HookStats, ev: InputEvent) {
    if !producer.push(ev) {
        stats.queue_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_core::zones::from_windows_vk;

    #[test]
    fn tracker_pairs_and_detects_repeat_and_chords() {
        let mut t = KeyTracker::new();
        let mut evs = Vec::new();
        let alt = from_windows_vk(0xA4).unwrap();
        let tab = from_windows_vk(0x09).unwrap();
        let bs = from_windows_vk(0x08).unwrap();
        t.on_key(0xA4, alt, true, false, 1, &mut |e| evs.push(e));
        t.on_key(0x09, tab, true, false, 2, &mut |e| evs.push(e));
        t.on_key(0x09, tab, false, false, 3, &mut |e| evs.push(e));
        t.on_key(0xA4, alt, false, false, 4, &mut |e| evs.push(e));
        t.on_key(0x08, bs, true, false, 5, &mut |e| evs.push(e));
        t.on_key(0x08, bs, true, false, 6, &mut |e| evs.push(e)); // OS auto-repeat without flag
        t.on_key(0x08, bs, false, false, 7, &mut |e| evs.push(e));
        assert!(matches!(evs[1], InputEvent::SwitchChord { .. }));
        let repeats: Vec<bool> =
            evs.iter().filter_map(|e| if let InputEvent::Key { down: true, repeat, .. } = e { Some(*repeat) } else { None }).collect();
        assert_eq!(repeats, vec![false, false, false, true]);
        if let (InputEvent::Key { press_id: a, .. }, InputEvent::Key { press_id: b, .. }) = (evs[5], evs[7]) {
            assert_eq!(a, b);
        } else {
            panic!()
        }
    }
}
