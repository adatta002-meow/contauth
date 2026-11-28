#![allow(non_upper_case_globals)]
//! macOS: listen-only `CGEventTap` on the session event stream, run on a
//! dedicated CFRunLoop thread together with a 1 Hz timer that samples the
//! frontmost window (app switches + fullscreen).
//!
//! Requires the *Input Monitoring* TCC permission for the agent binary.
//! Software-posted events are rejected by checking that the event source is
//! the HID system state and that no posting process id is attached.

use super::{push, HookConfig, KeyTracker};
use crate::macos::ffi::*;
use crate::macos::foreground::frontmost_app;
use crate::{PlatformError, Result};
use cadence_core::ring::Producer;
use cadence_core::zones::{from_mac_keycode, ModKind};
use cadence_core::InputEvent;
use core_foundation_sys::base::{kCFAllocatorDefault, CFRelease};
use core_foundation_sys::date::CFAbsoluteTimeGetCurrent;
use core_foundation_sys::mach_port::CFMachPortRef;
use core_foundation_sys::runloop::{
    kCFRunLoopCommonModes, CFRunLoopAddSource, CFRunLoopAddTimer, CFRunLoopRef, CFRunLoopRun, CFRunLoopStop,
    CFRunLoopTimerContext, CFRunLoopTimerCreate, CFRunLoopTimerInvalidate, CFRunLoopTimerRef,
};
use std::ffi::c_void;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread::JoinHandle;

struct TapState {
    producer: Producer<InputEvent>,
    cfg: HookConfig,
    keys: KeyTracker,
    was_secure: bool,
    tap: CFMachPortRef,
    last_fg: Option<(u32, bool)>,
}

pub struct HookHandle {
    run_loop: usize,
    join: Option<JoinHandle<()>>,
}

impl Drop for HookHandle {
    fn drop(&mut self) {
        // SAFETY: CFRunLoopStop is thread-safe; the run loop outlives this call
        // because its thread only exits after CFRunLoopRun returns.
        unsafe { CFRunLoopStop(self.run_loop as CFRunLoopRef) };
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Device-dependent flag bit telling whether a given modifier key is currently down.
fn modifier_mask(keycode: u16) -> Option<u64> {
    Some(match keycode {
        0x38 => NX_DEVICELSHIFTKEYMASK,
        0x3C => NX_DEVICERSHIFTKEYMASK,
        0x3B => NX_DEVICELCTLKEYMASK,
        0x3E => NX_DEVICERCTLKEYMASK,
        0x3A => NX_DEVICELALTKEYMASK,
        0x3D => NX_DEVICERALTKEYMASK,
        0x37 => NX_DEVICELCMDKEYMASK,
        0x36 => NX_DEVICERCMDKEYMASK,
        0x3F => kCGEventFlagMaskSecondaryFn,
        _ => return None,
    })
}

unsafe extern "C" fn tap_callback(
    _proxy: CGEventTapProxy,
    etype: CGEventType,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    // SAFETY: user_info is the TapState box owned by the run-loop thread, which is
    // the only thread that invokes this callback.
    let st = unsafe { &mut *(user_info as *mut TapState) };
    if etype == kCGEventTapDisabledByTimeout || etype == kCGEventTapDisabledByUserInput {
        unsafe { CGEventTapEnable(st.tap, true) };
        return event;
    }
    // Reject software-injected events (CGEventPost / AppleScript / macro tools).
    let (src, pid) = unsafe {
        (
            CGEventGetIntegerValueField(event, kCGEventSourceStateID),
            CGEventGetIntegerValueField(event, kCGEventSourceUnixProcessID),
        )
    };
    if src != kCGEventSourceStateHIDSystemState || pid != 0 {
        st.cfg.stats.injected_rejected.fetch_add(1, Ordering::Relaxed);
        return event;
    }
    if st.cfg.paused.load(Ordering::Relaxed) {
        return event;
    }
    let ts_us = st.cfg.clock.now_us();
    match etype {
        kCGEventKeyDown | kCGEventKeyUp | kCGEventFlagsChanged => {
            let secure = st.cfg.secure_input.load(Ordering::Relaxed) || unsafe { IsSecureEventInputEnabled() };
            if secure {
                if !st.was_secure {
                    st.keys.reset();
                }
                st.was_secure = true;
                st.cfg.stats.secure_dropped.fetch_add(1, Ordering::Relaxed);
                return event;
            }
            st.was_secure = false;
            // Privacy boundary: keycode → zone, then the keycode is discarded.
            let code = unsafe { CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode) } as u16;
            let Some(class) = from_mac_keycode(code) else { return event };
            let (is_down, repeat) = if etype == kCGEventFlagsChanged {
                if class.modk == Some(ModKind::Caps) {
                    return event; // Caps Lock toggles; no meaningful press/release timing
                }
                let Some(mask) = modifier_mask(code) else { return event };
                ((unsafe { CGEventGetFlags(event) } & mask) != 0, false)
            } else {
                (etype == kCGEventKeyDown, unsafe { CGEventGetIntegerValueField(event, kCGKeyboardEventAutorepeat) } != 0)
            };
            let TapState { producer, cfg, keys, .. } = st;
            keys.on_key(code as usize, class, is_down, repeat, ts_us, &mut |e| push(producer, &cfg.stats, e));
        }
        kCGEventMouseMoved | kCGEventLeftMouseDragged | kCGEventRightMouseDragged | kCGEventOtherMouseDragged => {
            let p = unsafe { CGEventGetLocation(event) };
            push(&mut st.producer, &st.cfg.stats, InputEvent::MouseMove { ts_us, x: p.x as f32, y: p.y as f32 });
        }
        kCGEventLeftMouseDown | kCGEventLeftMouseUp | kCGEventRightMouseDown | kCGEventRightMouseUp
        | kCGEventOtherMouseDown | kCGEventOtherMouseUp => {
            let (button, down) = match etype {
                kCGEventLeftMouseDown => (0, true),
                kCGEventLeftMouseUp => (0, false),
                kCGEventRightMouseDown => (1, true),
                kCGEventRightMouseUp => (1, false),
                kCGEventOtherMouseDown => (2, true),
                _ => (2, false),
            };
            push(&mut st.producer, &st.cfg.stats, InputEvent::MouseButton { ts_us, button, down });
        }
        kCGEventScrollWheel => {
            let d = unsafe { CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis1) };
            push(&mut st.producer, &st.cfg.stats, InputEvent::Scroll { ts_us, delta: d as f32 });
        }
        _ => {}
    }
    event
}

extern "C" fn fg_timer(_timer: CFRunLoopTimerRef, info: *mut c_void) {
    // SAFETY: same TapState, same thread as the tap callback.
    let st = unsafe { &mut *(info as *mut TapState) };
    if st.cfg.paused.load(Ordering::Relaxed) {
        return;
    }
    if let Some(app) = frontmost_app(st.cfg.app_salt) {
        let key = (app.app_hash, app.fullscreen);
        if st.last_fg != Some(key) {
            st.last_fg = Some(key);
            let ev = InputEvent::AppSwitch {
                ts_us: st.cfg.clock.now_us(),
                category: app.category,
                app_hash: app.app_hash,
                fullscreen: app.fullscreen,
            };
            push(&mut st.producer, &st.cfg.stats, ev);
        }
    }
}

pub fn start_input_hooks(producer: Producer<InputEvent>, cfg: HookConfig) -> Result<HookHandle> {
    let (tx, rx) = mpsc::channel::<std::result::Result<usize, PlatformError>>();
    let join = std::thread::Builder::new().name("cadence-eventtap".into()).spawn(move || {
        let state = Box::into_raw(Box::new(TapState {
            producer,
            cfg,
            keys: KeyTracker::new(),
            was_secure: false,
            tap: std::ptr::null_mut(),
            last_fg: None,
        }));
        let mask = [
            kCGEventKeyDown,
            kCGEventKeyUp,
            kCGEventFlagsChanged,
            kCGEventMouseMoved,
            kCGEventLeftMouseDown,
            kCGEventLeftMouseUp,
            kCGEventRightMouseDown,
            kCGEventRightMouseUp,
            kCGEventLeftMouseDragged,
            kCGEventRightMouseDragged,
            kCGEventOtherMouseDown,
            kCGEventOtherMouseUp,
            kCGEventOtherMouseDragged,
            kCGEventScrollWheel,
        ]
        .iter()
        .fold(0u64, |m, &t| m | cg_event_mask_bit(t));
        // SAFETY: standard event-tap + run-loop setup; all CF objects released below.
        unsafe {
            if !CGPreflightListenEventAccess() {
                CGRequestListenEventAccess();
            }
            let tap = CGEventTapCreate(
                kCGSessionEventTap,
                kCGHeadInsertEventTap,
                kCGEventTapOptionListenOnly,
                mask,
                tap_callback,
                state as *mut c_void,
            );
            if tap.is_null() {
                drop(Box::from_raw(state));
                let _ = tx.send(Err(PlatformError::Permission(
                    "CGEventTapCreate failed: grant Input Monitoring to cadenced in System Settings › Privacy & Security"
                        .into(),
                )));
                return;
            }
            (*state).tap = tap;
            let src = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0);
            let rl = run_loop_current();
            CFRunLoopAddSource(rl, src, kCFRunLoopCommonModes);
            CGEventTapEnable(tap, true);

            let mut ctx = CFRunLoopTimerContext {
                version: 0,
                info: state as *mut c_void,
                retain: None,
                release: None,
                copyDescription: None,
            };
            let timer = CFRunLoopTimerCreate(kCFAllocatorDefault, CFAbsoluteTimeGetCurrent() + 0.2, 1.0, 0, 0, fg_timer, &mut ctx);
            CFRunLoopAddTimer(rl, timer, kCFRunLoopCommonModes);

            let _ = tx.send(Ok(rl as usize));
            CFRunLoopRun();

            CFRunLoopTimerInvalidate(timer);
            CFRelease(timer as *const c_void);
            CGEventTapEnable(tap, false);
            CFMachPortInvalidate(tap);
            CFRelease(src as *const c_void);
            CFRelease(tap as *const c_void);
            drop(Box::from_raw(state));
        }
    })?;
    match rx.recv() {
        Ok(Ok(rl)) => Ok(HookHandle { run_loop: rl, join: Some(join) }),
        Ok(Err(e)) => {
            let _ = join.join();
            Err(e)
        }
        Err(_) => Err(PlatformError::Os("event-tap thread exited during start-up".into())),
    }
}
