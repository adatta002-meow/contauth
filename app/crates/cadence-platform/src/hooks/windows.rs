//! Windows: `SetWindowsHookExW(WH_KEYBOARD_LL / WH_MOUSE_LL)` plus a
//! `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` for app-switch cadence, all
//! pumped by one message loop on a dedicated thread.
//!
//! Low-level hook callbacks must return quickly (the OS removes hooks that
//! exceed `LowLevelHooksTimeout`), so the callbacks only classify and push
//! into the wait-free ring. Software-injected events (`LLKHF_INJECTED`,
//! `LLMHF_INJECTED`) are rejected.

use super::{push, HookConfig, KeyTracker};
use crate::windows::foreground::classify_window;
use crate::{PlatformError, Result};
use cadence_core::ring::Producer;
use cadence_core::zones::from_windows_vk;
use cadence_core::InputEvent;
use std::cell::RefCell;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread::JoinHandle;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetForegroundWindow, GetMessageW, KillTimer, PostThreadMessageW, SetTimer,
    SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, EVENT_SYSTEM_FOREGROUND, HC_ACTION, KBDLLHOOKSTRUCT,
    LLKHF_INJECTED, LLKHF_LOWER_IL_INJECTED, LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT,
    WH_KEYBOARD_LL, WH_MOUSE_LL, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_QUIT, WM_RBUTTONDOWN,
    WM_RBUTTONUP, WM_SYSKEYDOWN, WM_XBUTTONDOWN, WM_XBUTTONUP,
};

struct HookState {
    producer: Producer<InputEvent>,
    cfg: HookConfig,
    keys: KeyTracker,
    was_secure: bool,
    last_fg: Option<(u32, bool)>,
}

thread_local! {
    static STATE: RefCell<Option<HookState>> = const { RefCell::new(None) };
}

pub struct HookHandle {
    thread_id: u32,
    join: Option<JoinHandle<()>>,
}

impl Drop for HookHandle {
    fn drop(&mut self) {
        // SAFETY: posting WM_QUIT to our own hook thread's queue.
        unsafe {
            let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[inline]
fn with_state(f: impl FnOnce(&mut HookState)) {
    STATE.with(|s| {
        if let Ok(mut g) = s.try_borrow_mut() {
            if let Some(st) = g.as_mut() {
                f(st)
            }
        }
    });
}

unsafe extern "system" fn keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: for WH_KEYBOARD_LL with HC_ACTION, lparam points to a KBDLLHOOKSTRUCT.
        let k = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        with_state(|st| {
            let ts = st.cfg.clock.now_us();
            if k.flags.0 & (LLKHF_INJECTED.0 | LLKHF_LOWER_IL_INJECTED.0) != 0 {
                st.cfg.stats.injected_rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let secure = st.cfg.secure_input.load(Ordering::Relaxed);
            if secure || st.cfg.paused.load(Ordering::Relaxed) {
                if secure && !st.was_secure {
                    st.keys.reset();
                }
                st.was_secure = secure;
                st.cfg.stats.secure_dropped.fetch_add(secure as u64, Ordering::Relaxed);
                return;
            }
            st.was_secure = false;
            // Privacy boundary: the virtual-key code is converted to a zone here and dropped.
            let Some(class) = from_windows_vk(k.vkCode) else { return };
            let msg = wparam.0 as u32;
            let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            let HookState { producer, cfg, keys, .. } = st;
            keys.on_key(k.vkCode as usize, class, is_down, false, ts, &mut |e| push(producer, &cfg.stats, e));
        });
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: for WH_MOUSE_LL with HC_ACTION, lparam points to an MSLLHOOKSTRUCT.
        let m = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        with_state(|st| {
            if m.flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED) != 0 {
                st.cfg.stats.injected_rejected.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if st.cfg.paused.load(Ordering::Relaxed) {
                return;
            }
            let ts_us = st.cfg.clock.now_us();
            let ev = match wparam.0 as u32 {
                WM_MOUSEMOVE => InputEvent::MouseMove { ts_us, x: m.pt.x as f32, y: m.pt.y as f32 },
                WM_LBUTTONDOWN => InputEvent::MouseButton { ts_us, button: 0, down: true },
                WM_LBUTTONUP => InputEvent::MouseButton { ts_us, button: 0, down: false },
                WM_RBUTTONDOWN => InputEvent::MouseButton { ts_us, button: 1, down: true },
                WM_RBUTTONUP => InputEvent::MouseButton { ts_us, button: 1, down: false },
                WM_MBUTTONDOWN => InputEvent::MouseButton { ts_us, button: 2, down: true },
                WM_MBUTTONUP => InputEvent::MouseButton { ts_us, button: 2, down: false },
                WM_XBUTTONDOWN => InputEvent::MouseButton { ts_us, button: 3, down: true },
                WM_XBUTTONUP => InputEvent::MouseButton { ts_us, button: 3, down: false },
                WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                    let delta = ((m.mouseData >> 16) & 0xFFFF) as u16 as i16;
                    InputEvent::Scroll { ts_us, delta: delta as f32 / 120.0 }
                }
                _ => return,
            };
            push(&mut st.producer, &st.cfg.stats, ev);
        });
    }
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

fn report_foreground(hwnd: HWND) {
    with_state(|st| {
        if st.cfg.paused.load(Ordering::Relaxed) {
            return;
        }
        if let Some(app) = classify_window(hwnd, st.cfg.app_salt) {
            let key = (app.app_hash, app.fullscreen);
            if st.last_fg == Some(key) {
                return;
            }
            st.last_fg = Some(key);
            let ev = InputEvent::AppSwitch {
                ts_us: st.cfg.clock.now_us(),
                category: app.category,
                app_hash: app.app_hash,
                fullscreen: app.fullscreen,
            };
            push(&mut st.producer, &st.cfg.stats, ev);
        }
    });
}

unsafe extern "system" fn win_event_proc(
    _hook: HWINEVENTHOOK,
    event: u32,
    hwnd: HWND,
    _id_object: i32,
    _id_child: i32,
    _thread: u32,
    _time: u32,
) {
    if event == EVENT_SYSTEM_FOREGROUND {
        report_foreground(hwnd);
    }
}

/// 1 Hz re-check so fullscreen enter/exit without an app switch is noticed.
unsafe extern "system" fn fg_timer_proc(_hwnd: HWND, _msg: u32, _id: usize, _time: u32) {
    let hwnd = unsafe { GetForegroundWindow() };
    report_foreground(hwnd);
}

pub fn start_input_hooks(producer: Producer<InputEvent>, cfg: HookConfig) -> Result<HookHandle> {
    let (tx, rx) = mpsc::channel::<std::result::Result<u32, String>>();
    let join = std::thread::Builder::new()
        .name("cadence-hooks".into())
        .spawn(move || {
            STATE.with(|s| {
                *s.borrow_mut() =
                    Some(HookState { producer, cfg, keys: KeyTracker::new(), was_secure: false, last_fg: None })
            });
            // SAFETY: standard hook installation on a thread that owns a message loop.
            unsafe {
                let hmod = match GetModuleHandleW(None) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = tx.send(Err(format!("GetModuleHandleW: {e}")));
                        return;
                    }
                };
                let kb = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_proc), Some(hmod.into()), 0) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = tx.send(Err(format!("SetWindowsHookExW(WH_KEYBOARD_LL): {e}")));
                        return;
                    }
                };
                let ms = match SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_proc), Some(hmod.into()), 0) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = UnhookWindowsHookEx(kb);
                        let _ = tx.send(Err(format!("SetWindowsHookExW(WH_MOUSE_LL): {e}")));
                        return;
                    }
                };
                let we = SetWinEventHook(
                    EVENT_SYSTEM_FOREGROUND,
                    EVENT_SYSTEM_FOREGROUND,
                    None,
                    Some(win_event_proc),
                    0,
                    0,
                    WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                );
                let timer = SetTimer(None, 0, 1000, Some(fg_timer_proc));
                report_foreground(GetForegroundWindow());
                let _ = tx.send(Ok(GetCurrentThreadId()));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = KillTimer(None, timer);
                if !we.is_invalid() {
                    let _ = UnhookWinEvent(we);
                }
                let _ = UnhookWindowsHookEx(ms);
                let _ = UnhookWindowsHookEx(kb);
            }
            STATE.with(|s| *s.borrow_mut() = None);
        })?;
    match rx.recv() {
        Ok(Ok(thread_id)) => Ok(HookHandle { thread_id, join: Some(join) }),
        Ok(Err(e)) => {
            let _ = join.join();
            Err(PlatformError::Os(e))
        }
        Err(_) => Err(PlatformError::Os("hook thread exited during start-up".into())),
    }
}
