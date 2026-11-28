//! Foreground window → coarse app category + salted identity + fullscreen flag.

use crate::windows::OwnedHandle;
use crate::ForegroundApp;
use cadence_core::event::{categorize_app, salted_app_hash};
use windows::core::PWSTR;
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetDesktopWindow, GetShellWindow, GetWindowRect, GetWindowThreadProcessId,
};

fn class_name(hwnd: HWND) -> String {
    let mut buf = [0u16; 128];
    // SAFETY: buffer is valid for its length.
    let n = unsafe { GetClassNameW(hwnd, &mut buf) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

fn process_image(pid: u32) -> Option<String> {
    // SAFETY: handle is closed by OwnedHandle; buffer sized by `len`.
    unsafe {
        let h = OwnedHandle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

pub(crate) fn process_image_path(pid: u32) -> Option<String> {
    process_image(pid)
}

fn is_fullscreen(hwnd: HWND) -> bool {
    // SAFETY: plain queries on a window handle; failures yield `false`.
    unsafe {
        if hwnd == GetDesktopWindow() || hwnd == GetShellWindow() {
            return false;
        }
        let mut r = RECT::default();
        if GetWindowRect(hwnd, &mut r).is_err() {
            return false;
        }
        let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
        if !GetMonitorInfoW(mon, &mut mi).as_bool() {
            return false;
        }
        let m = mi.rcMonitor;
        r.left <= m.left && r.top <= m.top && r.right >= m.right && r.bottom >= m.bottom
    }
}

/// Classify a window. Returns `None` for the taskbar / desktop / transient shells,
/// which are switching *surfaces*, not destinations.
pub fn classify_window(hwnd: HWND, salt: u32) -> Option<ForegroundApp> {
    if hwnd.is_invalid() {
        return None;
    }
    let class = class_name(hwnd);
    if matches!(
        class.as_str(),
        "Shell_TrayWnd" | "Shell_SecondaryTrayWnd" | "Progman" | "WorkerW" | "MultitaskingViewFrame" | "TaskSwitcherWnd"
            | "XamlExplorerHostIslandWindow" | "ForegroundStaging"
    ) {
        return None;
    }
    let mut pid = 0u32;
    // SAFETY: out-pointer is a valid u32.
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if pid == 0 {
        return None;
    }
    let image = process_image(pid)?;
    let exe = image.rsplit('\\').next().unwrap_or(&image).to_string();
    Some(ForegroundApp {
        category: categorize_app(&exe),
        app_hash: salted_app_hash(salt, &exe),
        fullscreen: is_fullscreen(hwnd),
    })
}
