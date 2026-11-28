//! Frontmost application via the on-screen window list (front-to-back order).
//! Uses only owner PID / name / bounds, which need no Screen Recording permission.

use crate::macos::ffi::*;
use crate::ForegroundApp;
use cadence_core::event::{categorize_app, salted_app_hash};
use core_foundation::base::TCFType;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetValueAtIndex};
use core_foundation_sys::base::CFRelease;
use core_foundation_sys::dictionary::{CFDictionaryGetValue, CFDictionaryRef};
use core_foundation_sys::number::CFNumberRef;
use core_foundation_sys::string::CFStringRef;
use std::ffi::c_void;

fn display_bounds() -> Vec<CGRect> {
    let mut ids = [0u32; 16];
    let mut n = 0u32;
    // SAFETY: buffer of 16 ids.
    unsafe {
        if CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut n) != 0 {
            return vec![];
        }
        ids[..n as usize].iter().map(|&d| CGDisplayBounds(d)).collect()
    }
}

fn covers(w: &CGRect, d: &CGRect) -> bool {
    w.origin.x <= d.origin.x + 1.0
        && w.origin.y <= d.origin.y + 1.0
        && w.origin.x + w.size.width >= d.origin.x + d.size.width - 1.0
        && w.origin.y + w.size.height >= d.origin.y + d.size.height - 1.0
}

pub fn frontmost_app(salt: u32) -> Option<ForegroundApp> {
    // SAFETY: CF objects obtained with the Get rule are not released; the array
    // obtained with the Copy rule is released at the end.
    unsafe {
        let arr = CGWindowListCopyWindowInfo(
            kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
            kCGNullWindowID,
        );
        if arr.is_null() {
            return None;
        }
        let mut result = None;
        let displays = display_bounds();
        for i in 0..CFArrayGetCount(arr) {
            let dict = CFArrayGetValueAtIndex(arr, i) as CFDictionaryRef;
            let layer = CFDictionaryGetValue(dict, kCGWindowLayer as *const c_void);
            if layer.is_null() || CFNumber::wrap_under_get_rule(layer as CFNumberRef).to_i64() != Some(0) {
                continue;
            }
            let name = CFDictionaryGetValue(dict, kCGWindowOwnerName as *const c_void);
            if name.is_null() {
                continue;
            }
            let owner = CFString::wrap_under_get_rule(name as CFStringRef).to_string();
            if owner == "Window Server" || owner == "Dock" {
                continue;
            }
            let mut rect = CGRect::default();
            let b = CFDictionaryGetValue(dict, kCGWindowBounds as *const c_void);
            let fullscreen = !b.is_null()
                && CGRectMakeWithDictionaryRepresentation(b as CFDictionaryRef, &mut rect)
                && displays.iter().any(|d| covers(&rect, d));
            result = Some(ForegroundApp {
                category: categorize_app(&owner),
                app_hash: salted_app_hash(salt, &owner),
                fullscreen,
            });
            break;
        }
        CFRelease(arr as *const c_void);
        result
    }
}
