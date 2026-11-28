//! HID keyboard / pointer enumeration via the Raw Input device list.
//!
//! External detection heuristic: USB and Bluetooth HID device paths carry a
//! `VID_xxxx` / `VID&xxxx` vendor id; built-in laptop keyboards (i8042 via
//! `ACPI#`) and I²C/SPI precision touchpads (`VEN_ELAN`, `MSFT0001`) do not.

use crate::{InputDevice, Result};
use windows::Win32::UI::Input::{
    GetRawInputDeviceInfoW, GetRawInputDeviceList, RAWINPUTDEVICELIST, RIDI_DEVICENAME, RIM_TYPEKEYBOARD, RIM_TYPEMOUSE,
};

fn hex_after(s: &str, key: &str, len: usize) -> Option<String> {
    let i = s.find(key)? + key.len();
    let tail = &s[i..];
    let digits: String = tail.chars().filter(|c| c.is_ascii_hexdigit()).take(len).collect();
    (digits.len() == len).then_some(digits)
}

pub(crate) fn parse_device_path(path: &str, kind: &str) -> InputDevice {
    let up = path.to_ascii_uppercase();
    let (vid, pid, transport) = if let (Some(v), Some(p)) = (hex_after(&up, "VID_", 4), hex_after(&up, "PID_", 4)) {
        (Some(v), Some(p), "usb")
    } else if let (Some(v), Some(p)) = (hex_after(&up, "VID&", 8), hex_after(&up, "PID&", 4)) {
        (Some(v[4..].to_string()), Some(p), "bt")
    } else {
        (None, None, "internal")
    };
    match (vid, pid) {
        (Some(v), Some(p)) => InputDevice {
            id: format!("{transport}:{}:{}:{kind}", v.to_lowercase(), p.to_lowercase()),
            label: format!("{} {kind} {}:{}", transport.to_uppercase(), v.to_lowercase(), p.to_lowercase()),
            external: true,
        },
        _ => InputDevice { id: format!("internal:{kind}"), label: format!("Built-in {kind}"), external: false },
    }
}

pub fn enumerate() -> Result<Vec<InputDevice>> {
    let sz = std::mem::size_of::<RAWINPUTDEVICELIST>() as u32;
    let mut n = 0u32;
    // SAFETY: first call queries the count; second fills a buffer of that size.
    unsafe {
        GetRawInputDeviceList(None, &mut n, sz);
        let mut list = vec![RAWINPUTDEVICELIST::default(); n as usize];
        let got = GetRawInputDeviceList(Some(list.as_mut_ptr()), &mut n, sz);
        if got == u32::MAX {
            return Err(crate::PlatformError::Os("GetRawInputDeviceList failed".into()));
        }
        list.truncate(got as usize);
        let mut out = Vec::new();
        for d in list {
            let kind = if d.dwType == RIM_TYPEKEYBOARD {
                "keyboard"
            } else if d.dwType == RIM_TYPEMOUSE {
                "pointer"
            } else {
                continue;
            };
            let mut chars = 0u32;
            GetRawInputDeviceInfoW(Some(d.hDevice), RIDI_DEVICENAME, None, &mut chars);
            if chars == 0 {
                continue;
            }
            let mut buf = vec![0u16; chars as usize + 1];
            let r = GetRawInputDeviceInfoW(Some(d.hDevice), RIDI_DEVICENAME, Some(buf.as_mut_ptr() as *mut _), &mut chars);
            if r == u32::MAX {
                continue;
            }
            let name = String::from_utf16_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(buf.len())]);
            // Remote-desktop / virtual devices are not physical peripherals.
            if name.to_ascii_uppercase().contains("RDP_") {
                continue;
            }
            out.push(parse_device_path(&name, kind));
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_paths() {
        let usb = parse_device_path(r"\\?\HID#VID_046D&PID_C52B&MI_00#7&2a5c&0&0000#{884b96c3}", "pointer");
        assert!(usb.external);
        assert_eq!(usb.id, "usb:046d:c52b:pointer");
        let bt = parse_device_path(r"\\?\HID#{00001124-0000-1000-8000-00805f9b34fb}_VID&0002046d_PID&b023&Col01#8&1", "keyboard");
        assert!(bt.external);
        assert_eq!(bt.id, "bt:046d:b023:keyboard");
        let internal = parse_device_path(r"\\?\ACPI#MSF0001#4&1d401fb5&0#{884b96c3}", "keyboard");
        assert!(!internal.external);
    }
}
