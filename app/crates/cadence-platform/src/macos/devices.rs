//! HID keyboard / pointer enumeration from the IOKit registry (no TCC needed).

use crate::macos::ffi::*;
use crate::{InputDevice, Result};
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::kCFAllocatorDefault;

fn prop(entry: io_registry_entry_t, key: &str) -> Option<CFType> {
    let k = CFString::new(key);
    // SAFETY: Create-rule result wrapped so it is released on drop.
    unsafe {
        let v = IORegistryEntryCreateCFProperty(entry, k.as_concrete_TypeRef(), kCFAllocatorDefault, 0);
        (!v.is_null()).then(|| CFType::wrap_under_create_rule(v))
    }
}

fn prop_i64(entry: io_registry_entry_t, key: &str) -> Option<i64> {
    prop(entry, key)?.downcast::<CFNumber>()?.to_i64()
}
fn prop_string(entry: io_registry_entry_t, key: &str) -> Option<String> {
    Some(prop(entry, key)?.downcast::<CFString>()?.to_string())
}
fn prop_bool(entry: io_registry_entry_t, key: &str) -> Option<bool> {
    Some(prop(entry, key)?.downcast::<CFBoolean>()?.into())
}

pub fn enumerate() -> Result<Vec<InputDevice>> {
    let mut out = Vec::new();
    // SAFETY: IOServiceGetMatchingServices consumes the matching dictionary; every
    // io_object_t is released.
    unsafe {
        let matching = IOServiceMatching(c"IOHIDDevice".as_ptr());
        if matching.is_null() {
            return Ok(out);
        }
        let mut it: io_iterator_t = 0;
        if IOServiceGetMatchingServices(0, matching as _, &mut it) != 0 {
            return Err(crate::PlatformError::Os("IOServiceGetMatchingServices failed".into()));
        }
        loop {
            let dev = IOIteratorNext(it);
            if dev == 0 {
                break;
            }
            let page = prop_i64(dev, "PrimaryUsagePage").unwrap_or(0);
            let usage = prop_i64(dev, "PrimaryUsage").unwrap_or(0);
            let kind = match (page, usage) {
                (1, 6) | (1, 7) => Some("keyboard"),
                (1, 1) | (1, 2) => Some("pointer"),
                (0x0D, 5) => Some("trackpad"),
                _ => None,
            };
            if let Some(kind) = kind {
                let transport = prop_string(dev, "Transport").unwrap_or_default();
                let builtin = prop_bool(dev, "Built-In").unwrap_or(false)
                    || matches!(transport.as_str(), "SPI" | "FIFO" | "I2C" | "Built-In" | "AID");
                let vid = prop_i64(dev, "VendorID").unwrap_or(0);
                let pid = prop_i64(dev, "ProductID").unwrap_or(0);
                let product = prop_string(dev, "Product").unwrap_or_else(|| format!("HID {kind}"));
                let external = !builtin && (transport.contains("USB") || transport.contains("Bluetooth"));
                if external {
                    out.push(InputDevice {
                        id: format!("{}:{vid:04x}:{pid:04x}:{kind}", transport.to_lowercase().replace(' ', "-")),
                        label: product,
                        external: true,
                    });
                } else {
                    out.push(InputDevice { id: format!("internal:{kind}"), label: format!("Built-in {kind}"), external: false });
                }
            }
            IOObjectRelease(dev);
        }
        IOObjectRelease(it);
    }
    out.sort();
    out.dedup();
    Ok(out)
}
