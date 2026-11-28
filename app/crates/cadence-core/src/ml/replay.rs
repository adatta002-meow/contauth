//! Replay recorded keystroke logs (e.g. public free-text keystroke datasets)
//! through the *same* zone mapping and feature extractor the agent uses, so
//! accuracy can be measured on real people before deploying.
//!
//! Two input shapes are supported (column names are configurable):
//! * **events**: `subject, timestamp_ms, keycode, event` (event = down/up, press/release, 1/0)
//! * **pairs**:  `subject, keycode, press_ms, release_ms` (one row per keystroke)
//!
//! Key codes must be Windows virtual-key codes (browser `KeyboardEvent.keyCode`
//! values coincide with them for letters, digits, punctuation and editing keys).
//! Keyboard-only datasets yield keyboard-only windows: mouse/app features are
//! absent and masked, so they evaluate the keystroke + error components only.

use crate::event::InputEvent;
use crate::ml::features::{ExtractorConfig, FeatureExtractor, WindowFeatures};
use crate::zones::{from_windows_vk, ModMask};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
pub struct RawKey {
    pub ts_ms: f64,
    pub vk: u32,
    pub down: bool,
}

#[derive(Debug, Clone)]
pub struct Columns {
    pub subject: String,
    pub keycode: String,
    pub timestamp: Option<String>,
    pub event: Option<String>,
    pub press: Option<String>,
    pub release: Option<String>,
}

/// Minimal RFC-4180 field splitter (handles quoted fields with commas / doubled quotes).
pub fn split_csv_line(line: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if q && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => q = !q,
            c if c == sep && !q => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn parse_event(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "down" | "press" | "pressed" | "keydown" | "kd" | "1" | "d" => Some(true),
        "up" | "release" | "released" | "keyup" | "ku" | "0" | "u" => Some(false),
        _ => None,
    }
}

/// Parse a dataset into per-subject key streams. Rows that don't parse are skipped and counted.
pub fn parse(text: &str, cols: &Columns) -> Result<(BTreeMap<String, Vec<RawKey>>, usize), String> {
    let mut lines = text.lines();
    let header = lines.next().ok_or("empty file")?;
    let sep = if header.matches('\t').count() > header.matches(',').count() { '\t' } else { ',' };
    let head: Vec<String> = split_csv_line(header, sep).into_iter().map(|h| h.trim().to_string()).collect();
    let find = |name: &str| head.iter().position(|h| h.eq_ignore_ascii_case(name)).ok_or(format!("column '{name}' not found in header {head:?}"));
    let i_sub = find(&cols.subject)?;
    let i_key = find(&cols.keycode)?;
    let pairs = cols.press.is_some();
    let (i_a, i_b) = if pairs {
        (find(cols.press.as_ref().unwrap())?, find(cols.release.as_ref().ok_or("--release required with --press")?)?)
    } else {
        (find(cols.timestamp.as_ref().ok_or("--timestamp (or --press/--release) required")?)?, find(cols.event.as_ref().ok_or("--event required")?)?)
    };
    let mut out: BTreeMap<String, Vec<RawKey>> = BTreeMap::new();
    let mut skipped = 0;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let f = split_csv_line(line, sep);
        let get = |i: usize| f.get(i).map(|s| s.trim()).unwrap_or("");
        let Ok(vk) = get(i_key).parse::<f64>().map(|v| v as u32) else {
            skipped += 1;
            continue;
        };
        let subj = get(i_sub).to_string();
        if pairs {
            match (get(i_a).parse::<f64>(), get(i_b).parse::<f64>()) {
                (Ok(p), Ok(r)) if r >= p => {
                    let v = out.entry(subj).or_default();
                    v.push(RawKey { ts_ms: p, vk, down: true });
                    v.push(RawKey { ts_ms: r, vk, down: false });
                }
                _ => skipped += 1,
            }
        } else {
            match (get(i_a).parse::<f64>(), parse_event(get(i_b))) {
                (Ok(t), Some(d)) => out.entry(subj).or_default().push(RawKey { ts_ms: t, vk, down: d }),
                _ => skipped += 1,
            }
        }
    }
    for v in out.values_mut() {
        v.sort_by(|a, b| a.ts_ms.total_cmp(&b.ts_ms).then(b.down.cmp(&a.down)));
    }
    Ok((out, skipped))
}

/// Turn one subject's key stream into feature windows (5-second windows, or 35 keys).
pub fn replay(keys: &[RawKey]) -> Vec<WindowFeatures> {
    let mut fx = FeatureExtractor::new(ExtractorConfig::default());
    let mut out = Vec::new();
    let mut down = [0u16; 256];
    let mut next_id: u16 = 1;
    let mut mods = ModMask(0);
    let mut last_us: Option<u64> = None;
    let t0 = keys.first().map(|k| k.ts_ms).unwrap_or(0.0);
    for k in keys {
        let ts_us = ((k.ts_ms - t0).max(0.0) * 1000.0) as u64;
        // Close a window at its natural end; across a pause, close it at the last event
        // so idle time doesn't dilute typing-rate features.
        if let Some(l) = last_us {
            if ts_us.saturating_sub(l) > 2_000_000 {
                if let Some(w) = fx.emit(l + 1000) {
                    out.push(w);
                }
                fx.discard_window();
            } else if fx.should_emit(ts_us) {
                if let Some(w) = fx.emit(ts_us) {
                    out.push(w);
                }
            }
        }
        last_us = Some(ts_us);
        let Some(class) = from_windows_vk(k.vk) else { continue };
        let slot = (k.vk & 0xFF) as usize;
        if k.down {
            let repeat = down[slot] != 0;
            let id = if repeat {
                down[slot]
            } else {
                let id = next_id;
                next_id = next_id.wrapping_add(1).max(1);
                id
            };
            down[slot] = id;
            if let Some(m) = class.modk {
                mods.set(ModMask::bit_for(m), true);
            }
            fx.ingest(&InputEvent::Key { ts_us, zone: class.zone, modk: class.modk, down: true, repeat, press_id: id, mods });
        } else {
            let id = std::mem::replace(&mut down[slot], 0);
            if let Some(m) = class.modk {
                mods.set(ModMask::bit_for(m), false);
            }
            if id != 0 {
                fx.ingest(&InputEvent::Key { ts_us, zone: class.zone, modk: class.modk, down: false, repeat: false, press_id: id, mods });
            }
        }
    }
    if let Some(l) = last_us {
        if let Some(w) = fx.emit(l + 1000) {
            out.push(w);
        }
    }
    // Windows with too few keystrokes carry little identity signal.
    out.retain(|w| w.keystrokes >= 10);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes() {
        assert_eq!(split_csv_line(r#"1,"a, ""b""",3"#, ','), vec!["1", r#"a, "b""#, "3"]);
    }

    #[test]
    fn pairs_format_replays_into_windows() {
        let mut csv = String::from("PARTICIPANT,SENTENCE,KEYCODE,PRESS,RELEASE\n");
        let mut t = 1000.0;
        let keys = [0x48u32, 0x45, 0x4C, 0x4C, 0x4F, 0x20, 0x57, 0x4F, 0x52, 0x4C, 0x44, 0x08];
        for i in 0..120 {
            let vk = keys[i % keys.len()];
            csv.push_str(&format!("7,\"hello, world\",{vk},{t},{}\n", t + 80.0 + (i % 5) as f64 * 7.0));
            t += 150.0 + (i % 7) as f64 * 23.0;
        }
        let cols = Columns {
            subject: "PARTICIPANT".into(),
            keycode: "KEYCODE".into(),
            timestamp: None,
            event: None,
            press: Some("PRESS".into()),
            release: Some("RELEASE".into()),
        };
        let (subs, skipped) = parse(&csv, &cols).unwrap();
        assert_eq!(skipped, 0);
        let w = replay(&subs["7"]);
        assert!(w.len() >= 3, "{} windows", w.len());
        assert!(w.iter().all(|w| w.vector[crate::ml::features::idx::HAS_KEYS] == 1.0));
    }
}
