//! Spatial / functional key zones.
//!
//! This is the privacy boundary of the whole system: OS hook callbacks call
//! [`from_windows_vk`] / [`from_mac_keycode`] *inside the callback* and only the
//! resulting [`Zone`] (plus timing) ever leaves the hook thread. Raw virtual-key
//! codes are never stored, queued, logged or transmitted.

use serde::{Deserialize, Serialize};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Zone {
    LeftHome = 0,
    RightHome = 1,
    LeftTopBot = 2,
    RightTopBot = 3,
    Modifier = 4,
    SpaceEnter = 5,
    BackspaceDel = 6,
    NavArrows = 7,
}

pub const ZONE_COUNT: usize = 8;

impl Zone {
    pub const ALL: [Zone; ZONE_COUNT] = [
        Zone::LeftHome,
        Zone::RightHome,
        Zone::LeftTopBot,
        Zone::RightTopBot,
        Zone::Modifier,
        Zone::SpaceEnter,
        Zone::BackspaceDel,
        Zone::NavArrows,
    ];

    #[inline]
    pub fn idx(self) -> usize {
        self as usize
    }

    /// Which hand normally strikes this zone (touch-typing convention).
    #[inline]
    pub fn hand(self) -> Hand {
        match self {
            Zone::LeftHome | Zone::LeftTopBot => Hand::Left,
            Zone::RightHome | Zone::RightTopBot | Zone::BackspaceDel | Zone::NavArrows => Hand::Right,
            Zone::SpaceEnter | Zone::Modifier => Hand::Either,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Zone::LeftHome => "LEFT_HOME",
            Zone::RightHome => "RIGHT_HOME",
            Zone::LeftTopBot => "LEFT_TOP_BOT",
            Zone::RightTopBot => "RIGHT_TOP_BOT",
            Zone::Modifier => "MODIFIER",
            Zone::SpaceEnter => "SPACE_ENTER",
            Zone::BackspaceDel => "BACKSPACE_DEL",
            Zone::NavArrows => "NAV_ARROWS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hand {
    Left,
    Right,
    Either,
}

/// Which modifier a MODIFIER-zone key is. Needed to distinguish word deletion
/// (Ctrl/Option+Backspace) and app-switch chords; reveals no text.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModKind {
    Shift = 0,
    Ctrl = 1,
    Alt = 2,
    Meta = 3,
    Caps = 4,
}

/// Bitmask of modifiers held at the moment of an event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModMask(pub u8);

impl ModMask {
    pub const SHIFT: u8 = 1;
    pub const CTRL: u8 = 2;
    pub const ALT: u8 = 4;
    pub const META: u8 = 8;

    #[inline]
    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
    #[inline]
    pub fn set(&mut self, bit: u8, on: bool) {
        if on {
            self.0 |= bit
        } else {
            self.0 &= !bit
        }
    }
    pub fn bit_for(kind: ModKind) -> u8 {
        match kind {
            ModKind::Shift => Self::SHIFT,
            ModKind::Ctrl => Self::CTRL,
            ModKind::Alt => Self::ALT,
            ModKind::Meta => Self::META,
            ModKind::Caps => 0,
        }
    }
}

/// Result of classifying a physical key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyClass {
    pub zone: Zone,
    pub modk: Option<ModKind>,
    /// True for Tab — used only to detect Alt/Cmd+Tab app-switch chords.
    pub is_tab: bool,
}

const fn kc(zone: Zone) -> Option<KeyClass> {
    Some(KeyClass { zone, modk: None, is_tab: false })
}
const fn km(kind: ModKind) -> Option<KeyClass> {
    Some(KeyClass { zone: Zone::Modifier, modk: Some(kind), is_tab: false })
}

/// Map a Windows virtual-key code (KBDLLHOOKSTRUCT::vkCode) to a zone.
/// Function keys, media keys and other non-typing keys return `None` and are ignored.
pub fn from_windows_vk(vk: u32) -> Option<KeyClass> {
    use Zone::*;
    match vk {
        // Left home row: A S D F G
        0x41 | 0x53 | 0x44 | 0x46 | 0x47 => kc(LeftHome),
        // Right home row: H J K L ; '
        0x48 | 0x4A | 0x4B | 0x4C | 0xBA | 0xDE => kc(RightHome),
        // Tab (chord detection)
        0x09 => Some(KeyClass { zone: LeftTopBot, modk: None, is_tab: true }),
        // Left top/bottom: Q W E R T, Z X C V B, ` 1-5, Esc, ISO <>
        0x51 | 0x57 | 0x45 | 0x52 | 0x54 | 0x5A | 0x58 | 0x43 | 0x56 | 0x42 | 0xC0 | 0x31..=0x35 | 0x1B | 0xE2 => {
            kc(LeftTopBot)
        }
        // Right top/bottom: Y U I O P [ ] \, N M , . /, 6-0 - =, numpad
        0x59 | 0x55 | 0x49 | 0x4F | 0x50 | 0xDB | 0xDD | 0xDC | 0x4E | 0x4D | 0xBC | 0xBE | 0xBF | 0x36..=0x39
        | 0x30 | 0xBD | 0xBB | 0x60..=0x6F => kc(RightTopBot),
        // Modifiers
        0x10 | 0xA0 | 0xA1 => km(ModKind::Shift),
        0x11 | 0xA2 | 0xA3 => km(ModKind::Ctrl),
        0x12 | 0xA4 | 0xA5 => km(ModKind::Alt),
        0x5B..=0x5D => km(ModKind::Meta),
        0x14 => km(ModKind::Caps),
        // Space / Enter
        0x20 | 0x0D => kc(SpaceEnter),
        // Backspace / Delete
        0x08 | 0x2E => kc(BackspaceDel),
        // Navigation: PgUp PgDn End Home arrows Insert
        0x21..=0x28 | 0x2D => kc(NavArrows),
        _ => None,
    }
}

/// Map a macOS virtual keycode (kCGKeyboardEventKeycode, ANSI layout positions) to a zone.
pub fn from_mac_keycode(code: u16) -> Option<KeyClass> {
    use Zone::*;
    match code {
        // A S D F G
        0x00 | 0x01 | 0x02 | 0x03 | 0x05 => kc(LeftHome),
        // H J K L ; '
        0x04 | 0x26 | 0x28 | 0x25 | 0x29 | 0x27 => kc(RightHome),
        0x30 => Some(KeyClass { zone: LeftTopBot, modk: None, is_tab: true }),
        // Z X C V (ISO §) B Q W E R T 1 2 3 4 5 ` Esc
        0x06 | 0x07 | 0x08 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x0E | 0x0F | 0x11 | 0x12 | 0x13 | 0x14 | 0x15
        | 0x17 | 0x32 | 0x35 => kc(LeftTopBot),
        // Y 6 = 9 7 - 8 0 ] O U [ I P \ , / N M .
        0x10 | 0x16 | 0x18 | 0x19 | 0x1A | 0x1B | 0x1C | 0x1D | 0x1E | 0x1F | 0x20 | 0x21 | 0x22 | 0x23 | 0x2A
        | 0x2B | 0x2C | 0x2D | 0x2E | 0x2F => kc(RightTopBot),
        // Keypad digits & operators
        0x41 | 0x43 | 0x45 | 0x47 | 0x4B | 0x4E | 0x51 | 0x52..=0x59 | 0x5B | 0x5C => kc(RightTopBot),
        // Modifiers
        0x38 | 0x3C => km(ModKind::Shift),
        0x3B | 0x3E => km(ModKind::Ctrl),
        0x3A | 0x3D => km(ModKind::Alt),
        0x37 | 0x36 => km(ModKind::Meta),
        0x39 => km(ModKind::Caps),
        0x3F => km(ModKind::Meta), // Fn treated as a meta-class modifier
        // Return, Space, keypad Enter
        0x24 | 0x31 | 0x4C => kc(SpaceEnter),
        // Delete (backspace), Forward delete
        0x33 | 0x75 => kc(BackspaceDel),
        // Home End PgUp PgDn Help/Insert arrows
        0x73 | 0x77 | 0x74 | 0x79 | 0x72 | 0x7B..=0x7E => kc(NavArrows),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_home_rows() {
        assert_eq!(from_windows_vk(0x41).unwrap().zone, Zone::LeftHome); // A
        assert_eq!(from_windows_vk(0x4A).unwrap().zone, Zone::RightHome); // J
        assert_eq!(from_windows_vk(0x08).unwrap().zone, Zone::BackspaceDel);
        assert_eq!(from_windows_vk(0xA2).unwrap().modk, Some(ModKind::Ctrl));
        assert!(from_windows_vk(0x09).unwrap().is_tab);
        assert!(from_windows_vk(0x70).is_none()); // F1 ignored
    }

    #[test]
    fn mac_home_rows() {
        assert_eq!(from_mac_keycode(0x00).unwrap().zone, Zone::LeftHome); // A
        assert_eq!(from_mac_keycode(0x26).unwrap().zone, Zone::RightHome); // J
        assert_eq!(from_mac_keycode(0x33).unwrap().zone, Zone::BackspaceDel);
        assert_eq!(from_mac_keycode(0x3A).unwrap().modk, Some(ModKind::Alt));
        assert_eq!(from_mac_keycode(0x7E).unwrap().zone, Zone::NavArrows);
        assert!(from_mac_keycode(0x7A).is_none()); // F1 ignored
    }

    #[test]
    fn every_letter_maps_on_both_platforms() {
        // Windows: A..Z
        for vk in 0x41..=0x5A {
            assert!(from_windows_vk(vk).is_some(), "vk {vk:#x}");
        }
        // macOS ANSI letter keycodes
        let mac_letters = [
            0x00, 0x0B, 0x08, 0x02, 0x0E, 0x03, 0x05, 0x04, 0x22, 0x26, 0x28, 0x25, 0x2E, 0x2D, 0x1F, 0x23, 0x0C,
            0x0F, 0x01, 0x11, 0x20, 0x09, 0x0D, 0x07, 0x10, 0x06,
        ];
        for c in mac_letters {
            assert!(from_mac_keycode(c).is_some(), "mac {c:#x}");
        }
    }
}
