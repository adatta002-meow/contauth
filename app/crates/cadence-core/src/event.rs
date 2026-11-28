//! Privacy-preserving input events. These are what cross the hook-thread
//! boundary. None of them can carry a character.

use crate::zones::{ModKind, ModMask, Zone};
use serde::{Deserialize, Serialize};

/// Coarse category of the foreground application. App identity beyond this
/// category is reduced to a salted 32-bit hash that is only ever compared
/// for equality and never persisted.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AppCategory {
    Other = 0,
    Browser = 1,
    FileManager = 2,
    Settings = 3,
    Terminal = 4,
    Editor = 5,
    Media = 6,
    Communication = 7,
}

impl AppCategory {
    /// Categories that an intruder "hunting" for data typically cycles through.
    pub fn is_recon_target(self) -> bool {
        matches!(self, AppCategory::FileManager | AppCategory::Settings | AppCategory::Terminal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InputEvent {
    Key {
        ts_us: u64,
        zone: Zone,
        modk: Option<ModKind>,
        down: bool,
        repeat: bool,
        /// Opaque per-press sequence number pairing a press with its release.
        press_id: u16,
        mods: ModMask,
    },
    MouseMove {
        ts_us: u64,
        x: f32,
        y: f32,
    },
    MouseButton {
        ts_us: u64,
        button: u8,
        down: bool,
    },
    Scroll {
        ts_us: u64,
        delta: f32,
    },
    /// Alt+Tab / Cmd+Tab / Win+Tab chord pressed.
    SwitchChord {
        ts_us: u64,
    },
    AppSwitch {
        ts_us: u64,
        category: AppCategory,
        app_hash: u32,
        fullscreen: bool,
    },
}

impl InputEvent {
    #[inline]
    pub fn ts_us(&self) -> u64 {
        match *self {
            InputEvent::Key { ts_us, .. }
            | InputEvent::MouseMove { ts_us, .. }
            | InputEvent::MouseButton { ts_us, .. }
            | InputEvent::Scroll { ts_us, .. }
            | InputEvent::SwitchChord { ts_us }
            | InputEvent::AppSwitch { ts_us, .. } => ts_us,
        }
    }
}

/// Map a process image / app name to a coarse category. Shared by both
/// platforms so classification is identical everywhere.
pub fn categorize_app(name: &str) -> AppCategory {
    let n = name.to_ascii_lowercase();
    let n = n.trim_end_matches(".exe").trim_end_matches(".app");
    let n = n.rsplit(['\\', '/']).next().unwrap_or(n);
    match n {
        "chrome" | "msedge" | "firefox" | "brave" | "opera" | "vivaldi" | "safari" | "arc" | "google chrome"
        | "microsoft edge" | "chromium" => AppCategory::Browser,
        "explorer" | "finder" | "totalcmd" | "totalcmd64" | "dopus" | "path finder" => AppCategory::FileManager,
        "systemsettings" | "control" | "mmc" | "regedit" | "taskmgr" | "msconfig" | "system settings"
        | "system preferences" | "activity monitor" | "keychain access" | "console" | "disk utility"
        | "applicationframehost" => AppCategory::Settings,
        "cmd" | "powershell" | "pwsh" | "windowsterminal" | "wt" | "conhost" | "terminal" | "iterm2" | "warp"
        | "alacritty" | "wezterm" | "wezterm-gui" | "kitty" => AppCategory::Terminal,
        "code" | "notepad" | "notepad++" | "winword" | "excel" | "powerpnt" | "devenv" | "idea64" | "pycharm64"
        | "rustrover64" | "sublime_text" | "xcode" | "textedit" | "pages" | "numbers" | "keynote" | "obsidian"
        | "cursor" | "zed" => AppCategory::Editor,
        "vlc" | "mpc-hc64" | "mpc-hc" | "spotify" | "music" | "tv" | "quicktime player" | "iina" | "netflix"
        | "wmplayer" | "potplayermini64" | "mpv" => AppCategory::Media,
        "slack" | "teams" | "ms-teams" | "discord" | "outlook" | "olk" | "zoom" | "mail" | "messages" | "telegram"
        | "whatsapp" | "signal" => AppCategory::Communication,
        _ => AppCategory::Other,
    }
}

/// FNV-1a 32-bit with a per-process random salt, so app identity can be
/// compared for equality without being recoverable or stable across runs.
pub fn salted_app_hash(salt: u32, name: &str) -> u32 {
    let mut h: u32 = 0x811C_9DC5 ^ salt;
    for b in name.to_ascii_lowercase().bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn categorises_paths() {
        assert_eq!(categorize_app(r"C:\Windows\explorer.exe"), AppCategory::FileManager);
        assert_eq!(categorize_app("/Applications/Safari.app"), AppCategory::Browser);
        assert_eq!(categorize_app("Terminal"), AppCategory::Terminal);
        assert_eq!(categorize_app("SystemSettings.exe"), AppCategory::Settings);
        assert_eq!(categorize_app("whatever"), AppCategory::Other);
    }
}
