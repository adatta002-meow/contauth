//! cadence-core — the platform-independent heart of Cadence Guard.
//!
//! Nothing in this crate touches the OS: it is fed privacy-preserving
//! [`event::InputEvent`]s and produces trust decisions, so all of it is unit
//! tested on any host.

pub mod event;
pub mod ipc;
pub mod ml;
pub mod ring;
pub mod security;
pub mod zones;

pub use event::{AppCategory, InputEvent};
pub use zones::{KeyClass, ModKind, ModMask, Zone};

/// Milliseconds since the Unix epoch (wall clock, used for persisted timestamps).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
