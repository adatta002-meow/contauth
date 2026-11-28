//! 3-strike escalating containment protocol (pure state machine).
//!
//! The daemon persists [`StrikeState`] in the SQLCipher vault after every
//! mutation, so cooldowns survive reboots, and calls [`StrikeEngine::enforce`]
//! once per second from its watchdog.
//!
//! | Strike (within 60 min) | Hard cooldown | Unlock requirements after cooldown |
//! |---|---|---|
//! | 1 | 2 min (owner OTP cancels it) | none |
//! | 2 | 5 min | OS password + OTP |
//! | 3 | 15 min | OS password + recovery OTP; critical alert |
//!
//! **Safety bounds (v0.3).** A one-time code is only ever required when it can
//! actually be delivered (alert e-mail configured and tested). A lockdown re-locks
//! the session at most [`MAX_RELOCKS_PER_LOCKDOWN`] times; after that it ends, so the
//! owner can never be trapped in a lock loop (repeated sign-ins can trip Windows'
//! BitLocker failed-logon threshold).

use serde::{Deserialize, Serialize};

pub const STRIKE_WINDOW_MS: i64 = 60 * 60_000;
pub const OTP_GRACE_MS: i64 = 90_000;
/// While a strike-1 cooldown runs, the owner gets this long after an OS unlock
/// to enter the emailed OTP before the watchdog re-locks.
pub const STRIKE1_OTP_GRACE_MS: i64 = 25_000;
/// Hard ceiling on watchdog re-locks within one lockdown.
pub const MAX_RELOCKS_PER_LOCKDOWN: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lockdown {
    pub level: u8,
    pub started_ms: i64,
    pub until_ms: i64,
    pub requires_otp: bool,
    pub otp_verified: bool,
    /// Deadline for OTP entry during the current unlocked period.
    pub otp_deadline_ms: Option<i64>,
    /// Whether an OTP can reach the owner (alert e-mail configured).
    #[serde(default)]
    pub otp_deliverable: bool,
    /// Watchdog re-locks performed during this lockdown.
    #[serde(default)]
    pub relocks: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrikeState {
    pub strikes: Vec<i64>,
    pub lockdown: Option<Lockdown>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrikeOutcome {
    pub level: u8,
    pub cooldown_ms: i64,
    pub requires_otp: bool,
    pub critical: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Enforcement {
    /// Nothing to do.
    Allow,
    /// Session is unlocked but must be locked now.
    Relock { reason: String },
    /// Session is unlocked; show the OTP prompt, re-lock at `deadline_ms`.
    RequireOtp { deadline_ms: i64 },
}

#[derive(Debug, Clone, Default)]
pub struct StrikeEngine {
    pub state: StrikeState,
}

impl StrikeEngine {
    pub fn new(state: StrikeState) -> Self {
        Self { state }
    }

    fn prune(&mut self, now_ms: i64) {
        self.state.strikes.retain(|&t| now_ms - t < STRIKE_WINDOW_MS);
    }

    pub fn active_strikes(&self, now_ms: i64) -> usize {
        self.state.strikes.iter().filter(|&&t| now_ms - t < STRIKE_WINDOW_MS).count()
    }

    pub fn in_lockdown(&self, now_ms: i64) -> bool {
        match &self.state.lockdown {
            Some(l) => now_ms < l.until_ms || (l.requires_otp && !l.otp_verified),
            None => false,
        }
    }

    /// Register a confirmed impostor event. `otp_deliverable` = alert e-mail is configured.
    pub fn record_impostor(&mut self, now_ms: i64, otp_deliverable: bool) -> StrikeOutcome {
        self.prune(now_ms);
        self.state.strikes.push(now_ms);
        let level = self.state.strikes.len().min(3) as u8;
        let (cooldown_ms, wants_otp) = match level {
            1 => (2 * 60_000, false),
            2 => (5 * 60_000, true),
            _ => (15 * 60_000, true),
        };
        // Never demand a code the owner has no way of receiving.
        let requires_otp = wants_otp && otp_deliverable;
        // Never shorten an existing, stricter lockdown.
        let until = now_ms + cooldown_ms;
        let keep_existing = self.state.lockdown.as_ref().map(|l| l.level > level && l.until_ms > until).unwrap_or(false);
        if !keep_existing {
            self.state.lockdown = Some(Lockdown {
                level,
                started_ms: now_ms,
                until_ms: until,
                requires_otp,
                otp_verified: false,
                otp_deadline_ms: None,
                otp_deliverable,
                relocks: 0,
            });
        }
        StrikeOutcome { level, cooldown_ms, requires_otp, critical: level >= 3 }
    }

    /// Owner verified the OTP (from the email / notification).
    /// Strike 1: clears the lockdown immediately. Strikes 2–3: satisfies the OTP
    /// requirement, but the hard cooldown still runs to completion.
    pub fn otp_verified(&mut self, now_ms: i64) {
        if let Some(l) = self.state.lockdown.as_mut() {
            if l.level <= 1 {
                self.state.lockdown = None;
            } else {
                l.otp_verified = true;
                l.otp_deadline_ms = None;
                if now_ms >= l.until_ms {
                    self.state.lockdown = None;
                }
            }
        }
    }

    /// Watchdog step. `session_locked` is the live OS state.
    pub fn enforce(&mut self, now_ms: i64, session_locked: bool) -> Enforcement {
        let e = self.enforce_inner(now_ms, session_locked);
        if let Enforcement::Relock { .. } = e {
            if let Some(l) = self.state.lockdown.as_mut() {
                if l.relocks >= MAX_RELOCKS_PER_LOCKDOWN {
                    // Safety valve: stop re-locking; the OS password has been entered repeatedly.
                    self.state.lockdown = None;
                    return Enforcement::Allow;
                }
                l.relocks += 1;
            }
        }
        e
    }

    fn enforce_inner(&mut self, now_ms: i64, session_locked: bool) -> Enforcement {
        let Some(l) = self.state.lockdown.as_mut() else { return Enforcement::Allow };

        if now_ms < l.until_ms {
            if session_locked {
                l.otp_deadline_ms = None;
                return Enforcement::Allow;
            }
            if l.level == 1 && l.otp_deliverable {
                // Soft cooldown: owner may cancel it with the OTP within a short grace.
                let deadline = *l.otp_deadline_ms.get_or_insert(now_ms + STRIKE1_OTP_GRACE_MS);
                if now_ms < deadline {
                    return Enforcement::RequireOtp { deadline_ms: deadline };
                }
                l.otp_deadline_ms = None;
                return Enforcement::Relock { reason: "Strike 1 cooldown active".into() };
            }
            return Enforcement::Relock { reason: format!("Strike {} cooldown active", l.level) };
        }

        // Cooldown finished.
        if !l.requires_otp || l.otp_verified {
            self.state.lockdown = None;
            return Enforcement::Allow;
        }
        if session_locked {
            l.otp_deadline_ms = None;
            return Enforcement::Allow;
        }
        let deadline = *l.otp_deadline_ms.get_or_insert(now_ms + OTP_GRACE_MS);
        if now_ms < deadline {
            Enforcement::RequireOtp { deadline_ms: deadline }
        } else {
            l.otp_deadline_ms = None;
            Enforcement::Relock { reason: format!("Strike {} recovery OTP not entered", l.level) }
        }
    }

    /// Remaining hard-cooldown time.
    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        self.state.lockdown.as_ref().map(|l| (l.until_ms - now_ms).max(0)).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: i64 = 60_000;

    #[test]
    fn escalation_ladder() {
        let mut e = StrikeEngine::default();
        let o1 = e.record_impostor(0, true);
        assert_eq!((o1.level, o1.cooldown_ms, o1.requires_otp), (1, 2 * MIN, false));
        let o2 = e.record_impostor(10 * MIN, true);
        assert_eq!((o2.level, o2.cooldown_ms, o2.requires_otp), (2, 5 * MIN, true));
        let o3 = e.record_impostor(20 * MIN, true);
        assert!(o3.critical);
        assert_eq!(o3.cooldown_ms, 15 * MIN);
    }

    #[test]
    fn strikes_expire_after_an_hour() {
        let mut e = StrikeEngine::default();
        e.record_impostor(0, true);
        e.record_impostor(30 * MIN, true);
        let o = e.record_impostor(95 * MIN, true);
        assert_eq!(o.level, 1, "strikes older than 60 min must not count");
    }

    #[test]
    fn hard_cooldown_relocks_every_unlock() {
        let mut e = StrikeEngine::default();
        e.record_impostor(0, true);
        e.record_impostor(MIN, true);
        e.record_impostor(2 * MIN, true); // strike 3: 15-min lockdown until 17 min
        assert_eq!(e.enforce(3 * MIN, true), Enforcement::Allow);
        assert!(matches!(e.enforce(3 * MIN + 1000, false), Enforcement::Relock { .. }));
        // OTP during hard cooldown does not shorten it.
        e.otp_verified(4 * MIN);
        assert!(matches!(e.enforce(10 * MIN, false), Enforcement::Relock { .. }));
        // After expiry with OTP verified: free.
        assert_eq!(e.enforce(17 * MIN + 1, false), Enforcement::Allow);
        assert!(!e.in_lockdown(17 * MIN + 2));
    }

    #[test]
    fn recovery_otp_required_after_cooldown() {
        let mut e = StrikeEngine::default();
        e.record_impostor(0, true);
        e.record_impostor(MIN, true); // strike 2: until 6 min, OTP required
        let t = 7 * MIN;
        match e.enforce(t, false) {
            Enforcement::RequireOtp { deadline_ms } => assert_eq!(deadline_ms, t + OTP_GRACE_MS),
            other => panic!("{other:?}"),
        }
        assert!(matches!(e.enforce(t + OTP_GRACE_MS + 1, false), Enforcement::Relock { .. }));
        // After the relock the user unlocks again and gets a fresh window.
        assert_eq!(e.enforce(t + OTP_GRACE_MS + 2000, true), Enforcement::Allow);
        assert!(matches!(e.enforce(t + OTP_GRACE_MS + 5000, false), Enforcement::RequireOtp { .. }));
        e.otp_verified(t + OTP_GRACE_MS + 6000);
        assert_eq!(e.enforce(t + OTP_GRACE_MS + 7000, false), Enforcement::Allow);
    }

    #[test]
    fn strike_one_cancelled_by_owner_otp() {
        let mut e = StrikeEngine::default();
        e.record_impostor(0, true);
        assert!(matches!(e.enforce(10_000, false), Enforcement::RequireOtp { .. }));
        assert!(matches!(e.enforce(10_000 + STRIKE1_OTP_GRACE_MS + 1, false), Enforcement::Relock { .. }));
        e.otp_verified(40_000);
        assert_eq!(e.enforce(41_000, false), Enforcement::Allow);
    }

    #[test]
    fn no_otp_demanded_without_email_and_relocks_are_bounded() {
        let mut e = StrikeEngine::default();
        e.record_impostor(0, false);
        e.record_impostor(MIN, false);
        let o = e.record_impostor(2 * MIN, false);
        assert!(!o.requires_otp, "a code that cannot be delivered must never be required");
        let mut relocks = 0;
        for i in 0..10 {
            if let Enforcement::Relock { .. } = e.enforce(3 * MIN + i * 1000, false) {
                relocks += 1;
            }
        }
        assert_eq!(relocks, MAX_RELOCKS_PER_LOCKDOWN as usize);
        assert!(e.state.lockdown.is_none(), "lockdown must end after the re-lock ceiling");
        // Strike 1 without e-mail never shows an OTP prompt.
        let mut e = StrikeEngine::default();
        e.record_impostor(0, false);
        assert!(matches!(e.enforce(1000, false), Enforcement::Relock { .. }));
    }

    #[test]
    fn old_persisted_state_still_loads() {
        let json = r#"{"strikes":[1],"lockdown":{"level":1,"started_ms":1,"until_ms":2,"requires_otp":false,"otp_verified":false,"otp_deadline_ms":null}}"#;
        let s: StrikeState = serde_json::from_str(json).unwrap();
        assert_eq!(s.lockdown.unwrap().relocks, 0);
    }

    #[test]
    fn state_roundtrips() {
        let mut e = StrikeEngine::default();
        e.record_impostor(123, true);
        let s = serde_json::to_string(&e.state).unwrap();
        let back: StrikeState = serde_json::from_str(&s).unwrap();
        assert_eq!(back, e.state);
    }
}
