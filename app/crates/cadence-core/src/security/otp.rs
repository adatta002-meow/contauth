//! One-time codes for out-of-band owner confirmation.
//!
//! A 6-digit code has only 10^6 possibilities, so a bare SHA-256 digest would
//! be reversed by brute force in milliseconds if the vault leaked. We store
//! HMAC-SHA-256(pepper, purpose ‖ nonce ‖ code) with a 256-bit pepper that
//! lives inside the encrypted vault, compare in constant time, expire after
//! 10 minutes and allow at most 5 attempts.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const OTP_TTL_MS: i64 = 10 * 60_000;
pub const OTP_MAX_ATTEMPTS: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpRecord {
    pub purpose: String,
    pub nonce: [u8; 16],
    pub mac: [u8; 32],
    pub created_ms: i64,
    pub expires_ms: i64,
    pub attempts: u32,
    pub consumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtpCheck {
    Valid,
    Invalid { attempts_left: u32 },
    Expired,
    Exhausted,
    Consumed,
}

fn mac(pepper: &[u8; 32], purpose: &str, nonce: &[u8; 16], code: &str) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(pepper).expect("hmac accepts any key length");
    m.update(purpose.as_bytes());
    m.update(&[0]);
    m.update(nonce);
    m.update(code.as_bytes());
    m.finalize().into_bytes().into()
}

/// Uniform 6-digit code via rejection sampling (no modulo bias).
fn random_code() -> Zeroizing<String> {
    loop {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("OS RNG unavailable");
        let v = u32::from_le_bytes(b);
        // 4_294_000_000 is the largest multiple of 1_000_000 below 2^32.
        if v < 4_294_000_000 {
            return Zeroizing::new(format!("{:06}", v % 1_000_000));
        }
    }
}

/// Create a new OTP. Returns the plaintext code (to send out-of-band) and the record to persist.
pub fn issue(pepper: &[u8; 32], purpose: &str, now_ms: i64) -> (Zeroizing<String>, OtpRecord) {
    let code = random_code();
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).expect("OS RNG unavailable");
    let rec = OtpRecord {
        purpose: purpose.to_string(),
        nonce,
        mac: mac(pepper, purpose, &nonce, &code),
        created_ms: now_ms,
        expires_ms: now_ms + OTP_TTL_MS,
        attempts: 0,
        consumed: false,
    };
    (code, rec)
}

/// Verify a user-entered code, updating attempt counters in `rec`.
pub fn verify(pepper: &[u8; 32], rec: &mut OtpRecord, input: &str, now_ms: i64) -> OtpCheck {
    if rec.consumed {
        return OtpCheck::Consumed;
    }
    if now_ms > rec.expires_ms {
        return OtpCheck::Expired;
    }
    if rec.attempts >= OTP_MAX_ATTEMPTS {
        return OtpCheck::Exhausted;
    }
    rec.attempts += 1;
    let cleaned: String = input.chars().filter(|c| c.is_ascii_digit()).collect();
    let candidate = mac(pepper, &rec.purpose, &rec.nonce, &cleaned);
    if cleaned.len() == 6 && bool::from(candidate.ct_eq(&rec.mac)) {
        rec.consumed = true;
        OtpCheck::Valid
    } else if rec.attempts >= OTP_MAX_ATTEMPTS {
        OtpCheck::Exhausted
    } else {
        OtpCheck::Invalid { attempts_left: OTP_MAX_ATTEMPTS - rec.attempts }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_verify_and_limits() {
        let pepper = [7u8; 32];
        let (code, mut rec) = issue(&pepper, "strike", 0);
        assert_eq!(code.len(), 6);
        let wrong = if code.as_str() == "000000" { "111111" } else { "000000" };
        assert_eq!(verify(&pepper, &mut rec, wrong, 1), OtpCheck::Invalid { attempts_left: 4 });
        assert_eq!(verify(&pepper, &mut rec, &format!("{} {}", &code[..3], &code[3..]), 2), OtpCheck::Valid);
        assert_eq!(verify(&pepper, &mut rec, &code, 3), OtpCheck::Consumed);

        let (code, mut rec) = issue(&pepper, "strike", 0);
        assert_eq!(verify(&pepper, &mut rec, &code, OTP_TTL_MS + 1), OtpCheck::Expired);

        let (code, mut rec) = issue(&pepper, "strike", 0);
        for _ in 0..5 {
            verify(&pepper, &mut rec, "12345x", 1);
        }
        assert_eq!(verify(&pepper, &mut rec, &code, 2), OtpCheck::Exhausted);
    }

    #[test]
    fn different_pepper_rejects() {
        let (code, mut rec) = issue(&[1u8; 32], "p", 0);
        assert!(matches!(verify(&[2u8; 32], &mut rec, &code, 1), OtpCheck::Invalid { .. }));
    }
}
