//! Out-of-band owner alerts over SMTP (user-supplied relay, e.g. an app
//! password for their own mail provider). This is the only outbound network
//! traffic Cadence Guard ever produces and it carries no behavioural data —
//! just the event, the strike level and a one-time code.

use cadence_core::ipc::protocol::AlertConfig;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

#[derive(Debug, Clone)]
pub struct Alert {
    pub subject: String,
    pub body: String,
}

pub fn hostname() -> String {
    hostname_impl().unwrap_or_else(|| "this computer".into())
}

#[cfg(windows)]
fn hostname_impl() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

#[cfg(unix)]
fn hostname_impl() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: buffer valid for its length; gethostname NUL-terminates on success.
    let rc = unsafe { libc_gethostname(buf.as_mut_ptr() as *mut std::ffi::c_char, buf.len()) };
    if rc != 0 {
        return None;
    }
    let n = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

#[cfg(unix)]
extern "C" {
    #[link_name = "gethostname"]
    fn libc_gethostname(name: *mut std::ffi::c_char, len: usize) -> i32;
}

pub fn impostor_alert(level: u8, cooldown_min: i64, reason: &str, trust: Option<f32>, otp: &str, when: &str) -> Alert {
    let host = hostname();
    let critical = level >= 3;
    let subject = if critical {
        format!("CRITICAL: repeated intrusion attempts on {host} (strike 3)")
    } else {
        format!("Cadence Guard locked {host} (strike {level})")
    };
    let trust_line = trust.map(|t| format!("Trust score at lock: {t:.0}/100\n")).unwrap_or_default();
    let what_next = match level {
        1 => "If this was you: unlock with your OS password and enter the code in the Cadence Guard prompt within 25 seconds to cancel the 2-minute cooldown.",
        2 => "If this was you: wait for the 5-minute cooldown, unlock with your OS password, then enter the code in the Cadence Guard prompt.",
        _ => "If this was you: unlock with your OS password after the cooldown and enter this recovery code.",
    };
    let body = format!(
        "Cadence Guard detected someone other than you using {host} and locked it.\n\n\
         Time: {when}\nReason: {reason}\n{trust_line}Strike: {level} of 3 (within 60 minutes)\nHard cooldown: {cooldown_min} min\n\n\
         [Yes, that was me]  →  one-time code: {otp}  (valid 10 minutes, 5 attempts)\n{what_next}\n\n\
         [No, keep it locked]  →  do nothing. The device stays locked and every further attempt escalates.\n\
         Consider changing your OS password if you did not leave the computer unlocked.\n\n\
         — Cadence Guard (this alert contains no behavioural data)\n"
    );
    Alert { subject, body }
}

pub fn send(cfg: &AlertConfig, password: &str, alert: &Alert) -> Result<(), String> {
    let email = Message::builder()
        .from(cfg.from.parse().map_err(|e| format!("bad From address: {e}"))?)
        .to(cfg.to.parse().map_err(|e| format!("bad To address: {e}"))?)
        .subject(&alert.subject)
        .header(ContentType::TEXT_PLAIN)
        .body(alert.body.clone())
        .map_err(|e| format!("building message: {e}"))?;
    let builder = if cfg.starttls {
        SmtpTransport::starttls_relay(&cfg.smtp_host)
    } else {
        SmtpTransport::relay(&cfg.smtp_host)
    }
    .map_err(|e| format!("SMTP relay {}: {e}", cfg.smtp_host))?;
    let mailer = builder
        .port(cfg.smtp_port)
        .credentials(Credentials::new(cfg.username.clone(), password.to_string()))
        .timeout(Some(std::time::Duration::from_secs(20)))
        .build();
    mailer.send(&email).map(|_| ()).map_err(|e| format!("SMTP send: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn alert_text_contains_code_and_level() {
        let a = impostor_alert(3, 15, "Impostor confirmed", Some(12.0), "123456", "2026-11-23 14:00");
        assert!(a.subject.contains("CRITICAL"));
        assert!(a.body.contains("123456"));
        assert!(a.body.contains("Strike: 3 of 3"));
    }
}
