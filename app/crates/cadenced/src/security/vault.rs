//! SQLCipher (AES-256) vault. The 256-bit raw key comes from the OS key store
//! (DPAPI / Keychain) and is passed as a raw hex key, so no KDF/passphrase is
//! involved. Only aggregated feature vectors, embeddings, model parameters,
//! strike state, OTP MACs and the audit log are stored — never key codes.

use cadence_core::ipc::protocol::{AuditEntry, Severity};
use cadence_core::ipc::transport::{generate_static_keypair, StaticKeypair};
use cadence_core::ml::context::TimeSlot;
use cadence_core::ml::trust_engine::PendingSample;
use cadence_core::security::otp::OtpRecord;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("serialisation: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("vault key rejected or database is not a Cadence vault")]
    BadKey,
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    slot INTEGER NOT NULL,
    weekend INTEGER NOT NULL,
    hw INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    keystrokes INTEGER NOT NULL,
    vec BLOB NOT NULL,
    emb BLOB
);
CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts_ms);
CREATE INDEX IF NOT EXISTS samples_hw_ts ON samples(hw, ts_ms);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    severity INTEGER NOT NULL,
    trust REAL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS otp (
    id INTEGER PRIMARY KEY,
    purpose TEXT NOT NULL,
    rec TEXT NOT NULL
);
"#;

#[derive(Debug, Clone)]
pub struct StoredSample {
    pub ts_ms: i64,
    pub slot: TimeSlot,
    pub hw: u64,
    pub keystrokes: u32,
    pub vector: Vec<f32>,
    pub embedding: Option<Vec<f32>>,
}

fn f32s_to_blob(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn blob_to_f32s(b: &[u8]) -> Vec<f32> {
    b.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect()
}

pub struct Vault {
    conn: Connection,
}

impl Vault {
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn, key)
    }

    #[cfg(test)]
    pub fn open_in_memory(key: &[u8; 32]) -> Result<Self> {
        Self::init(Connection::open_in_memory()?, key)
    }

    fn init(conn: Connection, key: &[u8; 32]) -> Result<Self> {
        let hex: Zeroizing<String> = Zeroizing::new(key.iter().map(|b| format!("{b:02x}")).collect());
        let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex.as_str()));
        conn.execute_batch(&pragma)?;
        // Wrong key → "file is not a database" on the first real read.
        if conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)).is_err() {
            return Err(VaultError::BadKey);
        }
        // SQLCipher 4 defaults: AES-256-CBC + HMAC-SHA512 per page, 256k PBKDF2 iters (unused for raw keys).
        conn.execute_batch(
            "PRAGMA cipher_memory_security = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA cache_size = -1024;
             PRAGMA temp_store = MEMORY;
             PRAGMA secure_delete = ON;",
        )?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn cipher_version(&self) -> Option<String> {
        self.conn.query_row("PRAGMA cipher_version", [], |r| r.get(0)).ok()
    }

    // ---------------- meta ----------------

    pub fn put_blob(&self, k: &str, v: &[u8]) -> Result<()> {
        self.conn.execute("INSERT INTO meta(k, v) VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v", params![k, v])?;
        Ok(())
    }

    pub fn get_blob(&self, k: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.conn.query_row("SELECT v FROM meta WHERE k = ?1", params![k], |r| r.get(0)).optional()?)
    }

    pub fn put_meta<T: Serialize>(&self, k: &str, v: &T) -> Result<()> {
        self.put_blob(k, &serde_json::to_vec(v)?)
    }

    pub fn get_meta<T: DeserializeOwned>(&self, k: &str) -> Result<Option<T>> {
        match self.get_blob(k)? {
            Some(b) => Ok(Some(serde_json::from_slice(&b)?)),
            None => Ok(None),
        }
    }

    /// 32-byte secret stored in the vault, created on first use.
    pub fn secret32(&self, k: &str) -> Result<Zeroizing<[u8; 32]>> {
        if let Some(b) = self.get_blob(k)? {
            if b.len() == 32 {
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(&b);
                return Ok(out);
            }
        }
        let mut out = Zeroizing::new([0u8; 32]);
        getrandom::fill(out.as_mut()).map_err(|e| VaultError::Other(e.to_string()))?;
        self.put_blob(k, out.as_ref())?;
        Ok(out)
    }

    /// Noise static keypair of the service, created on first use.
    pub fn noise_keypair(&self) -> Result<StaticKeypair> {
        if let (Some(private), Some(public)) = (self.get_blob("noise_private")?, self.get_blob("noise_public")?) {
            return Ok(StaticKeypair { private: Zeroizing::new(private), public });
        }
        let kp = generate_static_keypair().map_err(|e| VaultError::Other(e.to_string()))?;
        self.put_blob("noise_private", &kp.private)?;
        self.put_blob("noise_public", &kp.public)?;
        Ok(kp)
    }

    // ---------------- samples ----------------

    pub fn insert_sample(&self, s: &PendingSample) -> Result<()> {
        self.conn.execute(
            "INSERT INTO samples(ts_ms, slot, weekend, hw, mode, keystrokes, vec, emb) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                s.ts_ms,
                s.slot.slot as i64,
                s.slot.weekend as i64,
                s.hw as i64,
                s.mode as i64,
                s.features.keystrokes as i64,
                f32s_to_blob(&s.features.vector),
                s.embedding.as_ref().map(|e| f32s_to_blob(e)),
            ],
        )?;
        Ok(())
    }

    /// Most recent samples since `since_ms` (optionally for one hardware profile), newest first.
    pub fn samples_since(&self, since_ms: i64, hw: Option<u64>, limit: usize) -> Result<Vec<StoredSample>> {
        let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<StoredSample> {
            let vec: Vec<u8> = r.get(5)?;
            let emb: Option<Vec<u8>> = r.get(6)?;
            Ok(StoredSample {
                ts_ms: r.get(0)?,
                slot: TimeSlot { slot: r.get::<_, i64>(1)? as u8, weekend: r.get::<_, i64>(2)? != 0 },
                hw: r.get::<_, i64>(3)? as u64,
                keystrokes: r.get::<_, i64>(4)? as u32,
                vector: blob_to_f32s(&vec),
                embedding: emb.map(|e| blob_to_f32s(&e)),
            })
        };
        let rows = match hw {
            Some(h) => {
                let mut st = self.conn.prepare_cached(
                    "SELECT ts_ms, slot, weekend, hw, keystrokes, vec, emb FROM samples WHERE ts_ms >= ?1 AND hw = ?2 ORDER BY ts_ms DESC LIMIT ?3",
                )?;
                let it = st.query_map(params![since_ms, h as i64, limit as i64], map)?;
                it.collect::<rusqlite::Result<Vec<_>>>()?
            }
            None => {
                let mut st = self.conn.prepare_cached(
                    "SELECT ts_ms, slot, weekend, hw, keystrokes, vec, emb FROM samples WHERE ts_ms >= ?1 ORDER BY ts_ms DESC LIMIT ?2",
                )?;
                let it = st.query_map(params![since_ms, limit as i64], map)?;
                it.collect::<rusqlite::Result<Vec<_>>>()?
            }
        };
        Ok(rows)
    }

    pub fn hardware_profiles_with_samples(&self, since_ms: i64) -> Result<Vec<(u64, usize)>> {
        let mut st = self.conn.prepare_cached("SELECT hw, count(*) FROM samples WHERE ts_ms >= ?1 GROUP BY hw")?;
        let it = st.query_map(params![since_ms], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as usize)))?;
        Ok(it.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Drop stored embeddings (after the embedding model changed).
    pub fn clear_embeddings(&self) -> Result<usize> {
        self.conn.execute("DELETE FROM meta WHERE k = 'centroids'", [])?;
        Ok(self.conn.execute("UPDATE samples SET emb = NULL WHERE emb IS NOT NULL", [])?)
    }

    /// Enforce the rolling retention window.
    pub fn prune_samples(&self, before_ms: i64) -> Result<usize> {
        Ok(self.conn.execute("DELETE FROM samples WHERE ts_ms < ?1", params![before_ms])?)
    }

    // ---------------- audit ----------------

    pub fn audit(&self, ts_ms: i64, kind: &str, severity: Severity, trust: Option<f32>, detail: &str) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO audit(ts_ms, kind, severity, trust, detail) VALUES(?1,?2,?3,?4,?5)",
            params![ts_ms, kind, severity as i64, trust.map(|t| t as f64), detail],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn audit_page(&self, limit: u32, before_id: Option<i64>) -> Result<Vec<AuditEntry>> {
        let mut st = self.conn.prepare_cached(
            "SELECT id, ts_ms, kind, severity, trust, detail FROM audit WHERE id < ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let it = st.query_map(params![before_id.unwrap_or(i64::MAX), limit.min(500) as i64], |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                ts_ms: r.get(1)?,
                kind: r.get(2)?,
                severity: match r.get::<_, i64>(3)? {
                    2 => Severity::Critical,
                    1 => Severity::Warning,
                    _ => Severity::Info,
                },
                trust: r.get::<_, Option<f64>>(4)?.map(|t| t as f32),
                detail: r.get(5)?,
            })
        })?;
        Ok(it.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---------------- OTP ----------------

    pub fn store_otp(&self, rec: &OtpRecord) -> Result<i64> {
        self.conn.execute("DELETE FROM otp WHERE purpose = ?1", params![rec.purpose])?;
        self.conn.execute("INSERT INTO otp(purpose, rec) VALUES(?1, ?2)", params![rec.purpose, serde_json::to_string(rec)?])?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn latest_otp(&self, purpose: &str) -> Result<Option<(i64, OtpRecord)>> {
        let row: Option<(i64, String)> = self
            .conn
            .query_row("SELECT id, rec FROM otp WHERE purpose = ?1 ORDER BY id DESC LIMIT 1", params![purpose], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        match row {
            Some((id, s)) => Ok(Some((id, serde_json::from_str(&s)?))),
            None => Ok(None),
        }
    }

    pub fn update_otp(&self, id: i64, rec: &OtpRecord) -> Result<()> {
        self.conn.execute("UPDATE otp SET rec = ?1 WHERE id = ?2", params![serde_json::to_string(rec)?, id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_core::ml::context::InteractionMode;
    use cadence_core::ml::features::{WindowFeatures, FEATURE_DIM};
    use cadence_core::security::otp;

    fn sample(ts: i64) -> PendingSample {
        PendingSample {
            ts_ms: ts,
            features: WindowFeatures {
                start_us: 0,
                end_us: 5_000_000,
                vector: (0..FEATURE_DIM).map(|i| i as f32 * 0.5).collect(),
                keystrokes: 30,
                mouse_events: 10,
                clicks: 1,
                scrolls: 0,
                space_nav_frac: 0.1,
                fullscreen_frac: 0.0,
                switches_per_min: 0.0,
                bot: None,
            },
            slot: TimeSlot { slot: 3, weekend: false },
            hw: u64::MAX - 5,
            mode: InteractionMode::WorkActive,
            embedding: Some(vec![0.25; 16]),
        }
    }

    #[test]
    fn encrypted_roundtrip_and_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let key = [42u8; 32];
        {
            let v = Vault::open(&path, &key).unwrap();
            assert!(v.cipher_version().is_some(), "SQLCipher not linked");
            v.insert_sample(&sample(1000)).unwrap();
            v.put_meta("x", &vec![1, 2, 3]).unwrap();
            v.audit(5, "lock", Severity::Critical, Some(12.0), "test").unwrap();
        }
        // File must not contain the SQLite plaintext header.
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.starts_with(b"SQLite format 3"));

        let v = Vault::open(&path, &key).unwrap();
        let s = v.samples_since(0, None, 10).unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].hw, u64::MAX - 5);
        assert_eq!(s[0].vector[3], 1.5);
        assert_eq!(s[0].embedding.as_ref().unwrap().len(), 16);
        assert_eq!(v.get_meta::<Vec<i32>>("x").unwrap(), Some(vec![1, 2, 3]));
        let a = v.audit_page(10, None).unwrap();
        assert_eq!(a[0].severity, Severity::Critical);
        drop(v);

        assert!(matches!(Vault::open(&path, &[7u8; 32]), Err(VaultError::BadKey)));
    }

    #[test]
    fn otp_and_secrets_persist() {
        let v = Vault::open_in_memory(&[1u8; 32]).unwrap();
        let pepper = v.secret32("otp_pepper").unwrap();
        assert_eq!(*pepper, *v.secret32("otp_pepper").unwrap());
        let (code, rec) = otp::issue(&pepper, "strike", 0);
        let id = v.store_otp(&rec).unwrap();
        let (id2, mut back) = v.latest_otp("strike").unwrap().unwrap();
        assert_eq!(id, id2);
        assert_eq!(otp::verify(&pepper, &mut back, &code, 1), otp::OtpCheck::Valid);
        v.update_otp(id, &back).unwrap();
        assert!(v.latest_otp("strike").unwrap().unwrap().1.consumed);
        let kp1 = v.noise_keypair().unwrap();
        let kp2 = v.noise_keypair().unwrap();
        assert_eq!(kp1.public, kp2.public);
        assert_eq!(v.prune_samples(i64::MAX).unwrap(), 0);
    }
}
