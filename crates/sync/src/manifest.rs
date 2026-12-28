//! Remote sync metadata.
//!
//! Every device writes only its own small manifest shard (`manifests/<device-id>.json`). A shard is a complete
//! snapshot of what that device knows. Readers merge shards per document by `(clock, writer)`; a Lamport clock
//! orders changes, and the writer id breaks a tie between two devices that edited while offline. No device ever
//! overwrites another device's shard, so a race cannot silently lose a manifest update.
//!
//! File contents live in separate immutable, content-addressed objects (`objects/<sha256>`). A record only names
//! the SHA-256 and size; downloads are verified against both before they can replace a local file.

use crate::error::{Result, SyncError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MANIFEST_SCHEMA: u32 = 1;
pub const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SHARD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SHARDS: usize = 1024;
pub const MAX_RECORDS: usize = 128;

/// Local files MyXterm syncs. They are deliberately an allowlist: secrets, credential indexes, machine-local UI
/// state, logs, known hosts, certificate pins and backups must never leave this computer.
pub const DOCUMENTS: [&str; 2] = ["sessions.toml", "workspaces.toml"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// SHA-256 of the plaintext document for a live record; `None` for a tombstone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// Remote object name. Plaintext sync uses `None` (the object is named by the plaintext SHA-256); encrypted sync
    /// stores `Some(SHA-256(ciphertext))`, so the remote never learns the plaintext hash from a filename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    #[serde(default)]
    pub size: u64,
    /// Lamport clock: strictly greater than every clock its writer had seen when making the change.
    pub clock: u64,
    pub writer: String,
    /// Unix seconds, for display only. Never used to decide conflicts (clocks can be wrong on devices).
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl Record {
    pub fn live_hash(&self) -> Option<&str> {
        if self.deleted {
            None
        } else {
            self.hash.as_deref()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shard {
    pub schema: u32,
    pub writer: String,
    /// Highest clock assigned by this writer.
    #[serde(default)]
    pub clock: u64,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub records: BTreeMap<String, Record>,
}

impl Shard {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self)
            .map_err(|e| SyncError::Remote(format!("manifest couldn't be encoded: {e}")))
    }

    pub fn parse(bytes: &[u8]) -> Result<Shard> {
        if bytes.len() > MAX_SHARD_BYTES {
            return Err(SyncError::Remote("manifest shard is too large".into()));
        }
        let shard: Shard = serde_json::from_slice(bytes)
            .map_err(|e| SyncError::Remote(format!("manifest shard is not valid JSON: {e}")))?;
        shard.validate()?;
        Ok(shard)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != MANIFEST_SCHEMA {
            return Err(SyncError::Remote(format!(
                "unsupported manifest schema {}",
                self.schema
            )));
        }
        if !valid_device_id(&self.writer) {
            return Err(SyncError::Remote(
                "manifest has an invalid writer id".into(),
            ));
        }
        if self.records.len() > MAX_RECORDS {
            return Err(SyncError::Remote("manifest has too many records".into()));
        }
        for (doc, rec) in &self.records {
            validate_document_name(doc)?;
            validate_record(rec)?;
            if rec.clock > self.clock {
                return Err(SyncError::Remote(
                    "manifest clock is lower than one of its records".into(),
                ));
            }
        }
        Ok(())
    }
}

/// `[a-z0-9._-]`, 1–128 characters, never `.` or `..` or a path.
pub fn validate_document_name(doc: &str) -> Result<()> {
    if doc.is_empty()
        || doc.len() > 128
        || doc == "."
        || doc == ".."
        || !doc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SyncError::Remote(
            "manifest contains an invalid document name".into(),
        ));
    }
    Ok(())
}

pub fn valid_device_id(id: &str) -> bool {
    (16..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate_record(rec: &Record) -> Result<()> {
    if rec.clock == 0 {
        return Err(SyncError::Remote("manifest record has a zero clock".into()));
    }
    if !valid_device_id(&rec.writer) {
        return Err(SyncError::Remote(
            "manifest record has an invalid writer".into(),
        ));
    }
    if rec.size > MAX_OBJECT_BYTES as u64 {
        return Err(SyncError::Remote(
            "manifest record is larger than allowed".into(),
        ));
    }
    match (rec.deleted, rec.hash.as_deref()) {
        (true, None) => {
            if rec.size != 0 || rec.object.is_some() {
                return Err(SyncError::Remote(
                    "deleted record has a size or object".into(),
                ));
            }
        }
        (true, Some(_)) => {
            return Err(SyncError::Remote("deleted record carries a hash".into()));
        }
        (false, Some(h)) if valid_hash(h) => {}
        _ => {
            return Err(SyncError::Remote(
                "manifest record has an invalid hash".into(),
            ));
        }
    }
    if let Some(object) = rec.object.as_deref()
        && !valid_hash(object)
    {
        return Err(SyncError::Remote(
            "manifest record has an invalid object name".into(),
        ));
    }
    Ok(())
}

/// What the union of all shards says, plus any shards that had to be ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Merged {
    pub records: BTreeMap<String, Record>,
    /// Highest clock seen anywhere, including in invalid shards' raw text? Only valid shards contribute.
    pub max_clock: u64,
    /// Human-safe warnings for skipped shards. Contains no secrets.
    pub warnings: Vec<String>,
    pub valid_shards: usize,
}

/// Merges shard bytes. A malformed foreign shard is ignored with a warning instead of blocking every device from
/// syncing the valid shards; the local engine still fails closed on corrupt objects it actually downloads.
pub fn merge_shards(shards: &[Vec<u8>]) -> Merged {
    let mut out = Merged::default();
    for (i, bytes) in shards.iter().take(MAX_SHARDS).enumerate() {
        let Ok(shard) = Shard::parse(bytes) else {
            out.warnings.push(format!(
                "Ignored an unreadable remote manifest shard (#{}).",
                i + 1
            ));
            continue;
        };
        out.valid_shards += 1;
        out.max_clock = out.max_clock.max(shard.clock);
        for (doc, rec) in shard.records {
            out.max_clock = out.max_clock.max(rec.clock);
            match out.records.get(&doc) {
                Some(old)
                    if (old.clock, old.writer.as_str()) >= (rec.clock, rec.writer.as_str()) => {}
                _ => {
                    out.records.insert(doc, rec);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn rec(hash: &str, clock: u64, writer: &str) -> Record {
        Record {
            hash: Some(hash.into()),
            object: None,
            size: 3,
            clock,
            writer: writer.into(),
            updated_at: 100,
            deleted: false,
        }
    }

    fn shard(writer: &str, records: Vec<(&str, Record)>) -> Vec<u8> {
        Shard {
            schema: MANIFEST_SCHEMA,
            writer: writer.into(),
            clock: records.iter().map(|(_, r)| r.clock).max().unwrap_or(0),
            updated_at: 100,
            records: records.into_iter().map(|(d, r)| (d.into(), r)).collect(),
        }
        .to_bytes()
        .unwrap()
    }

    #[test]
    fn merge_is_commutative_and_ties_break_on_writer() {
        let sa = shard(A, vec![("sessions.toml", rec(H1, 5, A))]);
        let sb = shard(B, vec![("sessions.toml", rec(H2, 5, B))]);
        let ab = merge_shards(&[sa.clone(), sb.clone()]);
        let ba = merge_shards(&[sb, sa]);
        assert_eq!(ab.records, ba.records);
        assert_eq!(ab.records["sessions.toml"].hash.as_deref(), Some(H2));
        assert_eq!(ab.max_clock, 5);
    }

    #[test]
    fn a_tombstone_with_a_higher_clock_wins() {
        let sa = shard(A, vec![("sessions.toml", rec(H1, 5, A))]);
        let delete = Record {
            hash: None,
            object: None,
            size: 0,
            clock: 6,
            writer: B.into(),
            updated_at: 101,
            deleted: true,
        };
        let sb = shard(B, vec![("sessions.toml", delete.clone())]);
        let m = merge_shards(&[sa, sb]);
        assert_eq!(m.records["sessions.toml"], delete);
        assert_eq!(m.records["sessions.toml"].live_hash(), None);
    }

    #[test]
    fn corrupt_and_invalid_shards_are_ignored_with_warnings() {
        let good = shard(A, vec![("sessions.toml", rec(H1, 2, A))]);
        let bad = b"not json".to_vec();
        let invalid_hash = shard(B, vec![("sessions.toml", rec("not-a-hash", 9, B))]);
        let m = merge_shards(&[good, bad, invalid_hash]);
        assert_eq!(m.records.len(), 1);
        assert_eq!(m.warnings.len(), 2);
        assert_eq!(m.valid_shards, 1);
    }

    #[test]
    fn invalid_delete_record_is_rejected() {
        let mut r = rec(H1, 1, A);
        r.deleted = true;
        assert!(validate_record(&r).is_err());
        r.hash = None;
        r.size = 0;
        assert!(validate_record(&r).is_ok());
    }
}
