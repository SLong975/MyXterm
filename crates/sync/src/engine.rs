//! Three-way sync engine.
//!
//! For every synced document the engine compares what this device last synced (the baseline in its private state),
//! the current local file and the merged remote record:
//! - only local changed → upload content, then publish a new record in this device's shard;
//! - only remote changed → download, verify SHA-256 and size, write atomically;
//! - both changed to the same bytes → converge without a transfer;
//! - both changed differently → keep local as the canonical version and save the remote version as a conflict copy
//!   (except a local deletion racing with a remote edit, where the edited remote file is restored rather than
//!   deleting work);
//! - one side deleted → propagate the deletion, keeping the other side's bytes in a conflict copy when they existed
//!   only locally.
//!
//! Every before-image that would otherwise be lost is saved under `<config>/sync/conflicts/`. Backups there are
//! never uploaded. Remote objects are content-addressed and verified; a bad object fails the sync without touching
//! local files.

use crate::config::{SyncConfig, SyncProvider, WEBDAV_PASSWORD_ID, WebDavConfig};
use crate::crypto::{SyncKey, VaultMeta, key_for_vault};
use crate::error::{Result, SyncError};
use crate::manifest::{DOCUMENTS, MANIFEST_SCHEMA, MAX_OBJECT_BYTES, Record, Shard, merge_shards};
use crate::provider::{BaiduRemote, Remote, WebDavRemote};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    /// First sync with an existing remote: the remote version is canonical; local bytes were backed up.
    RemoteKeptLocalBackedUp,
    /// Both sides changed differently: local is canonical; the remote version was backed up locally.
    LocalKeptRemoteBackedUp,
    /// This computer's previously uploaded version lost a concurrent merge; the winning remote version replaced it
    /// and the superseded local bytes were backed up first.
    LocalUpdateSupersededByRemote,
    /// Local deleted a file that another device edited: the remote edit was restored.
    LocalDeletedRemoteKept,
    /// Local edited a file that another device deleted: the local version is kept and uploaded again.
    LocalRestoredAfterRemoteDelete,
    /// Another device deleted an unchanged local file: the local bytes were backed up before removal.
    RemoteDeletionBackedUp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflict {
    pub document: String,
    pub kind: ConflictKind,
    /// Conflict copy on this computer (never uploaded), when one was written.
    pub backup: Option<String>,
}

/// What one sync did. Serialized into local state for the status line on next start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncReport {
    pub uploaded: Vec<String>,
    pub downloaded: Vec<String>,
    pub deleted_remotely: Vec<String>,
    pub deleted_locally: Vec<String>,
    pub conflicts: Vec<SyncConflict>,
    pub warnings: Vec<String>,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
}

impl SyncReport {
    pub fn changed(&self) -> bool {
        !self.uploaded.is_empty()
            || !self.downloaded.is_empty()
            || !self.deleted_remotely.is_empty()
            || !self.deleted_locally.is_empty()
            || !self.conflicts.is_empty()
    }
}

/// A snapshot of local sync state for the settings UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncStatus {
    pub last_sync_at: Option<u64>,
    pub last_report: Option<SyncReport>,
    pub has_baseline: bool,
}

fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync").join("state.json")
}

fn conflicts_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("sync").join("conflicts")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalState {
    version: u32,
    device_id: String,
    /// Provider + destination this baseline belongs to. Changing it starts with an empty baseline so old records
    /// from another server are never assumed to be present in the new one.
    #[serde(default)]
    scope: String,
    #[serde(default)]
    base: BTreeMap<String, Record>,
    #[serde(default)]
    last_sync_at: Option<u64>,
    #[serde(default)]
    last_report: Option<SyncReport>,
}

impl LocalState {
    fn fresh(device_id: String) -> LocalState {
        LocalState {
            version: STATE_VERSION,
            device_id,
            scope: String::new(),
            base: BTreeMap::new(),
            last_sync_at: None,
            last_report: None,
        }
    }
}

fn load_state(data_dir: &Path) -> Result<LocalState> {
    let path = state_path(data_dir);
    match myxterm_paths::store::read(&path)
        .map_err(|e| SyncError::Local(format!("{}: {e}", path.display())))?
    {
        Some(bytes) => {
            let state: LocalState = serde_json::from_slice(&bytes).map_err(|_| {
                SyncError::Local(
                    "the sync state file is damaged; it was left untouched. Remove sync/state.json to rebuild the baseline."
                        .into(),
                )
            })?;
            if state.version != STATE_VERSION || !crate::manifest::valid_device_id(&state.device_id)
            {
                return Err(SyncError::Local(
                    "the sync state uses an unsupported version or invalid device id".into(),
                ));
            }
            Ok(state)
        }
        None => Ok(LocalState::fresh(random_device_id()?)),
    }
}

fn save_state(data_dir: &Path, state: &LocalState) -> Result<()> {
    let dir = data_dir.join("sync");
    myxterm_paths::store::ensure_private_dir(&dir)
        .map_err(|e| SyncError::Local(format!("{}: {e}", dir.display())))?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| SyncError::Local(format!("sync state couldn't be encoded: {e}")))?;
    myxterm_paths::store::write_atomic(&state_path(data_dir), &bytes, true)
        .map_err(|e| SyncError::Local(format!("sync state: {e}")))
}

/// The last sync time and report from this computer's private sync state. Never touches the network.
pub fn last_status(data_dir: &Path) -> Option<SyncStatus> {
    let state = load_state(data_dir).ok()?;
    Some(SyncStatus {
        last_sync_at: state.last_sync_at,
        last_report: state.last_report,
        has_baseline: !state.base.is_empty(),
    })
}

fn random_device_id() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|_| SyncError::Local("couldn't generate a device id for sync".into()))?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone)]
struct LocalDoc {
    bytes: Vec<u8>,
    hash: String,
    size: u64,
}

/// Reads a synced document, refusing symlinks and anything larger than the object cap. The bytes are also kept for
/// upload/backup; session files are small (a 10,000-host file is a few MB).
fn read_local(path: &Path, doc: &str) -> Result<Option<LocalDoc>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(SyncError::Local(format!("{doc}: {e}"))),
    };
    if !meta.file_type().is_file() {
        return Err(SyncError::Local(format!(
            "{doc} is not a regular file; MyXterm will not sync a symlink or folder"
        )));
    }
    if meta.len() > MAX_OBJECT_BYTES as u64 {
        return Err(SyncError::Local(format!(
            "{doc} is larger than the sync limit"
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| SyncError::Local(format!("{doc}: {e}")))?;
    if bytes.len() > MAX_OBJECT_BYTES {
        return Err(SyncError::Local(format!(
            "{doc} is larger than the sync limit"
        )));
    }
    let hash = sha256_hex(&bytes);
    let size = bytes.len() as u64;
    Ok(Some(LocalDoc { bytes, hash, size }))
}

#[derive(Debug, Clone)]
struct Backup {
    role: &'static str,
    hash: String,
    bytes: Vec<u8>,
}

enum Action {
    Keep {
        doc: String,
        base: Option<Record>,
    },
    Pull {
        doc: String,
        /// Live remote bytes, or `None` for a remote deletion.
        remote_bytes: Option<Vec<u8>>,
        base: Option<Record>,
        local_before: Option<LocalDoc>,
        backup: Option<Backup>,
        conflict: Option<ConflictKind>,
    },
    Push {
        doc: String,
        /// Local bytes, or `None` for a deletion propagating to the remote.
        local_bytes: Option<LocalDoc>,
        /// Remote object name and exact bytes to upload (plaintext or authenticated ciphertext). `None` for a
        /// deletion tombstone.
        upload: Option<(String, Vec<u8>)>,
        base: Record,
        backup: Option<Backup>,
        conflict: Option<ConflictKind>,
    },
}

/// Runs a sync with the configured provider and OS keychain. Blocks the calling thread; the desktop calls it from a
/// worker thread, never from the UI thread.
pub fn sync_now(
    config: &SyncConfig,
    data_dir: &Path,
    secrets: Arc<dyn myxterm_vault::SecretStore>,
) -> Result<SyncReport> {
    let mut remote = build_remote(config, secrets.clone())?;
    let meta_bytes = remote.read_vault_meta()?;
    match meta_bytes {
        Some(bytes) => {
            if !config.e2ee {
                return Err(SyncError::Config(
                    "this remote sync folder is end-to-end encrypted. Enter its passphrase under Settings → Sync → Enable or unlock encryption before syncing"
                        .into(),
                ));
            }
            let meta = VaultMeta::parse(&bytes)?;
            let key = key_for_vault(secrets.as_ref(), &remote.scope_key(), &meta)?;
            sync_with_mode(data_dir, remote.as_mut(), Some(&key))
        }
        None => {
            if config.e2ee {
                return Err(SyncError::Config(
                    "encryption is enabled on this computer but the remote folder has no encrypted vault. Use an empty remote folder and enter the passphrase to enable encryption first"
                        .into(),
                ));
            }
            sync_with_mode(data_dir, remote.as_mut(), None)
        }
    }
}

/// Checks sign-in and reachability without writing any remote data.
pub fn test_connection(
    config: &SyncConfig,
    secrets: Arc<dyn myxterm_vault::SecretStore>,
) -> Result<()> {
    let mut remote = build_remote(config, secrets)?;
    remote.test_connection()
}

pub(crate) fn build_remote(
    config: &SyncConfig,
    secrets: Arc<dyn myxterm_vault::SecretStore>,
) -> Result<Box<dyn Remote>> {
    let config = config.clone().sanitized();
    match config.provider {
        SyncProvider::Webdav => {
            if config.webdav.url.is_empty() {
                return Err(SyncError::Config("WebDAV server URL is required".into()));
            }
            let password = load_webdav_password(secrets.as_ref(), &config.webdav)?;
            Ok(Box::new(WebDavRemote::new(&config.webdav, password)?))
        }
        SyncProvider::Baidu => Ok(Box::new(BaiduRemote::new(&config.baidu, secrets)?)),
    }
}

/// The keychain item records which server and username the password belongs to. Editing either setting therefore
/// cannot silently send the old password to a new server: the caller gets an empty password until it is entered again.
#[derive(Serialize, Deserialize)]
struct WebDavSecret {
    version: u32,
    binding: String,
    password: String,
}

fn load_webdav_password(
    store: &dyn myxterm_vault::SecretStore,
    config: &WebDavConfig,
) -> Result<Zeroizing<String>> {
    let Some(secret) = store.get(WEBDAV_PASSWORD_ID).map_err(|e| {
        SyncError::Auth(format!(
            "the OS keychain couldn't read the WebDAV password: {e}"
        ))
    })?
    else {
        return Ok(Zeroizing::new(String::new()));
    };
    let mut record: WebDavSecret = serde_json::from_slice(secret.expose()).map_err(|_| {
        SyncError::Auth("the stored WebDAV password is damaged; enter it again".into())
    })?;
    let same_destination =
        record.version == 1 && record.binding == WebDavRemote::binding(config).unwrap_or_default();
    if same_destination {
        let password = Zeroizing::new(std::mem::take(&mut record.password));
        record.password.zeroize();
        Ok(password)
    } else {
        record.password.zeroize();
        Ok(Zeroizing::new(String::new()))
    }
}

/// Stores or clears the WebDAV password in the OS keychain. An empty password removes the stored item. The stored
/// record is bound to the normalized server URL and username, so it is only reused for that same destination.
pub fn save_webdav_password(
    store: &dyn myxterm_vault::SecretStore,
    config: &WebDavConfig,
    password: &str,
) -> Result<()> {
    if password.is_empty() {
        return store.delete(WEBDAV_PASSWORD_ID).map(|_| ()).map_err(|e| {
            SyncError::Auth(format!(
                "the OS keychain couldn't clear the WebDAV password: {e}"
            ))
        });
    }
    let mut record = WebDavSecret {
        version: 1,
        binding: WebDavRemote::binding(config)?,
        password: password.to_string(),
    };
    let bytes =
        Zeroizing::new(serde_json::to_vec(&record).map_err(|e| {
            SyncError::Auth(format!("WebDAV credentials couldn't be encoded: {e}"))
        })?);
    record.password.zeroize();
    store
        .set(
            WEBDAV_PASSWORD_ID,
            &myxterm_vault::Secret::from_slice(bytes.as_slice()),
        )
        .map_err(|e| {
            SyncError::Auth(format!(
                "the OS keychain couldn't save the WebDAV password: {e}"
            ))
        })
}

#[cfg(test)]
pub(crate) fn sync_with_remote(data_dir: &Path, remote: &mut dyn Remote) -> Result<SyncReport> {
    sync_with_mode(data_dir, remote, None)
}

/// Encrypts objects and manifest shards under `key`. Used by tests and by [`sync_now`] after it has verified the
/// remote vault metadata and loaded the keychain key. Never called directly by the UI.
#[cfg(test)]
pub(crate) fn sync_with_key(
    data_dir: &Path,
    remote: &mut dyn Remote,
    key: &SyncKey,
) -> Result<SyncReport> {
    sync_with_mode(data_dir, remote, Some(key))
}

fn sync_with_mode(
    data_dir: &Path,
    remote: &mut dyn Remote,
    key: Option<&SyncKey>,
) -> Result<SyncReport> {
    let mut state = load_state(data_dir)?;
    let scope = remote.scope_key();
    if state.scope != scope {
        state.scope = scope;
        state.base.clear();
        state.last_sync_at = None;
        state.last_report = None;
    }
    let raw_shards = remote.list_manifest_shards()?;
    let merged = if let Some(key) = key {
        let mut plaintext_shards = Vec::new();
        let mut failed = 0usize;
        for raw in &raw_shards {
            match key.decrypt_shard(raw) {
                Ok(plain) => plaintext_shards.push(plain),
                Err(_) => failed += 1,
            }
        }
        if !raw_shards.is_empty() && plaintext_shards.is_empty() {
            return Err(SyncError::Auth(
                "none of the encrypted remote manifests could be authenticated with this computer's key; unlock the vault again or check the remote data"
                    .into(),
            ));
        }
        let mut merged = merge_shards(&plaintext_shards);
        if failed > 0 {
            merged.warnings.insert(
                0,
                format!("Ignored {failed} unreadable encrypted remote manifest shard(s)."),
            );
        }
        merged
    } else {
        merge_shards(&raw_shards)
    };
    // A remote with no readable shards at all is a fresh/wiped store, not a deletion of every document: an empty
    // folder has no tombstones to distinguish "never uploaded" from "removed". Rebuild it from the local files
    // instead of turning an accidental wipe of the remote folder into deletion of every computer's configuration.
    // Per-document disappearance while other shards remain is still handled as a deletion below.
    if merged.valid_shards == 0 && merged.records.is_empty() && !state.base.is_empty() {
        state.base.clear();
        state.last_sync_at = None;
        state.last_report = None;
    }
    let mut report = SyncReport {
        warnings: merged.warnings.clone(),
        ..SyncReport::default()
    };
    let mut next_clock = merged.max_clock;
    let mut new_records = merged.records.clone();
    let mut actions: Vec<Action> = Vec::new();
    let timestamp = now();

    for doc in DOCUMENTS {
        let path = data_dir.join(doc);
        let local = read_local(&path, doc)?;
        let local_hash = local.as_ref().map(|l| l.hash.as_str());
        let base_rec = state.base.get(doc).cloned();
        let base_hash = base_rec.as_ref().and_then(Record::live_hash);

        // A formerly live record that disappeared from every shard without a tombstone means the remote copy was
        // removed out of band. Treat that as a remote deletion represented by a fresh tombstone so other devices
        // see it too. First-time absence (no baseline) is not a deletion.
        let mut remote_rec = merged.records.get(doc).cloned();
        if remote_rec.is_none() && base_hash.is_some() {
            let tomb = next_record(None, None, 0, &mut next_clock, &state.device_id, timestamp)?;
            new_records.insert(doc.to_string(), tomb.clone());
            remote_rec = Some(tomb);
        }
        let remote_hash: Option<String> = remote_rec
            .as_ref()
            .and_then(Record::live_hash)
            .map(str::to_string);
        let local_changed = local_hash != base_hash;
        let remote_changed = remote_hash.as_deref() != base_hash;

        if !local_changed && !remote_changed {
            // Metadata may have changed (another device re-recorded identical bytes); adopt it as the baseline.
            let base = remote_rec.clone().filter(|r| !r.deleted);
            actions.push(Action::Keep {
                doc: doc.to_string(),
                base,
            });
            continue;
        }

        if !local_changed {
            // Remote moved while this device stayed at the baseline: fast-forward or apply remote deletion.
            let remote_rec =
                remote_rec.expect("remote changed away from baseline implies a record");
            if let Some(rhash) = remote_hash.as_deref() {
                let bytes = fetch_remote_plaintext(remote, &remote_rec, doc, key)?;
                // If the baseline was written by this device and another device's concurrent record won the merge,
                // the local bytes are this computer's losing edit, not an old copy of the remote. Back them up as a
                // real conflict copy before fast-forwarding.
                let superseded = local.as_ref().filter(|l| l.hash != rhash).and_then(|l| {
                    base_rec
                        .as_ref()
                        .filter(|b| {
                            b.writer == state.device_id && b.live_hash() == Some(l.hash.as_str())
                        })
                        .map(|_| Backup {
                            role: "local-superseded",
                            hash: l.hash.clone(),
                            bytes: l.bytes.clone(),
                        })
                });
                actions.push(Action::Pull {
                    doc: doc.to_string(),
                    remote_bytes: Some(bytes),
                    base: Some(remote_rec),
                    local_before: local,
                    backup: superseded.clone(),
                    conflict: superseded.map(|_| ConflictKind::LocalUpdateSupersededByRemote),
                });
            } else {
                let backup = local.as_ref().map(|l| Backup {
                    role: "local-deleted",
                    hash: l.hash.clone(),
                    bytes: l.bytes.clone(),
                });
                actions.push(Action::Pull {
                    doc: doc.to_string(),
                    remote_bytes: None,
                    base: Some(remote_rec),
                    local_before: local.clone(),
                    backup: backup.clone(),
                    conflict: backup.map(|_| ConflictKind::RemoteDeletionBackedUp),
                });
            }
            continue;
        }

        if !remote_changed {
            // Only this device changed: upload bytes or publish a tombstone.
            let (base, upload) = match local.as_ref() {
                Some(l) => {
                    let (base, upload) =
                        live_record(l, doc, key, &mut next_clock, &state.device_id, timestamp)?;
                    (base, Some(upload))
                }
                None => (
                    next_record(None, None, 0, &mut next_clock, &state.device_id, timestamp)?,
                    None,
                ),
            };
            new_records.insert(doc.to_string(), base.clone());
            actions.push(Action::Push {
                doc: doc.to_string(),
                local_bytes: local,
                upload,
                base,
                backup: None,
                conflict: None,
            });
            continue;
        }

        // Both sides changed relative to the baseline.
        let remote_rec = remote_rec.expect("remote changed away from baseline implies a record");
        if local_hash == remote_hash.as_deref() {
            // Converged on the same bytes or both deleted: nothing to transfer.
            actions.push(Action::Keep {
                doc: doc.to_string(),
                base: (!remote_rec.deleted).then_some(remote_rec),
            });
            continue;
        }

        match (local.as_ref(), remote_hash.as_deref()) {
            // Local deleted, remote edited: keep the edit rather than destroy another device's work.
            (None, Some(_)) => {
                let bytes = fetch_remote_plaintext(remote, &remote_rec, doc, key)?;
                actions.push(Action::Pull {
                    doc: doc.to_string(),
                    remote_bytes: Some(bytes),
                    base: Some(remote_rec),
                    local_before: None,
                    backup: None,
                    conflict: Some(ConflictKind::LocalDeletedRemoteKept),
                });
            }
            // Local edited, remote deleted: local wins, the remote tombstone is superseded.
            (Some(l), None) => {
                let (base, upload) =
                    live_record(l, doc, key, &mut next_clock, &state.device_id, timestamp)?;
                new_records.insert(doc.to_string(), base.clone());
                actions.push(Action::Push {
                    doc: doc.to_string(),
                    local_bytes: local,
                    upload: Some(upload),
                    base,
                    backup: None,
                    conflict: Some(ConflictKind::LocalRestoredAfterRemoteDelete),
                });
            }
            // Both present but different.
            (Some(l), Some(rhash)) => {
                let remote_bytes = fetch_remote_plaintext(remote, &remote_rec, doc, key)?;
                if base_rec.is_none() {
                    // First sync against an already populated remote: do not let an older local copy overwrite it.
                    // The local copy is preserved as a conflict file; the user can re-apply it deliberately.
                    let backup = Backup {
                        role: "local",
                        hash: l.hash.clone(),
                        bytes: l.bytes.clone(),
                    };
                    actions.push(Action::Pull {
                        doc: doc.to_string(),
                        remote_bytes: Some(remote_bytes),
                        base: Some(remote_rec),
                        local_before: Some(l.clone()),
                        backup: Some(backup),
                        conflict: Some(ConflictKind::RemoteKeptLocalBackedUp),
                    });
                } else {
                    let backup = Backup {
                        role: "remote",
                        hash: rhash.to_string(),
                        bytes: remote_bytes,
                    };
                    let (base, upload) =
                        live_record(l, doc, key, &mut next_clock, &state.device_id, timestamp)?;
                    new_records.insert(doc.to_string(), base.clone());
                    actions.push(Action::Push {
                        doc: doc.to_string(),
                        local_bytes: Some(l.clone()),
                        upload: Some(upload),
                        base,
                        backup: Some(backup),
                        conflict: Some(ConflictKind::LocalKeptRemoteBackedUp),
                    });
                }
            }
            // Both deleted, already handled by local_hash == remote_hash.
            (None, None) => unreachable!("equal hashes handled above"),
        }
    }

    // Phase 1: upload every new object before publishing any manifest or changing local files. A failure here leaves
    // local files and the previous baseline untouched.
    for action in &actions {
        if let Action::Push {
            upload: Some((object, bytes)),
            ..
        } = action
        {
            remote.put_object(object, bytes)?;
        }
    }

    // Phase 2: write backups and apply pulled changes. Each pull is guarded by a fresh hash check so a local edit
    // made while the network work was in flight is never overwritten.
    let mut applied_pulls: Vec<(String, Option<Record>)> = Vec::new();
    let mut skipped_pulls: Vec<String> = Vec::new();
    let mut backup_for_push: Vec<(&str, &Backup)> = Vec::new();
    for action in &actions {
        match action {
            Action::Keep { .. } => {}
            Action::Push {
                doc,
                backup: Some(b),
                ..
            } => backup_for_push.push((doc.as_str(), b)),
            Action::Push { backup: None, .. } => {}
            Action::Pull {
                doc,
                remote_bytes,
                base,
                local_before,
                backup,
                conflict,
            } => {
                let path = data_dir.join(doc);
                let current = read_local(&path, doc);
                let current_hash = match &current {
                    Ok(c) => c.as_ref().map(|l| l.hash.as_str()),
                    Err(e) => {
                        commit_partial_pulls(data_dir, &mut state, &actions, &applied_pulls)?;
                        return Err(e.clone());
                    }
                };
                let expected_hash = local_before.as_ref().map(|l| l.hash.as_str());
                if current_hash != expected_hash {
                    report.warnings.push(format!(
                        "{doc} changed on this computer while syncing; the newer local file was kept and will be reconciled on the next sync."
                    ));
                    skipped_pulls.push(doc.clone());
                    continue;
                }
                if let Some(b) = backup
                    && let Err(e) =
                        write_backup(data_dir, doc, &b.hash, b.role, &b.bytes, timestamp)
                {
                    commit_partial_pulls(data_dir, &mut state, &actions, &applied_pulls)?;
                    return Err(e);
                }
                match remote_bytes {
                    Some(bytes) => {
                        if let Err(e) = myxterm_paths::store::write_atomic(&path, bytes, true) {
                            commit_partial_pulls(data_dir, &mut state, &actions, &applied_pulls)?;
                            return Err(SyncError::Local(format!("{doc}: {e}")));
                        }
                        report.bytes_downloaded += bytes.len() as u64;
                        report.downloaded.push(doc.clone());
                    }
                    None => {
                        if let Err(e) = remove_local_after_backup(&path) {
                            commit_partial_pulls(data_dir, &mut state, &actions, &applied_pulls)?;
                            return Err(SyncError::Local(format!("{doc}: {e}")));
                        }
                        report.deleted_locally.push(doc.clone());
                    }
                }
                if let Some(kind) = conflict {
                    report.conflicts.push(SyncConflict {
                        document: doc.clone(),
                        kind: *kind,
                        backup: backup.as_ref().map(|b| {
                            backup_path(data_dir, doc, &b.hash, b.role, timestamp)
                                .display()
                                .to_string()
                        }),
                    });
                }
                applied_pulls.push((doc.clone(), base.clone()));
            }
        }
    }
    for (doc, b) in backup_for_push {
        if let Err(e) = write_backup(data_dir, doc, &b.hash, b.role, &b.bytes, timestamp) {
            commit_partial_pulls(data_dir, &mut state, &actions, &applied_pulls)?;
            return Err(e);
        }
    }

    // Phase 3: publish this device's shard. Every other device's shard is untouched.
    let shard = Shard {
        schema: MANIFEST_SCHEMA,
        writer: state.device_id.clone(),
        clock: next_clock,
        updated_at: timestamp,
        records: new_records,
    };
    let shard_bytes = shard.to_bytes()?;
    let wire_shard = match key {
        Some(key) => key.encrypt_shard(&shard_bytes)?,
        None => shard_bytes,
    };
    if let Err(e) = remote.put_manifest_shard(&state.device_id, &wire_shard) {
        // Pulled files already match what remote shards say. Record those baselines so a failed manifest upload
        // cannot make the next sync mistake them for local edits; pushed baselines are deliberately not committed.
        commit_partial_pulls(data_dir, &mut state, &actions, &applied_pulls)?;
        return Err(e);
    }

    // Phase 4: commit the new baseline and report atomically in local state.
    for action in &actions {
        match action {
            Action::Keep { doc, base } => set_base(&mut state.base, doc, base.clone()),
            Action::Pull { doc, base, .. } => {
                if !skipped_pulls.contains(doc) {
                    set_base(&mut state.base, doc, base.clone());
                }
            }
            Action::Push { doc, base, .. } => {
                set_base(&mut state.base, doc, Some(base.clone()));
            }
        }
    }
    for action in &actions {
        match action {
            Action::Push {
                doc,
                local_bytes: Some(local),
                backup,
                conflict,
                ..
            } => {
                report.uploaded.push(doc.clone());
                report.bytes_uploaded += local.size;
                if let Some(kind) = conflict {
                    report.conflicts.push(SyncConflict {
                        document: doc.clone(),
                        kind: *kind,
                        backup: backup.as_ref().map(|b| {
                            backup_path(data_dir, doc, &b.hash, b.role, timestamp)
                                .display()
                                .to_string()
                        }),
                    });
                }
            }
            Action::Push {
                doc,
                local_bytes: None,
                conflict,
                backup,
                ..
            } => {
                report.deleted_remotely.push(doc.clone());
                if let Some(kind) = conflict {
                    report.conflicts.push(SyncConflict {
                        document: doc.clone(),
                        kind: *kind,
                        backup: backup.as_ref().map(|b| {
                            backup_path(data_dir, doc, &b.hash, b.role, timestamp)
                                .display()
                                .to_string()
                        }),
                    });
                }
            }
            _ => {}
        }
    }
    state.last_sync_at = Some(timestamp);
    state.last_report = Some(report.clone());
    save_state(data_dir, &state)?;
    Ok(report)
}

/// After some pulls have been applied but a later step failed, persist baselines for those pulls and for unchanged
/// keep actions. Pending pushes are not committed.
fn commit_partial_pulls(
    data_dir: &Path,
    state: &mut LocalState,
    actions: &[Action],
    applied: &[(String, Option<Record>)],
) -> Result<()> {
    for action in actions {
        match action {
            Action::Keep { doc, base } => set_base(&mut state.base, doc, base.clone()),
            Action::Pull { doc, .. } => {
                if let Some((_, base)) = applied.iter().find(|(d, _)| d == doc) {
                    set_base(&mut state.base, doc, base.clone());
                }
            }
            Action::Push { .. } => {}
        }
    }
    save_state(data_dir, state)
}

fn set_base(base: &mut BTreeMap<String, Record>, doc: &str, rec: Option<Record>) {
    match rec {
        Some(r) => {
            base.insert(doc.to_string(), r);
        }
        None => {
            base.remove(doc);
        }
    }
}

fn next_record(
    hash: Option<String>,
    object: Option<String>,
    size: u64,
    clock: &mut u64,
    writer: &str,
    timestamp: u64,
) -> Result<Record> {
    *clock = clock
        .checked_add(1)
        .ok_or_else(|| SyncError::Remote("the remote logical clock is exhausted".into()))?;
    let deleted = hash.is_none();
    Ok(Record {
        hash,
        object,
        size,
        clock: *clock,
        writer: writer.to_string(),
        updated_at: timestamp,
        deleted,
    })
}

/// Builds a live record and the exact object bytes to upload. In encrypted mode the object name is derived from the
/// random-nonce ciphertext, and the record carrying the plaintext hash stays inside the encrypted manifest shard.
fn live_record(
    local: &LocalDoc,
    doc: &str,
    key: Option<&SyncKey>,
    clock: &mut u64,
    writer: &str,
    timestamp: u64,
) -> Result<(Record, (String, Vec<u8>))> {
    let (object, upload_id, upload_bytes) = match key {
        Some(key) => {
            let (id, ciphertext) = key.encrypt_object(doc, &local.bytes)?;
            (Some(id.clone()), id, ciphertext)
        }
        None => (None, local.hash.clone(), local.bytes.clone()),
    };
    let rec = next_record(
        Some(local.hash.clone()),
        object,
        local.size,
        clock,
        writer,
        timestamp,
    )?;
    Ok((rec, (upload_id, upload_bytes)))
}

/// Downloads, authenticates/decrypts in encrypted mode, and verifies the plaintext against the record before any
/// local file can be replaced.
fn fetch_remote_plaintext(
    remote: &mut dyn Remote,
    rec: &Record,
    doc: &str,
    key: Option<&SyncKey>,
) -> Result<Vec<u8>> {
    let hash = rec.live_hash().ok_or_else(|| {
        SyncError::Remote(format!("{doc}: attempted to download a deleted record"))
    })?;
    if key.is_none() && rec.object.is_some() {
        return Err(SyncError::Remote(format!(
            "{doc}: the remote record is encrypted but this computer is not unlocked for end-to-end encryption"
        )));
    }
    let object_id = rec.object.as_deref().unwrap_or(hash);
    let raw = remote.get_object(object_id)?;
    let plaintext = match key {
        Some(key) => key.decrypt_object(doc, &raw)?,
        None => raw,
    };
    verify_object(&plaintext, rec, doc)?;
    Ok(plaintext)
}

fn verify_object(bytes: &[u8], rec: &Record, doc: &str) -> Result<()> {
    let Some(expected) = rec.live_hash() else {
        return Err(SyncError::Remote(format!(
            "{doc}: no object hash on a live record"
        )));
    };
    if sha256_hex(bytes) != expected {
        return Err(SyncError::Remote(format!(
            "the downloaded {doc} failed its SHA-256 integrity check; the local file was left untouched"
        )));
    }
    if bytes.len() as u64 != rec.size {
        return Err(SyncError::Remote(format!(
            "the downloaded {doc} has the wrong size; the local file was left untouched"
        )));
    }
    Ok(())
}

fn backup_path(data_dir: &Path, doc: &str, hash: &str, role: &str, timestamp: u64) -> PathBuf {
    let short = &hash[..hash.len().min(12)];
    conflicts_dir(data_dir).join(format!("{doc}.{timestamp}.{short}.{role}.conflict"))
}

fn write_backup(
    data_dir: &Path,
    doc: &str,
    hash: &str,
    role: &str,
    bytes: &[u8],
    timestamp: u64,
) -> Result<String> {
    let dir = conflicts_dir(data_dir);
    myxterm_paths::store::ensure_private_dir(&dir)
        .map_err(|e| SyncError::Local(format!("conflict folder: {e}")))?;
    let path = backup_path(data_dir, doc, hash, role, timestamp);
    myxterm_paths::store::write_atomic(&path, bytes, false)
        .map_err(|e| SyncError::Local(format!("conflict copy for {doc}: {e}")))?;
    Ok(path.display().to_string())
}

/// Removes a remotely deleted configuration file and its `.bak`, so a later start cannot restore the old file from
/// the backup. The content has already been saved in the private conflict folder.
fn remove_local_after_backup(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let bak = myxterm_paths::store::backup_path(path);
    match std::fs::remove_file(&bak) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::valid_hash;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Mem {
        shards: BTreeMap<String, Vec<u8>>,
        objects: HashMap<String, Vec<u8>>,
        vault_meta: Option<Vec<u8>>,
        fail_shard_put: bool,
        corrupt_get: bool,
        get_delay: Option<std::sync::mpsc::Receiver<()>>,
        fetch_count: usize,
        /// When set, every reader waits here after taking its shard snapshot. Two concurrent syncs then start from
        /// the same remote state, which reproduces a true same-clock race (not a sequential second push).
        list_barrier: Option<Arc<std::sync::Barrier>>,
    }

    #[derive(Clone, Default)]
    struct MemRemote(Arc<Mutex<Mem>>);

    impl MemRemote {
        fn object_hashes(&self) -> Vec<String> {
            self.0.lock().unwrap().objects.keys().cloned().collect()
        }
        fn shard_count(&self) -> usize {
            self.0.lock().unwrap().shards.len()
        }
        fn record(&self, doc: &str) -> Option<Record> {
            let m = self.0.lock().unwrap();
            merge_shards(&m.shards.values().cloned().collect::<Vec<_>>())
                .records
                .get(doc)
                .cloned()
        }
        fn decrypted_record(&self, doc: &str, key: &SyncKey) -> Option<Record> {
            let m = self.0.lock().unwrap();
            let plain: Vec<Vec<u8>> = m
                .shards
                .values()
                .filter_map(|raw| key.decrypt_shard(raw).ok())
                .collect();
            merge_shards(&plain).records.get(doc).cloned()
        }
    }

    impl Remote for MemRemote {
        fn scope_key(&self) -> String {
            "memory".into()
        }
        fn test_connection(&mut self) -> Result<()> {
            Ok(())
        }
        fn read_vault_meta(&mut self) -> Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().vault_meta.clone())
        }
        fn write_vault_meta(&mut self, bytes: &[u8]) -> Result<()> {
            self.0.lock().unwrap().vault_meta = Some(bytes.to_vec());
            Ok(())
        }
        fn has_any_objects(&mut self) -> Result<bool> {
            Ok(!self.0.lock().unwrap().objects.is_empty())
        }
        fn list_manifest_shards(&mut self) -> Result<Vec<Vec<u8>>> {
            let (shards, barrier) = {
                let m = self.0.lock().unwrap();
                (
                    m.shards.values().cloned().collect::<Vec<_>>(),
                    m.list_barrier.clone(),
                )
            };
            if let Some(barrier) = barrier {
                barrier.wait();
            }
            Ok(shards)
        }
        fn get_object(&mut self, hash: &str) -> Result<Vec<u8>> {
            let mut m = self.0.lock().unwrap();
            m.fetch_count += 1;
            let delay = m.get_delay.take();
            let corrupt = m.corrupt_get;
            let mut bytes = m.objects.get(hash).cloned();
            drop(m);
            if let Some(rx) = delay {
                rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
            }
            let mut bytes = bytes
                .take()
                .ok_or_else(|| SyncError::Remote("missing object".into()))?;
            if corrupt && !bytes.is_empty() {
                bytes[0] ^= 0xff;
            }
            Ok(bytes)
        }
        fn put_object(&mut self, hash: &str, bytes: &[u8]) -> Result<()> {
            assert!(valid_hash(hash));
            assert_eq!(sha256_hex(bytes), hash);
            self.0
                .lock()
                .unwrap()
                .objects
                .insert(hash.to_string(), bytes.to_vec());
            Ok(())
        }
        fn put_manifest_shard(&mut self, device_id: &str, bytes: &[u8]) -> Result<()> {
            let mut m = self.0.lock().unwrap();
            if m.fail_shard_put {
                return Err(SyncError::Http("simulated manifest upload failure".into()));
            }
            // Plaintext shards are validated before storage; encrypted envelopes are opaque authenticated bytes
            // (the provider must never try to parse them).
            if !bytes.starts_with(b"MXESHD01") {
                Shard::parse(bytes)?;
            }
            m.shards.insert(device_id.to_string(), bytes.to_vec());
            Ok(())
        }
    }

    fn write(dir: &Path, doc: &str, text: &str) {
        std::fs::write(dir.join(doc), text).unwrap();
    }

    fn read(dir: &Path, doc: &str) -> String {
        std::fs::read_to_string(dir.join(doc)).unwrap()
    }

    #[test]
    fn first_device_uploads_and_second_device_pulls() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "sessions A");
        write(a.path(), "workspaces.toml", "workspaces A");
        let rep = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.uploaded.len(), 2);
        assert_eq!(remote.shard_count(), 1);
        assert_eq!(remote.object_hashes().len(), 2);
        // Nothing local changed on the pushing device.
        assert_eq!(read(a.path(), "sessions.toml"), "sessions A");

        let rep = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.downloaded.len(), 2);
        assert_eq!(read(b.path(), "sessions.toml"), "sessions A");
        assert_eq!(read(b.path(), "workspaces.toml"), "workspaces A");
        assert_eq!(remote.shard_count(), 2);
        assert_eq!(
            last_status(b.path())
                .unwrap()
                .last_report
                .unwrap()
                .downloaded
                .len(),
            2
        );
    }

    #[test]
    fn local_edit_upload_then_other_device_fast_forwards() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "v1");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        write(a.path(), "sessions.toml", "v2");
        let rep = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.uploaded, vec!["sessions.toml"]);
        let rep = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.downloaded, vec!["sessions.toml"]);
        assert_eq!(read(b.path(), "sessions.toml"), "v2");
        // A third pass is a no-op on both.
        assert!(
            !sync_with_remote(a.path(), &mut remote.clone())
                .unwrap()
                .changed()
        );
        assert!(
            !sync_with_remote(b.path(), &mut remote.clone())
                .unwrap()
                .changed()
        );
    }

    #[test]
    fn concurrent_edits_converge_without_losing_either_version() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "base");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        write(a.path(), "sessions.toml", "edit from A");
        write(b.path(), "sessions.toml", "edit from B");
        // Determine which writer id wins the clock tie; both devices make the same deterministic choice.
        let ra = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        let rb = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        let winner = remote.record("sessions.toml").unwrap().hash.unwrap();
        let winner_text = if sha256_hex(b"edit from A") == winner {
            "edit from A"
        } else {
            "edit from B"
        };
        let loser_text = if winner_text == "edit from A" {
            "edit from B"
        } else {
            "edit from A"
        };
        assert_eq!(ra.uploaded.len() + rb.uploaded.len(), 2);
        // The loser learns about the winner and keeps its own version in a conflict copy.
        let mut all_conflicts = ra.conflicts.len() + rb.conflicts.len();
        for _ in 0..3 {
            let next_a = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
            let next_b = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
            all_conflicts += next_a.conflicts.len() + next_b.conflicts.len();
        }
        assert_eq!(read(a.path(), "sessions.toml"), winner_text);
        assert_eq!(read(b.path(), "sessions.toml"), winner_text);
        let conflicts: Vec<String> = [conflicts_dir(a.path()), conflicts_dir(b.path())]
            .into_iter()
            .filter_map(|dir| std::fs::read_dir(dir).ok())
            .flat_map(|d| d.filter_map(|e| e.ok()))
            .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
            .collect();
        // The losing edit was backed up either as a push-time remote backup on the winner or a pull-time local
        // backup on the loser. At least one copy exists and the loser's own text is never destroyed.
        let has_loser = conflicts.iter().any(|t| t == loser_text);
        let loser_is_a = loser_text == "edit from B";
        let loser_has_own_backup = if loser_is_a {
            conflicts_dir(a.path()).exists()
        } else {
            conflicts_dir(b.path()).exists()
        };
        assert!(has_loser || loser_has_own_backup, "conflicts={conflicts:?}");
        assert!(all_conflicts >= 1);
    }

    #[test]
    fn remote_deletion_is_propagated_with_a_backup() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "to be deleted");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        std::fs::remove_file(a.path().join("sessions.toml")).unwrap();
        let rep = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.deleted_remotely, vec!["sessions.toml"]);
        let rep = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.deleted_locally, vec!["sessions.toml"]);
        assert!(
            rep.conflicts
                .iter()
                .any(|c| c.kind == ConflictKind::RemoteDeletionBackedUp)
        );
        assert!(!b.path().join("sessions.toml").exists());
        // The old bytes are recoverable from the private conflict folder.
        let backup = rep.conflicts[0].backup.as_ref().unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), "to be deleted");
    }

    #[test]
    fn local_delete_vs_remote_edit_restores_remote_edit() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "base");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        std::fs::remove_file(a.path().join("sessions.toml")).unwrap();
        write(b.path(), "sessions.toml", "important remote edit");
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        let rep = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.downloaded, vec!["sessions.toml"]);
        assert!(
            rep.conflicts
                .iter()
                .any(|c| c.kind == ConflictKind::LocalDeletedRemoteKept)
        );
        assert_eq!(read(a.path(), "sessions.toml"), "important remote edit");
    }

    #[test]
    fn simultaneous_edits_from_the_same_baseline_preserve_the_losing_version() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "base");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        write(a.path(), "sessions.toml", "simultaneous edit A");
        write(b.path(), "sessions.toml", "simultaneous edit B");
        remote.0.lock().unwrap().list_barrier = Some(Arc::new(std::sync::Barrier::new(2)));
        // Both devices snapshot the same remote shards before either publishes. Their clocks tie; the writer id
        // breaks the tie, so neither sync knows about the other's edit yet.
        let a_path = a.path().to_path_buf();
        let b_path = b.path().to_path_buf();
        let (ra, rb) = std::thread::scope(|scope| {
            let mut r1 = remote.clone();
            let mut r2 = remote.clone();
            let h1 = scope.spawn(move || sync_with_remote(&a_path, &mut r1));
            let h2 = scope.spawn(move || sync_with_remote(&b_path, &mut r2));
            (h1.join().unwrap().unwrap(), h2.join().unwrap().unwrap())
        });
        assert_eq!(ra.uploaded, vec!["sessions.toml"]);
        assert_eq!(rb.uploaded, vec!["sessions.toml"]);
        assert!(ra.conflicts.is_empty() && rb.conflicts.is_empty());
        remote.0.lock().unwrap().list_barrier = None;

        let winning_hash = remote.record("sessions.toml").unwrap().hash.unwrap();
        let winner = if winning_hash == sha256_hex(b"simultaneous edit A") {
            "simultaneous edit A"
        } else {
            "simultaneous edit B"
        };
        let loser = if winner == "simultaneous edit A" {
            "simultaneous edit B"
        } else {
            "simultaneous edit A"
        };
        let next_a = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        let next_b = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert_eq!(read(a.path(), "sessions.toml"), winner);
        assert_eq!(read(b.path(), "sessions.toml"), winner);
        let conflict = next_a
            .conflicts
            .iter()
            .chain(next_b.conflicts.iter())
            .find(|c| c.kind == ConflictKind::LocalUpdateSupersededByRemote)
            .expect("the losing device backs up its superseded local edit");
        let backup = conflict.backup.as_ref().expect("conflict copy path");
        assert_eq!(std::fs::read_to_string(backup).unwrap(), loser);
        // Both devices stay converged on the next pass.
        assert!(
            !sync_with_remote(a.path(), &mut remote.clone())
                .unwrap()
                .changed()
        );
        assert!(
            !sync_with_remote(b.path(), &mut remote.clone())
                .unwrap()
                .changed()
        );
    }

    #[test]
    fn local_edit_vs_remote_delete_keeps_and_reuploads_local() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "base");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        std::fs::remove_file(a.path().join("sessions.toml")).unwrap();
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        write(b.path(), "sessions.toml", "local edit while deleted");
        let rep = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.uploaded, vec!["sessions.toml"]);
        assert!(
            rep.conflicts
                .iter()
                .any(|c| c.kind == ConflictKind::LocalRestoredAfterRemoteDelete)
        );
        assert_eq!(read(b.path(), "sessions.toml"), "local edit while deleted");
        let rep = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.downloaded, vec!["sessions.toml"]);
        assert_eq!(read(a.path(), "sessions.toml"), "local edit while deleted");
    }

    #[test]
    fn identical_concurrent_edits_converge_without_a_conflict() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "base");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        write(a.path(), "sessions.toml", "same edit");
        write(b.path(), "sessions.toml", "same edit");
        assert!(
            sync_with_remote(a.path(), &mut remote.clone())
                .unwrap()
                .conflicts
                .is_empty()
        );
        let rep = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert!(rep.conflicts.is_empty());
        assert!(rep.downloaded.is_empty());
        assert_eq!(read(a.path(), "sessions.toml"), "same edit");
        assert_eq!(read(b.path(), "sessions.toml"), "same edit");
    }

    #[test]
    fn first_sync_against_existing_remote_keeps_remote_canonical_and_backs_up_local() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "remote canonical");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        write(b.path(), "sessions.toml", "older local config");
        let rep = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert_eq!(read(b.path(), "sessions.toml"), "remote canonical");
        assert_eq!(rep.conflicts.len(), 1);
        assert_eq!(rep.conflicts[0].kind, ConflictKind::RemoteKeptLocalBackedUp);
        assert_eq!(
            std::fs::read_to_string(rep.conflicts[0].backup.as_ref().unwrap()).unwrap(),
            "older local config"
        );
    }

    #[test]
    fn corrupt_remote_object_is_rejected_and_local_file_untouched() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "good content");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        remote.0.lock().unwrap().corrupt_get = true;
        let err = sync_with_remote(b.path(), &mut remote.clone()).unwrap_err();
        assert!(err.to_string().contains("integrity"));
        assert!(!b.path().join("sessions.toml").exists());
        assert!(!conflicts_dir(b.path()).exists());
    }

    #[test]
    fn local_change_during_download_is_not_overwritten() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "base");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        write(a.path(), "sessions.toml", "remote update");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        remote.0.lock().unwrap().get_delay = Some(rx);
        let b_path = b.path().to_path_buf();
        let r2 = remote.clone();
        let worker = std::thread::spawn(move || sync_with_remote(&b_path, &mut r2.clone()));
        // Wait until the download begins, then edit the file locally.
        loop {
            if remote.0.lock().unwrap().fetch_count >= 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        write(b.path(), "sessions.toml", "newer local edit");
        tx.send(()).unwrap();
        let rep = worker.join().unwrap().unwrap();
        assert_eq!(read(b.path(), "sessions.toml"), "newer local edit");
        assert!(!rep.warnings.is_empty());
        // Next sync resolves it as a normal conflict: local wins and remote update is backed up.
        let rep = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert!(
            rep.conflicts
                .iter()
                .any(|c| c.kind == ConflictKind::LocalKeptRemoteBackedUp)
        );
        assert_eq!(
            std::fs::read_to_string(rep.conflicts[0].backup.as_ref().unwrap()).unwrap(),
            "remote update"
        );
    }

    #[test]
    fn failed_manifest_publish_does_not_commit_pushed_baseline() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "v1");
        remote.0.lock().unwrap().fail_shard_put = true;
        assert!(sync_with_remote(a.path(), &mut remote.clone()).is_err());
        assert!(last_status(a.path()).is_none_or(|s| !s.has_baseline));
        remote.0.lock().unwrap().fail_shard_put = false;
        let rep = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep.uploaded, vec!["sessions.toml"]);
        assert_eq!(
            remote.record("sessions.toml").unwrap().hash.as_deref(),
            Some(sha256_hex(b"v1").as_str())
        );
    }

    #[test]
    fn webdav_password_is_bound_to_server_and_username() {
        let store = myxterm_vault::MemoryStore::new();
        let config = WebDavConfig {
            url: "https://dav.example.com/me/".into(),
            username: "alice".into(),
            folder: "MyXterm".into(),
        };
        save_webdav_password(&store, &config, "correct horse").unwrap();
        assert_eq!(
            load_webdav_password(&store, &config).unwrap().as_str(),
            "correct horse"
        );
        // Trailing slash normalization does not invalidate the binding.
        let mut same = config.clone();
        same.url = "https://dav.example.com/me".into();
        same.folder = "Elsewhere".into();
        assert_eq!(
            load_webdav_password(&store, &same).unwrap().as_str(),
            "correct horse"
        );
        let mut other_server = config.clone();
        other_server.url = "https://other.example.com/me".into();
        assert!(
            load_webdav_password(&store, &other_server)
                .unwrap()
                .is_empty()
        );
        let mut other_user = config.clone();
        other_user.username = "bob".into();
        assert!(
            load_webdav_password(&store, &other_user)
                .unwrap()
                .is_empty()
        );
        save_webdav_password(&store, &config, "").unwrap();
        assert!(load_webdav_password(&store, &config).unwrap().is_empty());
    }

    #[test]
    fn wiping_every_remote_shard_repopulates_from_local_instead_of_deleting_files() {
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "precious hosts");
        sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        // The user accidentally empties the remote MyXterm folder. No tombstones remain anywhere.
        remote.0.lock().unwrap().shards.clear();
        remote.0.lock().unwrap().objects.clear();
        let rep_a = sync_with_remote(a.path(), &mut remote.clone()).unwrap();
        assert_eq!(rep_a.uploaded, vec!["sessions.toml"]);
        assert!(rep_a.deleted_locally.is_empty());
        assert_eq!(read(a.path(), "sessions.toml"), "precious hosts");
        let rep_b = sync_with_remote(b.path(), &mut remote.clone()).unwrap();
        assert!(rep_b.deleted_locally.is_empty());
        assert_eq!(read(b.path(), "sessions.toml"), "precious hosts");
    }

    #[test]
    fn encrypted_sync_hides_content_and_hashes_yet_round_trips_between_devices() {
        let (_meta, key) = VaultMeta::create("a long test passphrase").unwrap();
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let sessions = "[session]\nhost = \"secret-host.example\"\nuser = \"alice\"\n";
        let workspaces = "[workspace]\nname = \"secret-project\"\n";
        write(a.path(), "sessions.toml", sessions);
        write(a.path(), "workspaces.toml", workspaces);
        let rep_a = sync_with_key(a.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_a.uploaded.len(), 2);

        {
            let m = remote.0.lock().unwrap();
            assert_eq!(m.shards.len(), 1);
            assert_eq!(m.objects.len(), 2);
            for raw in m.shards.values() {
                assert!(raw.starts_with(b"MXESHD01"));
                assert!(
                    !raw.windows(sessions.len())
                        .any(|w| w == sessions.as_bytes())
                );
                assert!(
                    !raw.windows(workspaces.len())
                        .any(|w| w == workspaces.as_bytes())
                );
                // Even the plaintext SHA-256 that names a record stays inside the encrypted shard.
                assert!(
                    !raw.windows(64)
                        .any(|w| w == sha256_hex(sessions.as_bytes()).as_bytes())
                );
            }
            for (id, bytes) in &m.objects {
                assert!(bytes.starts_with(b"MXEOBJ01"));
                assert_eq!(sha256_hex(bytes), *id);
                assert!(
                    !bytes
                        .windows(sessions.len())
                        .any(|w| w == sessions.as_bytes())
                );
                assert_ne!(id, &sha256_hex(sessions.as_bytes()));
                assert_ne!(id, &sha256_hex(workspaces.as_bytes()));
            }
        }
        let rec = remote.decrypted_record("sessions.toml", &key).unwrap();
        assert_eq!(
            rec.hash.as_deref(),
            Some(sha256_hex(sessions.as_bytes()).as_str())
        );
        let object = rec.object.clone().expect("ciphertext object name");
        assert_ne!(object, rec.hash.clone().unwrap());
        assert!(remote.0.lock().unwrap().objects.contains_key(&object));
        assert_eq!(rec.size, sessions.len() as u64);
        assert!(
            remote.record("sessions.toml").is_none(),
            "plaintext shard parser sees only ciphertext"
        );

        let rep_b = sync_with_key(b.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_b.downloaded.len(), 2);
        assert_eq!(read(b.path(), "sessions.toml"), sessions);
        assert_eq!(read(b.path(), "workspaces.toml"), workspaces);

        // Round-trip an edit made on the second device, and a deletion, through ciphertext.
        write(
            b.path(),
            "workspaces.toml",
            "[workspace]\nname = \"edited on B\"\n",
        );
        let rep_b = sync_with_key(b.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_b.uploaded, vec!["workspaces.toml"]);
        let rep_a = sync_with_key(a.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_a.downloaded, vec!["workspaces.toml"]);
        assert_eq!(
            read(a.path(), "workspaces.toml"),
            "[workspace]\nname = \"edited on B\"\n"
        );
        std::fs::remove_file(a.path().join("sessions.toml")).unwrap();
        let rep_a = sync_with_key(a.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_a.deleted_remotely, vec!["sessions.toml"]);
        let rep_b = sync_with_key(b.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_b.deleted_locally, vec!["sessions.toml"]);
        assert!(!b.path().join("sessions.toml").exists());
        let backup = rep_b.conflicts[0].backup.as_ref().unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), sessions);
    }

    #[test]
    fn encrypted_remote_rejects_wrong_keys_and_tampered_ciphertext_without_local_changes() {
        let (_meta, key) = VaultMeta::create("the right passphrase").unwrap();
        let (_other_meta, wrong_key) = VaultMeta::create("a different passphrase").unwrap();
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "protected content");
        sync_with_key(a.path(), &mut remote.clone(), &key).unwrap();
        // A wrong key cannot authenticate any manifest and is refused before writing anything.
        let err = sync_with_key(b.path(), &mut remote.clone(), &wrong_key).unwrap_err();
        assert!(matches!(err, SyncError::Auth(_)), "{err}");
        assert!(!b.path().join("sessions.toml").exists());
        assert_eq!(remote.shard_count(), 1);
        // Flip one bit of the ciphertext object. Even with the right key, authentication fails and B stays empty.
        let rec = remote.decrypted_record("sessions.toml", &key).unwrap();
        let object = rec.object.unwrap();
        {
            let mut m = remote.0.lock().unwrap();
            let bytes = m.objects.get_mut(&object).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
        }
        let err = sync_with_key(b.path(), &mut remote.clone(), &key).unwrap_err();
        assert!(matches!(err, SyncError::Remote(_)), "{err}");
        assert!(err.to_string().contains("authenticated") || err.to_string().contains("integrity"));
        assert!(!b.path().join("sessions.toml").exists());
        assert!(!conflicts_dir(b.path()).exists());
    }

    #[test]
    fn encrypted_conflicting_edits_keep_the_losing_plaintext_only_in_local_backups() {
        let (_meta, key) = VaultMeta::create("another long passphrase").unwrap();
        let remote = MemRemote::default();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(a.path(), "sessions.toml", "base");
        sync_with_key(a.path(), &mut remote.clone(), &key).unwrap();
        sync_with_key(b.path(), &mut remote.clone(), &key).unwrap();
        write(a.path(), "sessions.toml", "encrypted edit A");
        write(b.path(), "sessions.toml", "encrypted edit B");
        // A publishes its encrypted edit. B later syncs from the old baseline, so B keeps its local version as the
        // canonical encrypted object and must decrypt A's remote ciphertext to save a usable local conflict copy.
        let rep_a = sync_with_key(a.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_a.uploaded, vec!["sessions.toml"]);
        let rep_b = sync_with_key(b.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_b.uploaded, vec!["sessions.toml"]);
        let conflict = rep_b
            .conflicts
            .iter()
            .find(|c| c.kind == ConflictKind::LocalKeptRemoteBackedUp)
            .expect("remote encrypted edit backed up on B");
        assert_eq!(
            std::fs::read_to_string(conflict.backup.as_ref().unwrap()).unwrap(),
            "encrypted edit A"
        );
        let rep_a = sync_with_key(a.path(), &mut remote.clone(), &key).unwrap();
        assert_eq!(rep_a.downloaded, vec!["sessions.toml"]);
        assert_eq!(read(a.path(), "sessions.toml"), "encrypted edit B");
        assert_eq!(read(b.path(), "sessions.toml"), "encrypted edit B");
        // The remote maps contain only authenticated ciphertext, never either edit in plaintext.
        {
            let m = remote.0.lock().unwrap();
            assert!(m.objects.values().all(|bytes| {
                !bytes
                    .windows(16)
                    .any(|w| w == b"encrypted edit A" || w == b"encrypted edit B")
            }));
        }
    }
}
