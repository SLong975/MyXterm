//! Remote storage adapters. The engine only knows this small, content-addressed interface.

mod baidu;
mod webdav;

pub(crate) use baidu::BaiduRemote;
pub use baidu::{
    BaiduCredentials, BaiduPoll, DeviceAuthStart, baidu_browser_auth_url, baidu_poll_device_auth,
    baidu_start_device_auth, clear_baidu_credentials, load_baidu_credentials,
    save_baidu_credentials,
};
pub(crate) use webdav::WebDavRemote;

use crate::error::Result;

/// A remote service storing manifest shards and immutable content-addressed objects.
pub(crate) trait Remote {
    /// Identifies the destination, so moving to another server/folder does not reuse the old baseline.
    fn scope_key(&self) -> String;
    fn test_connection(&mut self) -> Result<()>;
    /// Public metadata of an end-to-end encrypted vault (`vault.json`), or `None` for a plaintext/empty folder.
    fn read_vault_meta(&mut self) -> Result<Option<Vec<u8>>>;
    /// Creates `vault.json`. Only called after confirming the folder contains no unencrypted sync data.
    fn write_vault_meta(&mut self, bytes: &[u8]) -> Result<()>;
    /// Whether any content object exists (including orphan objects whose manifest write failed). Used to refuse
    /// enabling encryption over remnants of plaintext sync.
    fn has_any_objects(&mut self) -> Result<bool>;
    fn list_manifest_shards(&mut self) -> Result<Vec<Vec<u8>>>;
    fn get_object(&mut self, hash: &str) -> Result<Vec<u8>>;
    fn put_object(&mut self, hash: &str, bytes: &[u8]) -> Result<()>;
    fn put_manifest_shard(&mut self, device_id: &str, bytes: &[u8]) -> Result<()>;
}

/// Splits a user-entered folder into safe path segments. Leading/trailing slashes and empty components are ignored;
/// backslashes are treated as separators. `.`/`..`, control characters, very long names and very deep paths are
/// refused rather than sent to a remote service.
pub(crate) fn folder_segments(folder: &str) -> Result<Vec<String>> {
    let normalized = folder.trim().replace('\\', "/");
    if normalized.len() > 512 {
        return Err(crate::error::SyncError::Config(
            "the sync folder path is too long".into(),
        ));
    }
    let mut out = Vec::new();
    for seg in normalized.split('/') {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(crate::error::SyncError::Config(
                "the sync folder must not contain '.' or '..'".into(),
            ));
        }
        if seg.len() > 128 || seg.chars().any(char::is_control) {
            return Err(crate::error::SyncError::Config(
                "a sync folder name is too long or contains control characters".into(),
            ));
        }
        out.push(seg.to_string());
        if out.len() > 16 {
            return Err(crate::error::SyncError::Config(
                "the sync folder is nested too deeply".into(),
            ));
        }
    }
    Ok(out)
}
