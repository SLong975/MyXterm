//! Non-secret sync preferences (`sync.toml` beside `sessions.toml`). Passwords, app secrets and OAuth tokens live
//! in the OS keychain through `myxterm-vault`; they are never written to this file.

use crate::error::{Result, SyncError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Keychain account names. They match `myxterm_vault::valid_id`.
pub const WEBDAV_PASSWORD_ID: &str = "sync.webdav.password";
pub const BAIDU_OAUTH_ID: &str = "sync.baidu.oauth";

/// Which remote service is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SyncProvider {
    #[default]
    Webdav,
    Baidu,
}

impl SyncProvider {
    pub const ALL: [SyncProvider; 2] = [SyncProvider::Webdav, SyncProvider::Baidu];

    pub fn key(self) -> &'static str {
        match self {
            SyncProvider::Webdav => "webdav",
            SyncProvider::Baidu => "baidu",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebDavConfig {
    /// The user's WebDAV collection, e.g. `https://dav.example.com/remote.php/dav/files/me/`.
    pub url: String,
    pub username: String,
    /// A folder below `url` that belongs to MyXterm. Empty means `url` itself.
    pub folder: String,
}

impl Default for WebDavConfig {
    fn default() -> Self {
        WebDavConfig {
            url: String::new(),
            username: String::new(),
            folder: "MyXterm".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BaiduConfig {
    /// AppKey of a Baidu Netdisk Open Platform application. It is a public identifier, not a secret.
    pub app_key: String,
    /// `/apps/<application>` or a folder below it. Relative names are placed below `/apps`.
    pub folder: String,
}

impl Default for BaiduConfig {
    fn default() -> Self {
        BaiduConfig {
            app_key: String::new(),
            folder: "/apps/MyXterm".into(),
        }
    }
}

pub const MIN_INTERVAL_MINS: u16 = 5;
pub const MAX_INTERVAL_MINS: u16 = 24 * 60;
const DEFAULT_INTERVAL_MINS: u16 = 15;

fn default_interval() -> u16 {
    DEFAULT_INTERVAL_MINS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncConfig {
    pub provider: SyncProvider,
    /// End-to-end encryption is enabled/unlocked on this computer for the configured remote folder. Set only after
    /// `unlock_or_enable_encryption` succeeds; syncing an encrypted remote without this flag is refused.
    #[serde(default)]
    pub e2ee: bool,
    /// Sync while MyXterm is running, at the interval below. Off until the user turns it on.
    pub auto_sync: bool,
    #[serde(default = "default_interval")]
    pub interval_mins: u16,
    pub webdav: WebDavConfig,
    pub baidu: BaiduConfig,
}

impl Default for SyncConfig {
    fn default() -> Self {
        SyncConfig {
            provider: SyncProvider::Webdav,
            e2ee: false,
            auto_sync: false,
            interval_mins: DEFAULT_INTERVAL_MINS,
            webdav: WebDavConfig::default(),
            baidu: BaiduConfig::default(),
        }
    }
}

impl SyncConfig {
    /// Clamp values that have a meaningful range. Folders are validated when used, so a half-typed value can still
    /// be saved without losing what the user typed.
    pub fn sanitized(mut self) -> Self {
        self.interval_mins = self
            .interval_mins
            .clamp(MIN_INTERVAL_MINS, MAX_INTERVAL_MINS);
        self.webdav.url = self.webdav.url.trim().to_string();
        self.webdav.username = self.webdav.username.trim().to_string();
        self.webdav.folder = self.webdav.folder.trim().to_string();
        self.baidu.app_key = self.baidu.app_key.trim().to_string();
        self.baidu.folder = self.baidu.folder.trim().to_string();
        self
    }

    /// Whether enough is configured to try a sync. Secrets are checked separately because they live in the keychain.
    pub fn missing_configuration(&self) -> Option<&'static str> {
        match self.provider {
            SyncProvider::Webdav => self.webdav.url.is_empty().then_some("WebDAV server URL"),
            SyncProvider::Baidu => self
                .baidu
                .app_key
                .is_empty()
                .then_some("Baidu Netdisk AppKey"),
        }
    }
}

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync.toml")
}

const CONFIG_HEADER: &str = "# MyXterm sync preferences. Secrets are kept in the OS keychain.\n\n"; // l10n: not-ui text written into the sync config file

/// Reads `sync.toml`. A missing file means the defaults; invalid TOML is reported and never overwritten.
pub fn load_config(data_dir: &Path) -> Result<SyncConfig> {
    let path = config_path(data_dir);
    let Some(bytes) = myxterm_paths::store::read(&path)
        .map_err(|e| SyncError::Local(format!("{}: {e}", path.display())))?
    else {
        return Ok(SyncConfig::default());
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| SyncError::Config("sync.toml is not UTF-8".into()))?;
    toml::from_str::<SyncConfig>(text)
        .map(SyncConfig::sanitized)
        .map_err(|e| SyncError::Config(format!("sync.toml couldn't be read: {e}")))
}

/// Writes only non-secret sync preferences, atomically and privately.
pub fn save_config(data_dir: &Path, config: &SyncConfig) -> Result<()> {
    myxterm_paths::store::ensure_private_dir(data_dir)
        .map_err(|e| SyncError::Local(format!("{}: {e}", data_dir.display())))?;
    let config = config.clone().sanitized();
    let text = toml::to_string_pretty(&config)
        .map_err(|e| SyncError::Config(format!("sync.toml couldn't be written: {e}")))?;
    myxterm_paths::store::write_atomic(
        &config_path(data_dir),
        format!("{CONFIG_HEADER}{text}").as_bytes(),
        true,
    )
    .map_err(|e| SyncError::Local(format!("sync.toml: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_round_trip() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_config(d.path()).unwrap(), SyncConfig::default());
        let cfg = SyncConfig {
            provider: SyncProvider::Baidu,
            e2ee: true,
            auto_sync: true,
            interval_mins: 1,
            webdav: WebDavConfig {
                url: " https://dav.example.com/me ".into(),
                username: " alice ".into(),
                folder: " MyXterm ".into(),
            },
            baidu: BaiduConfig {
                app_key: " key ".into(),
                folder: " Custom ".into(),
            },
        };
        save_config(d.path(), &cfg).unwrap();
        let loaded = load_config(d.path()).unwrap();
        assert_eq!(loaded.provider, SyncProvider::Baidu);
        assert!(loaded.e2ee);
        assert_eq!(loaded.interval_mins, MIN_INTERVAL_MINS);
        assert_eq!(loaded.webdav.url, "https://dav.example.com/me");
        assert_eq!(loaded.baidu.app_key, "key");
        let raw = std::fs::read_to_string(config_path(d.path())).unwrap();
        assert!(!raw.contains("password"));
        assert!(!raw.contains("token"));
    }

    #[test]
    fn invalid_toml_is_reported_not_replaced() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(config_path(d.path()), "not = [toml").unwrap();
        assert!(matches!(load_config(d.path()), Err(SyncError::Config(_))));
        assert_eq!(
            std::fs::read_to_string(config_path(d.path())).unwrap(),
            "not = [toml"
        );
    }
}
