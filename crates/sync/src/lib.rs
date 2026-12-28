//! Cross-device sync for MyXterm's portable connection configuration.
//!
//! Design goals, in order:
//! 1. **Never lose a saved host or workspace.** Conflicts preserve both versions: one canonical, one conflict copy.
//! 2. **Never sync secrets.** Only `sessions.toml` and `workspaces.toml` are eligible. Passwords, tokens and app
//!    secrets stay in the OS keychain; `settings.toml`, `credentials.toml`, SSH keys, known hosts, logs, certificate
//!    pins and machine-local state are deliberately outside the allowlist.
//! 3. **Offline-first and convergent.** Each device writes only `manifests/<its-id>.json`; records are ordered by a
//!    Lamport clock and writer id. Content lives in immutable `objects/<sha256>` entries verified after download.
//! 4. **Minimal privilege.** WebDAV is plain HTTP(S) with optional Basic auth against a folder the user chooses;
//!    Baidu Netdisk uses its official OAuth device flow and `xpan` API below the app's own Netdisk directory.
//!
//! The two providers share the engine in [`engine`]; provider protocol code lives in `provider`.

#![forbid(unsafe_code)]

mod config;
mod crypto;
mod engine;
mod error;
mod http;
mod manifest;
mod provider;

pub use config::{
    BAIDU_OAUTH_ID, BaiduConfig, MAX_INTERVAL_MINS, MIN_INTERVAL_MINS, SyncConfig, SyncProvider,
    WEBDAV_PASSWORD_ID, WebDavConfig, config_path, load_config, save_config,
};
pub use crypto::{
    DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEM_KIB, DEFAULT_KDF_PARALLELISM, E2EE_KEY_ID,
    EncryptionSetup, KdfMeta, MAX_PASSPHRASE_BYTES, MIN_PASSPHRASE_CHARS, ProbeEnvelope, SyncKey,
    VAULT_META_FILE, VaultMeta, forget_encryption_key, unlock_or_enable_encryption,
    validate_new_passphrase,
};
pub use engine::{
    ConflictKind, SyncConflict, SyncReport, SyncStatus, last_status, save_webdav_password,
    sync_now, test_connection,
};
pub use error::{Result, SyncError};
pub use manifest::DOCUMENTS;
pub use provider::{
    BaiduCredentials, BaiduPoll, DeviceAuthStart, baidu_browser_auth_url, baidu_poll_device_auth,
    baidu_start_device_auth, clear_baidu_credentials, load_baidu_credentials,
    save_baidu_credentials,
};
