//! User-facing sync errors. Every message is safe to show: request URLs (which can carry Baidu's access token),
//! Authorization headers, passwords and token values never enter an error.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// The configuration is incomplete or invalid.
    Config(String),
    /// A provider rejected the credentials, or they expired and could not be refreshed.
    Auth(String),
    /// The remote service could not be reached or answered unexpectedly.
    Http(String),
    /// A remote object or manifest is malformed or failed its integrity check.
    Remote(String),
    /// A local MyXterm file could not be read or written.
    Local(String),
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::Config(m) => write!(f, "sync configuration: {m}"),
            SyncError::Auth(m) => write!(f, "authorization failed: {m}"),
            SyncError::Http(m) => write!(f, "network error: {m}"),
            SyncError::Remote(m) => write!(f, "remote sync data: {m}"),
            SyncError::Local(m) => write!(f, "local file: {m}"),
        }
    }
}

impl std::error::Error for SyncError {}

pub type Result<T> = std::result::Result<T, SyncError>;
