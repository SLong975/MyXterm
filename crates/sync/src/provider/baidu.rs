//! Baidu Netdisk sync adapter.
//!
//! Mirrors the proven flow of SoloMD's open-source sync implementation:
//! - OAuth 2.0 browser (implicit) and device authorization for the user's own Baidu application; tokens and refresh
//!   credentials are stored only in the OS keychain;
//! - `xpan` directory listing and `filemetas` download links;
//! - the official three-step upload (`precreate` → `superfile2` → `create`) with `rtype=3`, which creates missing
//!   parent folders and supports rapid upload. Files are split into 4 MiB blocks with MD5 block lists as required.
//!
//! MyXterm stores its own manifests and objects below `/apps/<folder>` (the app's Netdisk folder). It does not read
//! or write SoloMD's remote data or reuse SoloMD's OAuth application identity.

use super::{Remote, folder_segments};
use crate::config::{BAIDU_OAUTH_ID, BaiduConfig};
use crate::error::{Result, SyncError};
use crate::http::{HttpClient, Method};
use crate::manifest::{MAX_OBJECT_BYTES, MAX_SHARD_BYTES, MAX_SHARDS, valid_device_id, valid_hash};
use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
const LIST_LIMIT: usize = 1000;
const LIST_MAX_PAGES: usize = 8;
const BLOCK_SIZE: usize = 4 * 1024 * 1024;
const DEFAULT_EXPIRES_IN: u64 = 30 * 24 * 60 * 60;

/// The browser authorization URL for the OAuth implicit flow of the user's own Baidu Open Platform application.
/// MyXterm supplies no AppKey of its own. The user signs in on Baidu's page, which redirects to its success page
/// with the access token in the URL fragment; the complete address (or the raw token) is imported by
/// [`BaiduCredentials::import`].
pub fn baidu_browser_auth_url(app_key: &str) -> Result<String> {
    let key = app_key.trim();
    if key.is_empty() {
        return Err(SyncError::Config("Baidu Netdisk AppKey is required".into()));
    }
    Ok(format!(
        "https://openapi.baidu.com/oauth/2.0/authorize?response_type=token&client_id={}&redirect_uri=oob&scope=basic,netdisk&display=page",
        enc(key)
    ))
}

/// Production endpoints. Tests replace these with a local mock server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BaiduEndpoints {
    pub api: String,
    pub pcs: String,
    pub oauth: String,
}

impl Default for BaiduEndpoints {
    fn default() -> Self {
        BaiduEndpoints {
            api: "https://pan.baidu.com".into(),
            pcs: "https://d.pcs.baidu.com".into(),
            oauth: "https://openapi.baidu.com".into(),
        }
    }
}

/// OAuth credentials for Baidu Netdisk. Never printed: `Debug` is redacted and secrets are wiped on drop.
#[derive(Clone, Serialize, Deserialize)]
pub struct BaiduCredentials {
    #[serde(default)]
    app_secret: String,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    /// Unix seconds when the access token expires, if the server gave a lifetime.
    #[serde(default)]
    expires_at: Option<u64>,
}

impl Drop for BaiduCredentials {
    fn drop(&mut self) {
        self.app_secret.zeroize();
        if let Some(t) = self.access_token.as_mut() {
            t.zeroize();
        }
        if let Some(t) = self.refresh_token.as_mut() {
            t.zeroize();
        }
    }
}

impl std::fmt::Debug for BaiduCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaiduCredentials")
            .field(
                "app_secret",
                &if self.app_secret.is_empty() {
                    "unset"
                } else {
                    "***"
                },
            )
            .field("access_token", &self.access_token.as_ref().map(|_| "***"))
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "***"))
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl BaiduCredentials {
    /// Credentials from an access token the user obtained through Baidu's OAuth flow. `expires_in_secs` is optional;
    /// without it MyXterm still refreshes once if the API reports an expired token and a refresh token is present.
    pub fn manual(
        app_secret: String,
        access_token: String,
        refresh_token: Option<String>,
        expires_in_secs: Option<u64>,
    ) -> Self {
        BaiduCredentials {
            app_secret,
            access_token: Some(access_token),
            refresh_token: refresh_token.filter(|s| !s.is_empty()),
            expires_at: expires_in_secs.map(|s| now().saturating_add(s)),
        }
    }

    /// Imports the result of the user application's browser authorization. The input may be the complete redirected
    /// address (with `#access_token=…` or query parameters), a raw access token, or a JSON response carrying
    /// `access_token`. `refresh_override` is the optional value from the separate Refresh token field. Only the
    /// token and its non-secret metadata are kept; unrelated callback parameters such as `session_secret` are
    /// ignored and never stored.
    pub fn import(
        app_secret: String,
        raw_input: &str,
        refresh_override: Option<&str>,
    ) -> Result<Self> {
        let raw = raw_input.trim();
        if raw.is_empty() {
            return Err(SyncError::Auth(
                "no Baidu authorization was provided".into(),
            ));
        }
        let (mut access, mut refresh, mut expires_in) = (None, None, None);
        if raw.starts_with('{') {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(raw) {
                access = json
                    .get("access_token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                refresh = json
                    .get("refresh_token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                expires_in = json.get("expires_in").and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                });
            }
        } else {
            access = oauth_value(raw, "access_token");
            refresh = oauth_value(raw, "refresh_token");
            expires_in = oauth_value(raw, "expires_in").and_then(|s| s.parse().ok());
            // A pasted raw token has no '=' or URL scheme. Whitespace or a URL without access_token is rejected.
            if access.is_none()
                && !raw.contains("://")
                && !raw.contains('=')
                && !raw.chars().any(char::is_whitespace)
            {
                access = Some(raw.to_string());
            }
        }
        let Some(access) = access else {
            return Err(SyncError::Auth(
                "the pasted text is not a Baidu access token or a successful authorization redirect".into(),
            ));
        };
        let refresh = refresh_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(refresh);
        Ok(Self::manual(app_secret, access, refresh, expires_in))
    }

    pub fn authorized(&self) -> bool {
        self.access_token.as_deref().is_some_and(|t| !t.is_empty())
    }

    pub fn can_refresh(&self) -> bool {
        !self.app_secret.is_empty() && self.refresh_token.as_deref().is_some_and(|t| !t.is_empty())
    }

    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }
}

pub fn load_baidu_credentials(
    store: &dyn myxterm_vault::SecretStore,
) -> Result<Option<BaiduCredentials>> {
    let Some(secret) = store.get(BAIDU_OAUTH_ID).map_err(|e| {
        SyncError::Auth(format!(
            "the OS keychain couldn't read Baidu Netdisk credentials: {e}"
        ))
    })?
    else {
        return Ok(None);
    };
    let creds: BaiduCredentials = serde_json::from_slice(secret.expose()).map_err(|_| {
        SyncError::Auth("the stored Baidu Netdisk credentials are damaged; sign in again".into())
    })?;
    Ok(Some(creds))
}

pub fn save_baidu_credentials(
    store: &dyn myxterm_vault::SecretStore,
    creds: &BaiduCredentials,
) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(creds).map_err(|e| {
        SyncError::Auth(format!(
            "Baidu Netdisk credentials couldn't be encoded: {e}"
        ))
    })?);
    store
        .set(
            BAIDU_OAUTH_ID,
            &myxterm_vault::Secret::from_slice(bytes.as_slice()),
        )
        .map_err(|e| {
            SyncError::Auth(format!(
                "the OS keychain couldn't save Baidu Netdisk credentials: {e}"
            ))
        })
}

pub fn clear_baidu_credentials(store: &dyn myxterm_vault::SecretStore) -> Result<()> {
    store.delete(BAIDU_OAUTH_ID).map(|_| ()).map_err(|e| {
        SyncError::Auth(format!(
            "the OS keychain couldn't clear Baidu Netdisk credentials: {e}"
        ))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthStart {
    pub device_code: String,
    pub user_code: String,
    pub verification_url: String,
    pub qrcode_url: Option<String>,
    pub interval: u64,
}

/// Result of one device-authorization poll. Poll no faster than `DeviceAuthStart::interval` seconds.
pub enum BaiduPoll {
    Pending { message: String },
    SlowDown,
    Authorized { credentials: BaiduCredentials },
    Denied { message: String },
}

impl std::fmt::Debug for BaiduPoll {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BaiduPoll::Pending { .. } => f.write_str("Pending"),
            BaiduPoll::SlowDown => f.write_str("SlowDown"),
            BaiduPoll::Authorized { .. } => f.write_str("Authorized(***)"),
            BaiduPoll::Denied { .. } => f.write_str("Denied"),
        }
    }
}

pub fn baidu_start_device_auth(app_key: &str) -> Result<DeviceAuthStart> {
    let client = HttpClient::system()?;
    start_device_auth_with(&client, &BaiduEndpoints::default(), app_key)
}

pub fn baidu_poll_device_auth(
    app_key: &str,
    app_secret: &str,
    device_code: &str,
) -> Result<BaiduPoll> {
    let client = HttpClient::system()?;
    poll_device_auth_with(
        &client,
        &BaiduEndpoints::default(),
        app_key,
        app_secret,
        device_code,
    )
}

fn start_device_auth_with(
    client: &HttpClient,
    ep: &BaiduEndpoints,
    app_key: &str,
) -> Result<DeviceAuthStart> {
    let key = app_key.trim();
    if key.is_empty() {
        return Err(SyncError::Config("Baidu Netdisk AppKey is required".into()));
    }
    let url = format!(
        "{}/oauth/2.0/device/code?response_type=device_code&client_id={}&scope=basic%2Cnetdisk",
        ep.oauth,
        enc(key)
    );
    let resp = client.request(Method::Get, &url, &[], b"", MAX_JSON_BYTES)?;
    let json: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    if let Some(err) = json.get("error").and_then(|v| v.as_str()) {
        let desc = json
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or(err);
        return Err(SyncError::Auth(format!(
            "Baidu Netdisk authorization failed: {desc}"
        )));
    }
    if !resp.is_success() {
        return Err(SyncError::Http(format!(
            "Baidu Netdisk device authorization failed (HTTP {})",
            resp.status
        )));
    }
    let device_code = json
        .get("device_code")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SyncError::Remote("Baidu Netdisk did not return a device code".into()))?;
    let verification_url = json
        .get("verification_url")
        .or_else(|| json.get("verification_uri"))
        .and_then(|v| v.as_str())
        .filter(|s| s.starts_with("https://"))
        .unwrap_or("https://openapi.baidu.com/device")
        .to_string();
    let qrcode_url = json
        .get("qrcode_url")
        .and_then(|v| v.as_str())
        .filter(|s| s.starts_with("https://"))
        .map(str::to_string);
    Ok(DeviceAuthStart {
        device_code: device_code.to_string(),
        user_code: json
            .get("user_code")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        verification_url,
        qrcode_url,
        interval: json
            .get("interval")
            .and_then(|v| v.as_u64())
            .unwrap_or(5)
            .max(1),
    })
}

fn poll_device_auth_with(
    client: &HttpClient,
    ep: &BaiduEndpoints,
    app_key: &str,
    app_secret: &str,
    device_code: &str,
) -> Result<BaiduPoll> {
    let key = app_key.trim();
    let secret = app_secret.trim();
    if key.is_empty() || secret.is_empty() {
        return Err(SyncError::Config(
            "Baidu Netdisk AppKey and SecretKey are required for sign-in".into(),
        ));
    }
    let url = format!(
        "{}/oauth/2.0/token?grant_type=device_token&code={}&client_id={}&client_secret={}",
        ep.oauth,
        enc(device_code.trim()),
        enc(key),
        enc(secret)
    );
    let resp = client.request(Method::Get, &url, &[], b"", MAX_JSON_BYTES)?;
    let json: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    if let Some(token) = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let refresh = json
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let expires_in = json
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_EXPIRES_IN);
        return Ok(BaiduPoll::Authorized {
            credentials: BaiduCredentials {
                app_secret: secret.to_string(),
                access_token: Some(token.to_string()),
                refresh_token: refresh,
                expires_at: Some(now() + expires_in),
            },
        });
    }
    let err = json.get("error").and_then(|v| v.as_str()).unwrap_or("");
    let desc = json
        .get("error_description")
        .and_then(|v| v.as_str())
        .unwrap_or(err);
    match err {
        "authorization_pending" => Ok(BaiduPoll::Pending {
            message: "Waiting for authorization in the browser".into(),
        }),
        "slow_down" => Ok(BaiduPoll::SlowDown),
        "expired_token"
        | "invalid_grant"
        | "access_denied"
        | "invalid_request"
        | "unauthorized_client" => Ok(BaiduPoll::Denied {
            message: if desc.is_empty() {
                "Baidu Netdisk sign-in was denied or expired".into()
            } else {
                format!("Baidu Netdisk sign-in was not completed: {desc}")
            },
        }),
        "" if !resp.is_success() => Err(SyncError::Http(format!(
            "Baidu Netdisk token polling failed (HTTP {})",
            resp.status
        ))),
        _ => Ok(BaiduPoll::Pending {
            message: if desc.is_empty() {
                "Waiting for authorization in the browser".into()
            } else {
                format!("Baidu Netdisk authorization: {desc}")
            },
        }),
    }
}

pub(crate) struct BaiduRemote {
    client: HttpClient,
    ep: BaiduEndpoints,
    app_key: String,
    folder: Vec<String>,
    creds: BaiduCredentials,
    store: Arc<dyn myxterm_vault::SecretStore>,
    scope: String,
}

impl BaiduRemote {
    pub fn new(config: &BaiduConfig, store: Arc<dyn myxterm_vault::SecretStore>) -> Result<Self> {
        let client = HttpClient::system()?;
        Self::with_client(client, &BaiduEndpoints::default(), config, store)
    }

    pub(crate) fn with_client(
        client: HttpClient,
        ep: &BaiduEndpoints,
        config: &BaiduConfig,
        store: Arc<dyn myxterm_vault::SecretStore>,
    ) -> Result<Self> {
        let app_key = config.app_key.trim().to_string();
        if app_key.is_empty() {
            return Err(SyncError::Config("Baidu Netdisk AppKey is required".into()));
        }
        let mut folder = folder_segments(&config.folder)?;
        if folder.is_empty() {
            folder = vec!["apps".into(), "MyXterm".into()];
        } else if folder.first().map(String::as_str) != Some("apps") {
            folder.insert(0, "apps".into());
        }
        let creds = load_baidu_credentials(store.as_ref())?
            .ok_or_else(|| SyncError::Auth("Baidu Netdisk is not signed in".into()))?;
        if !creds.authorized() {
            return Err(SyncError::Auth("Baidu Netdisk is not signed in".into()));
        }
        Ok(BaiduRemote {
            client,
            ep: ep.clone(),
            scope: format!("baidu|{}|{}", ep.api, folder.join("/")),
            app_key,
            folder,
            creds,
            store,
        })
    }

    fn root_path(&self) -> String {
        format!("/{}", self.folder.join("/"))
    }

    fn full_path(&self, rel: &str) -> String {
        format!("{}/{}", self.root_path(), rel.trim_matches('/'))
    }

    fn token(&self) -> Zeroizing<String> {
        Zeroizing::new(self.creds.access_token.clone().unwrap_or_default())
    }

    fn ensure_fresh(&mut self) -> Result<()> {
        if let Some(exp) = self.creds.expires_at
            && exp <= now().saturating_add(60)
        {
            self.refresh()?;
        }
        Ok(())
    }

    fn refresh(&mut self) -> Result<()> {
        if !self.creds.can_refresh() {
            return Err(SyncError::Auth(
                "Baidu Netdisk authorization expired; sign in again".into(),
            ));
        }
        let refresh_token = Zeroizing::new(self.creds.refresh_token.clone().unwrap_or_default());
        let app_secret = Zeroizing::new(self.creds.app_secret.clone());
        let url = format!(
            "{}/oauth/2.0/token?grant_type=refresh_token&refresh_token={}&client_id={}&client_secret={}",
            self.ep.oauth,
            enc(&refresh_token),
            enc(&self.app_key),
            enc(&app_secret)
        );
        let resp = self
            .client
            .request(Method::Get, &url, &[], b"", MAX_JSON_BYTES)?;
        let json: serde_json::Value =
            serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
        let Some(access) = json
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            return Err(SyncError::Auth(
                "Baidu Netdisk authorization expired and couldn't be refreshed; sign in again"
                    .into(),
            ));
        };
        replace_secret(&mut self.creds.access_token, access.to_string());
        if let Some(new_refresh) = json
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            replace_secret(&mut self.creds.refresh_token, new_refresh.to_string());
        }
        let expires_in = json
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(DEFAULT_EXPIRES_IN);
        self.creds.expires_at = Some(now().saturating_add(expires_in));
        save_baidu_credentials(self.store.as_ref(), &self.creds)?;
        Ok(())
    }

    /// Runs `f` with the current token. On a Baidu auth error it refreshes once (if possible) and retries.
    fn with_auth<T>(&mut self, mut f: impl FnMut(&mut Self, &str) -> Result<T>) -> Result<T> {
        self.ensure_fresh()?;
        let token = self.token();
        match f(self, &token) {
            Ok(v) => Ok(v),
            Err(SyncError::Auth(_)) if self.creds.can_refresh() => {
                self.refresh()?;
                let token = self.token();
                match f(self, &token) {
                    Ok(v) => Ok(v),
                    Err(SyncError::Auth(_)) => Err(SyncError::Auth(
                        "Baidu Netdisk rejected the authorization; sign in again".into(),
                    )),
                    Err(e) => Err(e),
                }
            }
            Err(SyncError::Auth(_)) => Err(SyncError::Auth(
                "Baidu Netdisk authorization expired; sign in again".into(),
            )),
            Err(e) => Err(e),
        }
    }

    fn api_url(&self, path_and_query: &str, token: &str) -> String {
        format!(
            "{}{}{}access_token={}",
            self.ep.api,
            path_and_query,
            if path_and_query.contains('?') {
                "&"
            } else {
                "?"
            },
            enc(token)
        )
    }

    fn get_json(&self, url: &str, action: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .request(Method::Get, url, &[], b"", MAX_JSON_BYTES)?;
        parse_api_json(&resp, action)
    }

    fn post_form_json(
        &self,
        url: &str,
        form: &[(&str, &str)],
        action: &str,
    ) -> Result<serde_json::Value> {
        let body = form_body(form);
        let headers = vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        let resp =
            self.client
                .request(Method::Post, url, &headers, body.as_bytes(), MAX_JSON_BYTES)?;
        parse_api_json(&resp, action)
    }

    fn list_page(&self, token: &str, dir: &str, start: usize) -> Result<ListPage> {
        let url = self.api_url(
            &format!(
                "/rest/2.0/xpan/file?method=list&dir={}&start={start}&limit={LIST_LIMIT}",
                enc(dir)
            ),
            token,
        );
        let resp = self
            .client
            .request(Method::Get, &url, &[], b"", MAX_JSON_BYTES)?;
        if matches!(resp.status, 401 | 403) {
            return Err(SyncError::Auth("Baidu Netdisk token was rejected".into()));
        }
        if !resp.is_success() {
            return Err(SyncError::Http(format!(
                "Baidu Netdisk directory listing failed (HTTP {})",
                resp.status
            )));
        }
        let json: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|_| SyncError::Remote("Baidu Netdisk returned invalid JSON".into()))?;
        let errno = json.get("errno").and_then(|v| v.as_i64()).unwrap_or(0);
        if let Some(e) = auth_errno(errno) {
            return Err(e);
        }
        // -9: file or directory does not exist. This is the normal first-run state, not a failure.
        if errno == -9 {
            return Ok(ListPage::Missing);
        }
        if errno != 0 {
            return Err(SyncError::Remote(format!(
                "Baidu Netdisk directory listing failed (errno={errno})"
            )));
        }
        let items = json
            .get("list")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let entries = items
            .iter()
            .filter_map(|item| {
                Some(RemoteEntry {
                    fs_id: item.get("fs_id")?.as_u64()?,
                    name: item.get("server_filename")?.as_str()?.to_string(),
                    is_dir: item.get("isdir").and_then(|v| v.as_u64()).unwrap_or(0) != 0,
                })
            })
            .collect();
        Ok(ListPage::Entries(entries))
    }

    fn list_dir(&self, token: &str, dir: &str) -> Result<Vec<RemoteEntry>> {
        let mut all = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for page in 0..LIST_MAX_PAGES {
            match self.list_page(token, dir, page * LIST_LIMIT)? {
                ListPage::Missing if page == 0 => return Ok(Vec::new()),
                ListPage::Missing => break,
                ListPage::Entries(items) => {
                    let n = items.len();
                    for e in items {
                        if seen.insert(e.fs_id) {
                            all.push(e);
                        }
                    }
                    if n < LIST_LIMIT || all.len() >= LIST_LIMIT * LIST_MAX_PAGES {
                        break;
                    }
                }
            }
        }
        Ok(all)
    }

    fn download_fs_id(&self, token: &str, fs_id: u64) -> Result<Vec<u8>> {
        let meta_url = self.api_url(
            &format!("/rest/2.0/xpan/multimedia?method=filemetas&fsids=[{fs_id}]&dlink=1"),
            token,
        );
        let json = self.get_json(&meta_url, "download link")?;
        let errno = json.get("errno").and_then(|v| v.as_i64()).unwrap_or(0);
        if let Some(e) = auth_errno(errno) {
            return Err(e);
        }
        let dlink = json
            .get("list")
            .and_then(|v| v.as_array())
            .and_then(|a| {
                a.iter()
                    .find(|i| i.get("fs_id").and_then(|v| v.as_u64()) == Some(fs_id))
            })
            .and_then(|i| i.get("dlink"))
            .and_then(|v| v.as_str())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .ok_or_else(|| {
                SyncError::Remote(format!(
                    "Baidu Netdisk has no download link for file {fs_id}"
                ))
            })?;
        let sep = if dlink.contains('?') { '&' } else { '?' };
        let url = format!("{dlink}{sep}access_token={}", enc(token));
        let resp = self.client.request(
            Method::Get,
            &url,
            &[("User-Agent".into(), "pan.baidu.com".into())],
            b"",
            MAX_OBJECT_BYTES,
        )?;
        if matches!(resp.status, 401 | 403) {
            return Err(SyncError::Auth(
                "Baidu Netdisk download was rejected".into(),
            ));
        }
        if !resp.is_success() {
            return Err(SyncError::Http(format!(
                "Baidu Netdisk file download failed (HTTP {})",
                resp.status
            )));
        }
        // The download endpoint can return HTTP 200 with a JSON error for an expired link.
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&resp.body)
            && let Some(errno) = v.get("errno").and_then(|v| v.as_i64())
            && errno != 0
        {
            if let Some(e) = auth_errno(errno) {
                return Err(e);
            }
            return Err(SyncError::Http(format!(
                "Baidu Netdisk file download failed (errno={errno})"
            )));
        }
        Ok(resp.body)
    }

    fn upload_bytes(&self, token: &str, full_path: &str, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::Remote(
                "the file is larger than the sync limit".into(),
            ));
        }
        let chunks: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[][..]]
        } else {
            bytes.chunks(BLOCK_SIZE).collect()
        };
        let block_md5s: Vec<String> = chunks.iter().map(|c| md5_hex(c)).collect();
        let block_list = serde_json::to_string(&block_md5s)
            .map_err(|e| SyncError::Remote(format!("couldn't encode block list: {e}")))?;
        let size = bytes.len().to_string();
        let pre_url = self.api_url("/rest/2.0/xpan/file?method=precreate", token);
        let pre = self.post_form_json(
            &pre_url,
            &[
                ("path", full_path),
                ("size", &size),
                ("isdir", "0"),
                ("autoinit", "1"),
                ("rtype", "3"),
                ("block_list", &block_list),
            ],
            "upload preparation",
        )?;
        check_errno(&pre, "upload preparation")?;
        let uploadid = pre.get("uploadid").and_then(|v| v.as_str()).unwrap_or("");
        let rapid = pre.get("return_type").and_then(|v| v.as_i64()).unwrap_or(1) == 2;
        if !rapid {
            if uploadid.is_empty() {
                return Err(SyncError::Remote(
                    "Baidu Netdisk upload preparation returned no upload id".into(),
                ));
            }
            for (partseq, chunk) in chunks.iter().enumerate() {
                let url = format!(
                    "{}/rest/2.0/pcs/superfile2?method=upload&access_token={}&type=tmpfile&path={}&uploadid={}&partseq={partseq}",
                    self.ep.pcs,
                    enc(token),
                    enc(full_path),
                    enc(uploadid)
                );
                let boundary = multipart_boundary()?;
                let body = multipart_body(&boundary, chunk);
                let content_type = format!("multipart/form-data; boundary={boundary}");
                let resp = self.client.request(
                    Method::Post,
                    &url,
                    &[
                        ("User-Agent".into(), "pan.baidu.com".into()),
                        ("Content-Type".into(), content_type),
                    ],
                    &body,
                    MAX_JSON_BYTES,
                )?;
                if matches!(resp.status, 401 | 403) {
                    return Err(SyncError::Auth("Baidu Netdisk upload was rejected".into()));
                }
                let json: serde_json::Value =
                    serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
                if let Some(code) = json
                    .get("error_code")
                    .and_then(|v| v.as_i64())
                    .filter(|c| *c != 0)
                {
                    if let Some(e) = auth_errno(code) {
                        return Err(e);
                    }
                    return Err(SyncError::Http(format!(
                        "Baidu Netdisk block upload failed (error_code={code})"
                    )));
                }
                if !resp.is_success() {
                    return Err(SyncError::Http(format!(
                        "Baidu Netdisk block upload failed (HTTP {})",
                        resp.status
                    )));
                }
            }
        }
        let create_url = self.api_url("/rest/2.0/xpan/file?method=create", token);
        let created = self.post_form_json(
            &create_url,
            &[
                ("path", full_path),
                ("size", &size),
                ("isdir", "0"),
                ("rtype", "3"),
                ("uploadid", uploadid),
                ("block_list", &block_list),
            ],
            "file creation",
        )?;
        check_errno(&created, "file creation")
    }
}

impl Remote for BaiduRemote {
    fn scope_key(&self) -> String {
        self.scope.clone()
    }

    fn test_connection(&mut self) -> Result<()> {
        let root = self.root_path();
        self.with_auth(|s, token| {
            // A missing app folder is fine: the first upload creates it. Reaching this response with errno 0 or -9
            // already proves the token is accepted.
            s.list_page(token, &root, 0).map(|_| ())
        })
    }

    fn read_vault_meta(&mut self) -> Result<Option<Vec<u8>>> {
        let dir = self.root_path();
        self.with_auth(|s, token| {
            let Some(entry) = s
                .list_dir(token, &dir)?
                .into_iter()
                .find(|e| !e.is_dir && e.name == crate::crypto::VAULT_META_FILE)
            else {
                return Ok(None);
            };
            let bytes = s.download_fs_id(token, entry.fs_id)?;
            if bytes.is_empty() || bytes.len() > 64 * 1024 {
                return Err(SyncError::Remote(
                    "remote vault metadata is empty or too large".into(),
                ));
            }
            Ok(Some(bytes))
        })
    }

    fn write_vault_meta(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > 64 * 1024 {
            return Err(SyncError::Remote("vault metadata is too large".into()));
        }
        let path = self.full_path(crate::crypto::VAULT_META_FILE);
        self.with_auth(|s, token| s.upload_bytes(token, &path, bytes))
    }

    fn has_any_objects(&mut self) -> Result<bool> {
        let dir = self.full_path("objects");
        self.with_auth(|s, token| Ok(s.list_dir(token, &dir)?.into_iter().any(|e| !e.is_dir)))
    }

    fn list_manifest_shards(&mut self) -> Result<Vec<Vec<u8>>> {
        let dir = self.full_path("manifests");
        self.with_auth(|s, token| {
            let mut entries: Vec<RemoteEntry> = s
                .list_dir(token, &dir)?
                .into_iter()
                .filter(|e| !e.is_dir && e.name.strip_suffix(".json").is_some_and(valid_device_id))
                .collect();
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            entries.truncate(MAX_SHARDS);
            let mut out = Vec::with_capacity(entries.len());
            for e in entries {
                let bytes = s.download_fs_id(token, e.fs_id)?;
                if bytes.len() > MAX_SHARD_BYTES {
                    return Err(SyncError::Remote(
                        "a remote manifest shard is too large".into(),
                    ));
                }
                out.push(bytes);
            }
            Ok(out)
        })
    }

    fn get_object(&mut self, hash: &str) -> Result<Vec<u8>> {
        if !valid_hash(hash) {
            return Err(SyncError::Remote("invalid object name".into()));
        }
        let dir = self.full_path("objects");
        self.with_auth(|s, token| {
            let entry = s
                .list_dir(token, &dir)?
                .into_iter()
                .find(|e| !e.is_dir && e.name == hash)
                .ok_or_else(|| {
                    SyncError::Remote(format!("remote object {} is missing", &hash[..12]))
                })?;
            s.download_fs_id(token, entry.fs_id)
        })
    }

    fn put_object(&mut self, hash: &str, bytes: &[u8]) -> Result<()> {
        if !valid_hash(hash) || bytes.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::Remote("invalid object to upload".into()));
        }
        let path = self.full_path(&format!("objects/{hash}"));
        self.with_auth(|s, token| s.upload_bytes(token, &path, bytes))
    }

    fn put_manifest_shard(&mut self, device_id: &str, bytes: &[u8]) -> Result<()> {
        if !valid_device_id(device_id) || bytes.len() > MAX_SHARD_BYTES {
            return Err(SyncError::Remote("invalid manifest shard to upload".into()));
        }
        let path = self.full_path(&format!("manifests/{device_id}.json"));
        self.with_auth(|s, token| s.upload_bytes(token, &path, bytes))
    }
}

enum ListPage {
    Missing,
    Entries(Vec<RemoteEntry>),
}

struct RemoteEntry {
    fs_id: u64,
    name: String,
    is_dir: bool,
}

fn parse_api_json(resp: &crate::http::HttpResponse, action: &str) -> Result<serde_json::Value> {
    if matches!(resp.status, 401 | 403) {
        return Err(SyncError::Auth("Baidu Netdisk token was rejected".into()));
    }
    let json: serde_json::Value =
        serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    if let Some(errno) = json.get("errno").and_then(|v| v.as_i64())
        && let Some(e) = auth_errno(errno)
    {
        return Err(e);
    }
    if let Some(code) = json.get("error_code").and_then(|v| v.as_i64())
        && let Some(e) = auth_errno(code)
    {
        return Err(e);
    }
    if !resp.is_success() {
        return Err(SyncError::Http(format!(
            "Baidu Netdisk {action} failed (HTTP {})",
            resp.status
        )));
    }
    if json.is_null() {
        return Err(SyncError::Remote(format!(
            "Baidu Netdisk {action} returned an unreadable response"
        )));
    }
    Ok(json)
}

fn check_errno(json: &serde_json::Value, action: &str) -> Result<()> {
    let errno = json.get("errno").and_then(|v| v.as_i64()).unwrap_or(-1);
    if let Some(e) = auth_errno(errno) {
        return Err(e);
    }
    if errno != 0 {
        return Err(SyncError::Remote(format!(
            "Baidu Netdisk {action} failed (errno={errno})"
        )));
    }
    Ok(())
}

fn auth_errno(errno: i64) -> Option<SyncError> {
    matches!(errno, -6 | 110 | 111)
        .then(|| SyncError::Auth("Baidu Netdisk token is invalid or expired".into()))
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

/// Percent-encodes one URL query value. `url::form_urlencoded` encodes spaces as `+`, which is valid in queries,
/// but Baidu's signed `path=` parameters are safer with RFC 3986 `%20` encoding.
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Reads one percent-encoded OAuth parameter from a redirected URL fragment/query, a `key=value` fragment, or a
/// JSON-like snippet. Only the named parameter is decoded; unrelated callback values are never retained.
fn oauth_value(input: &str, key: &str) -> Option<String> {
    let marker = format!("{key}=");
    let mut from = 0;
    while let Some(offset) = input[from..].find(&marker) {
        let idx = from + offset;
        let boundary = idx == 0
            || matches!(
                input.as_bytes()[idx - 1],
                b'&' | b'?' | b'#' | b'{' | b'"' | b',' | b' '
            );
        if boundary {
            let tail = &input[idx + marker.len()..];
            let end = tail
                .find(|c: char| {
                    matches!(
                        c,
                        '&' | '#' | ' ' | '"' | '\'' | '\n' | '\r' | '\t' | ',' | '}' | ']'
                    )
                })
                .unwrap_or(tail.len());
            let raw = &tail[..end];
            if !raw.is_empty()
                && let Some(value) = percent_decode(raw)
                && !value.trim().is_empty()
            {
                return Some(value.trim().to_string());
            }
        }
        from = idx + marker.len();
    }
    None
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn md5_hex(bytes: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(bytes);
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn multipart_boundary() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|_| SyncError::Http("couldn't generate upload boundary".into()))?;
    Ok(format!("----MyXtermSync{}", hex(&raw)))
}

fn multipart_body(boundary: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 256);
    out.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"upload.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(bytes);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

fn replace_secret(slot: &mut Option<String>, new: String) {
    if let Some(mut old) = slot.take() {
        old.zeroize();
    }
    *slot = Some(new);
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// A SHA-256 import keeps the dependency explicit for future optional encryption envelopes and lets the provider's
// test suite recompute hashes without another crate.
#[allow(dead_code)]
fn _sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use myxterm_vault::MemoryStore;

    const KEY: &str = "app-key";
    const SECRET: &str = "app-secret";

    struct MockReply {
        status: &'static str,
        body: Vec<u8>,
    }

    impl MockReply {
        fn json(body: impl Into<String>) -> Self {
            MockReply {
                status: "200 OK",
                body: body.into().into_bytes(),
            }
        }
    }

    fn mock(
        routes: impl Fn(&str, &str, &[u8]) -> MockReply + Send + Sync + 'static,
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let routes = Arc::new(routes);
        let h = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                // Non-blocking accept with a small poll keeps the mock independent of the exact request count.
                listener.set_nonblocking(true).unwrap();
                let Ok((mut s, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                };
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buf = [0u8; 8192];
                let mut head_end = 0;
                let mut content_len = 0;
                while let Ok(n) = std::io::Read::read(&mut s, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&buf[..n]);
                    if head_end == 0
                        && let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        head_end = end + 4;
                        let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                        content_len = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                    }
                    if head_end > 0 && data.len() >= head_end + content_len {
                        break;
                    }
                }
                if head_end == 0 {
                    continue;
                }
                let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
                let method = head.split_whitespace().next().unwrap_or("").to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("").to_string();
                let r = routes(&method, &target, &data[head_end..]);
                let mut out = format!("HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", r.status, r.body.len()).into_bytes();
                out.extend_from_slice(&r.body);
                let _ = std::io::Write::write_all(&mut s, &out);
            }
        });
        (format!("http://{addr}"), h)
    }

    fn endpoints(base: &str) -> BaiduEndpoints {
        BaiduEndpoints {
            api: base.into(),
            pcs: base.into(),
            oauth: base.into(),
        }
    }

    #[test]
    fn browser_authorization_uses_only_the_users_app_key() {
        assert!(baidu_browser_auth_url("  ").is_err());
        let url = baidu_browser_auth_url(" my+app/key ").unwrap();
        assert_eq!(
            url,
            "https://openapi.baidu.com/oauth/2.0/authorize?response_type=token&client_id=my%2Bapp%2Fkey&redirect_uri=oob&scope=basic,netdisk&display=page"
        );
    }

    #[test]
    fn browser_redirect_is_imported_with_its_expiry_and_ignores_session_secret() {
        let callback = "https://openapi.baidu.com/oauth/2.0/login_success#access_token=24.ab%2Fcd.123&expires_in=2592000&refresh_token=r%2B1&session_secret=must-not-be-kept";
        let without_secret = BaiduCredentials::import(String::new(), callback, None).unwrap();
        assert_eq!(without_secret.access_token.as_deref(), Some("24.ab/cd.123"));
        assert_eq!(without_secret.refresh_token.as_deref(), Some("r+1"));
        assert!(!without_secret.can_refresh());
        assert!(without_secret.expires_at().unwrap() >= now() + 2_592_000);
        assert!(!format!("{without_secret:?}").contains("must-not-be-kept"));

        let own_app = BaiduCredentials::import("own-secret".into(), callback, None).unwrap();
        assert!(own_app.authorized() && own_app.can_refresh());
        let raw = BaiduCredentials::import(String::new(), "  24.raw-token  ", None).unwrap();
        assert_eq!(raw.access_token.as_deref(), Some("24.raw-token"));
        assert!(raw.expires_at().is_none());
        let json = BaiduCredentials::import(
            "own-secret".into(),
            r#"{"access_token":"json-token","refresh_token":"json-refresh","expires_in":"3600"}"#,
            None,
        )
        .unwrap();
        assert!(json.authorized() && json.can_refresh());
        assert!(json.expires_at().unwrap() >= now() + 3600);
        let formatted = BaiduCredentials::import(
            String::new(),
            r#"{"access_token": "json-token", "expires_in": 3600}"#,
            None,
        )
        .unwrap();
        assert_eq!(formatted.access_token.as_deref(), Some("json-token"));
        assert!(
            BaiduCredentials::import(String::new(), "https://example.invalid/denied", None)
                .is_err()
        );
        assert!(BaiduCredentials::import(String::new(), "", None).is_err());
        assert!(BaiduCredentials::import(String::new(), "token with spaces", None).is_err());
    }

    #[test]
    fn device_authorization_starts_polls_and_stores_tokens() {
        let (base, h) = mock(|method, target, _| {
            assert_eq!(method, "GET");
            assert!(target.contains("client_secret=app-secret") || target.contains("device/code"));
            if target.contains("device/code") {
                MockReply::json(
                    r#"{"device_code":"dev123","user_code":"ABCD","verification_url":"https://openapi.baidu.com/device","qrcode_url":"https://example.com/qr.png","interval":7}"#,
                )
            } else {
                MockReply::json(
                    r#"{"access_token":"access-1","refresh_token":"refresh-1","expires_in":3600}"#,
                )
            }
        });
        let client = HttpClient::for_local_tests();
        let ep = endpoints(&base);
        let start = start_device_auth_with(&client, &ep, KEY).unwrap();
        assert_eq!(start.user_code, "ABCD");
        assert_eq!(start.interval, 7);
        let polled = poll_device_auth_with(&client, &ep, KEY, SECRET, &start.device_code).unwrap();
        let BaiduPoll::Authorized { credentials } = polled else {
            panic!("not authorized")
        };
        assert!(credentials.authorized());
        assert!(credentials.can_refresh());
        let store = MemoryStore::new();
        save_baidu_credentials(&store, &credentials).unwrap();
        let loaded = load_baidu_credentials(&store).unwrap().unwrap();
        assert_eq!(loaded.expires_at(), credentials.expires_at());
        assert!(!format!("{loaded:?}").contains("access-1"));
        clear_baidu_credentials(&store).unwrap();
        assert!(load_baidu_credentials(&store).unwrap().is_none());
        drop(h);
    }

    #[test]
    fn pending_and_denied_polls_are_distinguished() {
        let client = HttpClient::for_local_tests();
        for (body, expected) in [
            (
                r#"{"error":"authorization_pending","error_description":"wait"}"#,
                "pending",
            ),
            (r#"{"error":"slow_down"}"#, "slow"),
            (
                r#"{"error":"access_denied","error_description":"no"}"#,
                "denied",
            ),
        ] {
            let body = body.to_string();
            let (base, h) = mock(move |_, _, _| MockReply::json(body.clone()));
            let p = poll_device_auth_with(&client, &endpoints(&base), KEY, SECRET, "dev").unwrap();
            let got = match p {
                BaiduPoll::Pending { .. } => "pending",
                BaiduPoll::SlowDown => "slow",
                BaiduPoll::Denied { .. } => "denied",
                BaiduPoll::Authorized { .. } => "authorized",
            };
            assert_eq!(got, expected);
            drop(h);
        }
    }

    #[test]
    fn credentials_redact_and_zeroize_on_drop() {
        let c = BaiduCredentials::manual(
            "s3cr3t-value".into(),
            "access-token-value".into(),
            Some("refresh-token-value".into()),
            Some(3600),
        );
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("s3cr3t-value"));
        assert!(!dbg.contains("access-token-value"));
        assert!(!dbg.contains("refresh-token-value"));
        let encoded = serde_json::to_string(&c).unwrap();
        let back: BaiduCredentials = serde_json::from_str(&encoded).unwrap();
        assert!(back.authorized());
        assert_eq!(
            _sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn multipart_wraps_the_block_in_a_file_part() {
        let body = multipart_body("BOUND", b"abc");
        let s = String::from_utf8_lossy(&body);
        assert!(s.starts_with("--BOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"upload.bin\"\r\nContent-Type: application/octet-stream\r\n\r\nabc\r\n--BOUND--\r\n"));
    }

    fn query_map(target: &str) -> std::collections::HashMap<String, String> {
        url::Url::parse(&format!("http://mock{target}"))
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect()
    }

    fn form_map(body: &[u8]) -> std::collections::HashMap<String, String> {
        url::form_urlencoded::parse(body).into_owned().collect()
    }

    type FakeUpload = (String, Vec<(u64, Vec<u8>)>);

    #[derive(Default)]
    struct FakeBaidu {
        next_id: u64,
        next_upload: u64,
        files: std::collections::BTreeMap<String, (u64, Vec<u8>)>,
        uploads: std::collections::HashMap<String, FakeUpload>,
        last_block_list: Option<String>,
    }

    #[test]
    fn xpan_upload_download_list_and_manifest_round_trip() {
        use std::sync::Mutex;
        let state = Arc::new(Mutex::new(FakeBaidu::default()));
        let base_holder = Arc::new(Mutex::new(String::new()));
        let st = state.clone();
        let bh = base_holder.clone();
        let (base, h) = mock(move |method, target, body| {
            let q = query_map(target);
            let base = bh.lock().unwrap().clone();
            let path = target.split('?').next().unwrap_or(target);
            if path == "/rest/2.0/xpan/file" {
                match q.get("method").map(String::as_str) {
                    Some("list") => {
                        let dir = q.get("dir").cloned().unwrap_or_default();
                        let m = st.lock().unwrap();
                        let list: Vec<serde_json::Value> = m
                            .files
                            .iter()
                            .filter(|(p, _)| {
                                p.rsplit_once('/').map(|(d, _)| d) == Some(dir.as_str())
                            })
                            .map(|(p, (id, bytes))| {
                                let name = p.rsplit('/').next().unwrap_or(p);
                                serde_json::json!({"fs_id": id, "server_filename": name, "isdir": 0, "size": bytes.len()})
                            })
                            .collect();
                        if list.is_empty() {
                            return MockReply::json(r#"{"errno":-9,"errmsg":"not found"}"#);
                        }
                        return MockReply::json(
                            serde_json::json!({"errno":0,"list":list}).to_string(),
                        );
                    }
                    Some("precreate") => {
                        let form = form_map(body);
                        let file_path = form.get("path").cloned().unwrap();
                        let mut m = st.lock().unwrap();
                        m.next_upload += 1;
                        let id = format!("upload-{}", m.next_upload);
                        m.last_block_list = form.get("block_list").cloned();
                        m.uploads.insert(id.clone(), (file_path, Vec::new()));
                        return MockReply::json(format!(
                            r#"{{"errno":0,"uploadid":"{id}","return_type":1}}"#
                        ));
                    }
                    Some("create") => {
                        let form = form_map(body);
                        let file_path = form["path"].clone();
                        let upload_id = form["uploadid"].clone();
                        let expected: usize = form["size"].parse().unwrap();
                        let mut m = st.lock().unwrap();
                        let (_, mut chunks) = m.uploads.remove(&upload_id).unwrap();
                        chunks.sort_by_key(|(seq, _)| *seq);
                        let bytes: Vec<u8> = chunks.into_iter().flat_map(|(_, b)| b).collect();
                        assert_eq!(bytes.len(), expected);
                        m.next_id += 1;
                        let id = m.next_id;
                        m.files.insert(file_path.clone(), (id, bytes.clone()));
                        return MockReply::json(format!(
                            r#"{{"errno":0,"fs_id":{id},"path":"{file_path}","size":{},"md5":"{}"}}"#,
                            bytes.len(),
                            md5_hex(&bytes)
                        ));
                    }
                    other => panic!("unexpected xpan method {other:?}"),
                }
            }
            if path == "/rest/2.0/xpan/multimedia"
                && q.get("method").map(String::as_str) == Some("filemetas")
            {
                let raw = q.get("fsids").expect("fsids");
                let id: u64 = raw.trim_matches(['[', ']']).parse().unwrap();
                let m = st.lock().unwrap();
                let exists = m.files.values().any(|(fid, _)| *fid == id);
                if !exists {
                    return MockReply::json(r#"{"errno":0,"list":[]}"#);
                }
                return MockReply::json(
                    serde_json::json!({"errno":0,"list":[{"fs_id":id,"dlink":format!("{base}/dlink/{id}?sign=signed")}]})
                        .to_string(),
                );
            }
            if path == "/rest/2.0/pcs/superfile2" {
                assert_eq!(method, "POST");
                let start = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let end = body
                    .windows(4)
                    .rposition(|w| w == b"\r\n--")
                    .expect("multipart closing boundary");
                let chunk = body[start..end].to_vec();
                let upload_id = q["uploadid"].clone();
                let part_seq: u64 = q["partseq"].parse().unwrap();
                let mut m = st.lock().unwrap();
                m.uploads
                    .get_mut(&upload_id)
                    .expect("upload id")
                    .1
                    .push((part_seq, chunk));
                return MockReply::json(r#"{"md5":"ok","request_id":1}"#);
            }
            if let Some(rest) = path.strip_prefix("/dlink/") {
                assert_eq!(method, "GET");
                assert_eq!(q.get("access_token").map(String::as_str), Some("access-1"));
                assert_eq!(q.get("sign").map(String::as_str), Some("signed"));
                let id: u64 = rest.parse().unwrap();
                let m = st.lock().unwrap();
                let bytes = m
                    .files
                    .values()
                    .find(|(fid, _)| *fid == id)
                    .unwrap()
                    .1
                    .clone();
                return MockReply {
                    status: "200 OK",
                    body: bytes,
                };
            }
            panic!("unexpected Baidu request {method} {target}");
        });
        *base_holder.lock().unwrap() = base.clone();

        let store = Arc::new(MemoryStore::new());
        let creds = BaiduCredentials::manual(
            SECRET.into(),
            "access-1".into(),
            Some("refresh-1".into()),
            Some(3600),
        );
        save_baidu_credentials(store.as_ref(), &creds).unwrap();
        let dyn_store: Arc<dyn myxterm_vault::SecretStore> = store.clone();
        let config = BaiduConfig {
            app_key: KEY.into(),
            folder: "MyXterm".into(),
        };
        let mut remote = BaiduRemote::with_client(
            HttpClient::for_local_tests(),
            &endpoints(&base),
            &config,
            dyn_store,
        )
        .unwrap();
        remote.test_connection().unwrap();
        assert!(remote.list_manifest_shards().unwrap().is_empty());
        assert!(remote.read_vault_meta().unwrap().is_none());
        assert!(!remote.has_any_objects().unwrap());

        let payload = b"[session]\nname = \"lab\"\n";
        let hash = _sha256(payload);
        remote.put_object(&hash, payload).unwrap();
        assert_eq!(remote.get_object(&hash).unwrap(), payload);
        assert!(remote.has_any_objects().unwrap());

        let device = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let shard_bytes =
            br#"{"schema":1,"writer":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","clock":0,"records":{}}"#;
        remote.put_manifest_shard(device, shard_bytes).unwrap();
        let shards = remote.list_manifest_shards().unwrap();
        assert_eq!(shards, vec![shard_bytes.to_vec()]);

        {
            let m = state.lock().unwrap();
            assert!(
                m.uploads.is_empty(),
                "complete upload removed the temporary upload"
            );
            assert_eq!(m.files.len(), 2);
            assert_eq!(m.files[&format!("/apps/MyXterm/objects/{hash}")].1, payload);
            assert_eq!(
                m.files[&format!("/apps/MyXterm/manifests/{device}.json")].1,
                shard_bytes
            );
            assert_eq!(
                m.last_block_list.as_deref(),
                Some(
                    serde_json::to_string(&vec![md5_hex(shard_bytes)])
                        .unwrap()
                        .as_str()
                )
            );
        }
        // Vault metadata lives beside (not inside) the manifests/objects directories and is read back verbatim.
        let meta = br#"{"format":"myxterm-sync-vault","version":1}"#;
        remote.write_vault_meta(meta).unwrap();
        assert_eq!(remote.read_vault_meta().unwrap().unwrap(), meta);
        drop(h);
    }

    #[test]
    fn expired_access_token_is_refreshed_and_persisted_before_sync() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let refreshed = Arc::new(AtomicBool::new(false));
        let r = refreshed.clone();
        let (base, h) = mock(move |method, target, _| {
            assert_eq!(method, "GET");
            if target.contains("grant_type=refresh_token") {
                assert!(target.contains("refresh_token=refresh-old"));
                assert!(target.contains("client_id=app-key"));
                assert!(target.contains("client_secret=app-secret"));
                r.store(true, Ordering::SeqCst);
                return MockReply::json(
                    r#"{"access_token":"access-new","refresh_token":"refresh-new","expires_in":7200}"#,
                );
            }
            assert!(target.contains("method=list"));
            assert!(target.contains("access_token=access-new"));
            assert!(!target.contains("access-old"));
            MockReply::json(r#"{"errno":-9,"errmsg":"not found"}"#)
        });
        let store = Arc::new(MemoryStore::new());
        save_baidu_credentials(
            store.as_ref(),
            &BaiduCredentials::manual(
                SECRET.into(),
                "access-old".into(),
                Some("refresh-old".into()),
                Some(0),
            ),
        )
        .unwrap();
        let dyn_store: Arc<dyn myxterm_vault::SecretStore> = store.clone();
        let config = BaiduConfig {
            app_key: KEY.into(),
            folder: "/apps/MyXterm".into(),
        };
        let mut remote = BaiduRemote::with_client(
            HttpClient::for_local_tests(),
            &endpoints(&base),
            &config,
            dyn_store,
        )
        .unwrap();
        remote.test_connection().unwrap();
        assert!(refreshed.load(Ordering::SeqCst));
        let saved = load_baidu_credentials(store.as_ref()).unwrap().unwrap();
        assert!(saved.authorized());
        assert!(saved.expires_at().unwrap() > now() + 7000);
        let raw = serde_json::to_string(&saved).unwrap();
        assert!(raw.contains("access-new") && raw.contains("refresh-new"));
        drop(h);
    }
}
