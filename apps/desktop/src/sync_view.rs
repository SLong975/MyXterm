//! Settings › Sync: optional cross-device sync of saved hosts and workspaces through WebDAV or Baidu Netdisk.
//!
//! Network and keychain work run on a dedicated worker thread. Only the non-secret `sync.toml` is persisted by the
//! UI; passwords, app secrets and OAuth tokens go straight from the masked fields to the OS keychain on the worker.
//! When a sync pulls sessions or workspaces, the in-memory stores are reloaded on the UI thread so a later save
//! cannot overwrite what arrived from another device.

use crate::assets::icon;
use crate::secure_input::SecureInput;
use crate::text_input::TextInput;
use crate::theme::{self, c, color, size};
use crate::workspace::{ButtonKind, Workspace};
use futures::channel::oneshot;
use gpui::{AnyElement, Context, Entity, FontWeight, Subscription, Window, div, prelude::*, px};
use myxterm_l10n::tr;
use myxterm_sync::{
    BaiduCredentials, BaiduPoll, ConflictKind, EncryptionSetup, MIN_PASSPHRASE_CHARS, SyncConfig,
    SyncError, SyncProvider, SyncReport, SyncStatus,
};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Help under the automatic interval field.
fn interval_hint() -> String {
    tr!(
        "Auto sync runs while MyXterm is open, between {min} and {max} minutes. Saving happens automatically after each change; changes from other devices arrive at the next sync.",
        min = myxterm_sync::MIN_INTERVAL_MINS,
        max = myxterm_sync::MAX_INTERVAL_MINS
    )
}

pub(super) fn sync_query_matches(query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    // l10n: not-ui search words across languages
    let hay = "sync synchronization webdav baidu netdisk cloud backup 同步 百度 网盘 备份 跨设备";
    q.split_whitespace().all(|w| hay.contains(w))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Auto,
    Manual,
    Test,
    SaveTokens,
    ClearTokens,
    Encrypt,
    ForgetKey,
    BaiduStart,
    BaiduAuth,
}

impl JobKind {
    fn label(self) -> &'static str {
        match self {
            JobKind::Auto | JobKind::Manual => tr!(ctx = "sync status", "Syncing…"),
            JobKind::Test => tr!("Testing the connection…"),
            JobKind::SaveTokens => tr!("Saving Baidu Netdisk credentials in the OS keychain…"),
            JobKind::ClearTokens => tr!("Clearing Baidu Netdisk credentials…"),
            JobKind::Encrypt => tr!("Deriving the encryption key and checking the remote vault…"),
            JobKind::ForgetKey => tr!("Removing the encryption key from the OS keychain…"),
            JobKind::BaiduStart => tr!("Requesting a Baidu Netdisk authorization code…"),
            JobKind::BaiduAuth => tr!("Waiting for Baidu Netdisk authorization in the browser…"),
        }
    }
}

enum ExecOutcome {
    Synced(SyncReport),
    Tested,
    TokensSaved,
    TokensCleared,
    EncryptionEnabled,
    EncryptionUnlocked,
    EncryptionCleared,
}

struct PendingBaiduLogin {
    app_key: String,
    app_secret: Zeroizing<String>,
    device_code: String,
    user_code: String,
    verification_url: String,
    interval: u64,
}

/// Where an action's immediate feedback belongs. Encryption and browser sign-in need their outcome shown beside the
/// button that started the work: the general sync status lives at the bottom of a long scrolling settings page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionArea {
    Encryption,
    BaiduLogin,
    BaiduTokens,
}

#[derive(Debug, Clone)]
struct ActionMessage {
    area: ActionArea,
    is_error: bool,
    text: String,
}

/// The masked inputs, created the first time Settings opens and kept for this window's life.
pub(super) struct SyncInputs {
    webdav_url: Entity<TextInput>,
    webdav_username: Entity<TextInput>,
    webdav_password: Entity<SecureInput>,
    webdav_folder: Entity<TextInput>,
    baidu_app_key: Entity<TextInput>,
    baidu_app_secret: Entity<SecureInput>,
    baidu_access_token: Entity<SecureInput>,
    baidu_refresh_token: Entity<SecureInput>,
    baidu_folder: Entity<TextInput>,
    interval: Entity<TextInput>,
    e2ee_passphrase: Entity<SecureInput>,
    e2ee_confirm: Entity<SecureInput>,
}

/// Sync state owned by one window. The persisted baseline lives in `<config>/sync/state.json` in the sync crate.
pub(super) struct SyncUi {
    pub(super) config: SyncConfig,
    inputs: Option<SyncInputs>,
    status: Option<SyncStatus>,
    last_report: Option<SyncReport>,
    busy: Option<JobKind>,
    error: Option<String>,
    notice: Option<String>,
    test_result: Option<std::result::Result<String, String>>,
    save_error: Option<String>,
    baidu_auth: Option<PendingBaiduLogin>,
    action_message: Option<ActionMessage>,
    timer: Option<gpui::Task<()>>,
    job: Option<gpui::Task<()>>,
    started: bool,
    _subs: Vec<Subscription>,
}

impl SyncUi {
    pub(super) fn new() -> SyncUi {
        if std::env::var_os("MYXTERM_DEMO").is_some() {
            // Demo mode uses an invented inventory and must never read or write real sync configuration/baselines.
            return SyncUi {
                config: SyncConfig::default(),
                inputs: None,
                status: None,
                last_report: None,
                busy: None,
                error: None,
                notice: None,
                test_result: None,
                save_error: None,
                baidu_auth: None,
                action_message: None,
                timer: None,
                job: None,
                started: true,
                _subs: Vec::new(),
            };
        }
        let (config, error) = match myxterm_paths::config_dir() {
            Some(dir) => match myxterm_sync::load_config(&dir) {
                Ok(c) => (c, None),
                Err(e) => (SyncConfig::default(), Some(e.to_string())),
            },
            None => (
                SyncConfig::default(),
                Some(tr!("MyXterm has no configuration folder.").into()),
            ),
        };
        let status = myxterm_paths::config_dir().and_then(|d| myxterm_sync::last_status(&d));
        let last_report = status.as_ref().and_then(|s| s.last_report.clone());
        SyncUi {
            config,
            inputs: None,
            status,
            last_report,
            busy: None,
            error,
            notice: None,
            test_result: None,
            save_error: None,
            baidu_auth: None,
            action_message: None,
            timer: None,
            job: None,
            started: false,
            _subs: Vec::new(),
        }
    }
}

fn sync_store() -> Arc<dyn myxterm_vault::SecretStore> {
    Arc::from(myxterm_vault::platform_store())
}

fn sync_worker<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
) -> oneshot::Receiver<T> {
    let (tx, rx) = oneshot::channel();
    let _ = std::thread::Builder::new()
        .name("myxterm-sync".into())
        .spawn(move || {
            let _ = tx.send(job());
        });
    rx
}

fn worker_lost() -> String {
    tr!("The sync task stopped unexpectedly; nothing else was changed.").to_string()
}

fn sync_time(timestamp: u64) -> String {
    jiff::Timestamp::from_second(timestamp as i64)
        .ok()
        .map(|t| {
            t.to_zoned_datetime(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

fn report_line(report: &SyncReport) -> String {
    let mut parts = Vec::new();
    if !report.uploaded.is_empty() {
        parts.push(tr!("Uploaded: {n}", n = report.uploaded.len()).to_string());
    }
    if !report.downloaded.is_empty() {
        parts.push(tr!("Downloaded: {n}", n = report.downloaded.len()).to_string());
    }
    if !report.deleted_remotely.is_empty() {
        parts.push(tr!("Deletions sent: {n}", n = report.deleted_remotely.len()).to_string());
    }
    if !report.deleted_locally.is_empty() {
        parts.push(tr!("Deletions received: {n}", n = report.deleted_locally.len()).to_string());
    }
    if !report.conflicts.is_empty() {
        parts.push(tr!("Conflicts preserved: {n}", n = report.conflicts.len()).to_string());
    }
    if parts.is_empty() {
        tr!("Everything is up to date.").to_string()
    } else {
        parts.join(" · ")
    }
}

fn conflict_label(kind: ConflictKind) -> &'static str {
    match kind {
        ConflictKind::RemoteKeptLocalBackedUp => tr!(
            "The cloud version was kept; this computer's older version was saved as a conflict copy."
        ),
        ConflictKind::LocalKeptRemoteBackedUp => tr!(
            "This computer's version was kept; the other device's version was saved as a conflict copy."
        ),
        ConflictKind::LocalUpdateSupersededByRemote => tr!(
            "Another device also changed this file at the same time; its version won and this computer's earlier version was saved as a conflict copy."
        ),
        ConflictKind::LocalDeletedRemoteKept => tr!(
            "A file deleted here was changed on another device; the newer cloud version was restored."
        ),
        ConflictKind::LocalRestoredAfterRemoteDelete => tr!(
            "This computer changed a file that another device deleted; the local version was uploaded again."
        ),
        ConflictKind::RemoteDeletionBackedUp => {
            tr!("Another device deleted this file; a copy was saved here before removing it.")
        }
    }
}

fn sync_field<C: IntoElement>(label: &'static str, hint: Option<String>, control: C) -> AnyElement {
    let mut col = div()
        .flex()
        .flex_col()
        .gap_1()
        .min_w_0()
        .child(
            div()
                .text_size(px(size::UI_SECONDARY))
                .font_weight(FontWeight::MEDIUM)
                .text_color(c(color::TEXT))
                .child(label),
        )
        .child(control);
    if let Some(hint) = hint {
        col = col.child(
            div()
                .text_size(px(size::UI_SECONDARY))
                .text_color(c(color::TEXT_TERTIARY))
                .child(hint),
        );
    }
    col.into_any_element()
}

fn sync_toggle_auto(ws: &mut Workspace, _window: &mut Window, cx: &mut Context<Workspace>) {
    let on = !ws.sync.config.auto_sync;
    ws.sync_set_auto(on, cx);
}

impl Workspace {
    /// Creates the settings fields once. Called from `open_settings` before the page is drawn.
    pub(super) fn sync_ensure_inputs(&mut self, cx: &mut Context<Self>) {
        if self.sync.inputs.is_some() {
            return;
        }
        let cfg = self.sync.config.clone();
        let url = cx.new(|cx| {
            TextInput::new("https://dav.example.com/dav/", &cfg.webdav.url, cx)
                .mono()
                .first_line_paste()
                .max_len(2048)
                .accessible(
                    tr!("WebDAV server URL"),
                    tr!("The WebDAV collection MyXterm stores its sync folder in"),
                )
        });
        let username = cx.new(|cx| {
            TextInput::new(
                tr!(ctx = "sync settings", "WebDAV username"),
                &cfg.webdav.username,
                cx,
            )
            .first_line_paste()
            .max_len(512)
            .accessible(
                tr!(ctx = "sync settings", "WebDAV username"),
                tr!("Sent with HTTP Basic authentication"),
            )
        });
        let webdav_password = cx.new(|cx| {
            SecureInput::new(tr!("Stored password is kept if this is left empty"), cx).accessible(
                tr!("WebDAV password"),
                tr!("Saved only in the OS keychain; never in sync.toml or the remote sync folder"),
            )
        });
        let webdav_folder = cx.new(|cx| {
            TextInput::new("MyXterm", &cfg.webdav.folder, cx)
                .mono()
                .first_line_paste()
                .max_len(512)
                .accessible(
                    tr!("WebDAV sync folder"),
                    tr!("A folder under the server URL"),
                )
        });
        let baidu_app_key = cx.new(|cx| {
            TextInput::new(
                tr!("AppKey from the Baidu Netdisk Open Platform"),
                &cfg.baidu.app_key,
                cx,
            )
            .first_line_paste()
            .max_len(256)
            .accessible(
                tr!("Baidu Netdisk AppKey"),
                tr!("The public AppKey of your OAuth application"),
            )
        });
        let baidu_app_secret = cx.new(|cx| {
            SecureInput::new(tr!("SecretKey (never stored in sync.toml)"), cx).accessible(
                tr!("Baidu Netdisk SecretKey"),
                tr!("Kept only in the OS keychain or in memory during sign-in"),
            )
        });
        let baidu_access_token = cx.new(|cx| {
            SecureInput::new(tr!(ctx = "sync settings", "Authorization URL or access token"), cx).accessible(
                tr!("Baidu authorization URL or access token"),
                tr!("After authorizing your own Baidu application in the browser, paste the full address bar URL here, or only the access token. Stored only in the OS keychain."),
            )
        });
        let baidu_refresh_token = cx.new(|cx| {
            SecureInput::new(tr!("Refresh token (optional)"), cx).accessible(
                tr!("Baidu Netdisk refresh token"),
                tr!("Lets MyXterm renew an expired access token; stored only in the OS keychain"),
            )
        });
        let baidu_folder = cx.new(|cx| {
            TextInput::new("/apps/MyXterm", &cfg.baidu.folder, cx)
                .mono()
                .first_line_paste()
                .max_len(512)
                .accessible(
                    tr!("Baidu Netdisk sync folder"),
                    tr!("A folder under /apps for this application"),
                )
        });
        let e2ee_passphrase = cx.new(|cx| {
            SecureInput::new(tr!(ctx = "sync settings", "Encryption passphrase"), cx).accessible(
                tr!(ctx = "sync settings", "Encryption passphrase"),
                tr!("At least 8 characters for a new vault; the same passphrase unlocks the vault on other computers"),
            )
        });
        let e2ee_confirm = cx.new(|cx| {
            SecureInput::new(tr!("Repeat passphrase"), cx).accessible(
                tr!("Repeat encryption passphrase"),
                tr!("Type the new passphrase again to rule out a typing mistake"),
            )
        });
        let interval = cx.new(|cx| {
            TextInput::new("15", &cfg.interval_mins.to_string(), cx)
                .first_line_paste()
                .max_len(4)
                .accessible(
                    tr!("Automatic sync interval"),
                    tr!("Minutes between automatic syncs"),
                )
        });

        let mut subs = Vec::new();
        subs.push(
            cx.subscribe(&url, |ws, input, _: &crate::text_input::InputEvent, cx| {
                ws.sync_destination_changed(cx);
                ws.sync.config.webdav.url = input.read(cx).text();
                ws.sync_persist(cx);
            }),
        );
        subs.push(cx.subscribe(
            &username,
            |ws, input, _: &crate::text_input::InputEvent, cx| {
                ws.sync_destination_changed(cx);
                ws.sync.config.webdav.username = input.read(cx).text();
                ws.sync_persist(cx);
            },
        ));
        subs.push(cx.subscribe(
            &webdav_folder,
            |ws, input, _: &crate::text_input::InputEvent, cx| {
                ws.sync_destination_changed(cx);
                ws.sync.config.webdav.folder = input.read(cx).text();
                ws.sync_persist(cx);
            },
        ));
        subs.push(cx.subscribe(
            &baidu_app_key,
            |ws, input, _: &crate::text_input::InputEvent, cx| {
                ws.sync_destination_changed(cx);
                ws.sync.config.baidu.app_key = input.read(cx).text();
                ws.sync_persist(cx);
            },
        ));
        subs.push(cx.subscribe(
            &baidu_folder,
            |ws, input, _: &crate::text_input::InputEvent, cx| {
                ws.sync_destination_changed(cx);
                ws.sync.config.baidu.folder = input.read(cx).text();
                ws.sync_persist(cx);
            },
        ));
        subs.push(cx.subscribe(
            &interval,
            |ws, input, _: &crate::text_input::InputEvent, cx| {
                let text = input.read(cx).text();
                if let Ok(n) = text.trim().parse::<u16>()
                    && (myxterm_sync::MIN_INTERVAL_MINS..=myxterm_sync::MAX_INTERVAL_MINS)
                        .contains(&n)
                {
                    ws.sync.config.interval_mins = n;
                    ws.sync_persist(cx);
                }
            },
        ));
        self.sync.inputs = Some(SyncInputs {
            webdav_url: url,
            webdav_username: username,
            webdav_password,
            webdav_folder,
            baidu_app_key,
            baidu_app_secret,
            baidu_access_token,
            baidu_refresh_token,
            baidu_folder,
            interval,
            e2ee_passphrase,
            e2ee_confirm,
        });
        self.sync._subs = subs;
    }

    fn sync_persist(&mut self, cx: &mut Context<Self>) {
        self.sync.save_error = match myxterm_paths::config_dir() {
            Some(dir) => myxterm_sync::save_config(&dir, &self.sync.config)
                .err()
                .map(|e| e.to_string()),
            None => Some(tr!("MyXterm has no configuration folder.").to_string()),
        };
        cx.notify();
    }

    fn sync_set_auto(&mut self, on: bool, cx: &mut Context<Self>) {
        self.sync.config.auto_sync = on;
        self.sync_persist(cx);
        if on {
            self.sync_arm_timer(true, cx);
        } else {
            self.sync.timer = None;
        }
    }

    /// Changing the provider, server, remote folder or account changes the encryption key's destination binding.
    /// Drop the local "unlocked" state so the old key is never assumed to belong to the new destination. The keychain
    /// item itself stays bound and is simply ignored until this computer unlocks the new destination.
    fn sync_destination_changed(&mut self, cx: &mut Context<Self>) {
        if self.sync.config.e2ee {
            self.sync.config.e2ee = false;
            self.sync.config.auto_sync = false;
            self.sync.timer = None;
            self.sync.error = None;
            self.sync.notice = Some(
                tr!("The remote destination changed. Enter the encryption passphrase again to unlock or enable end-to-end encryption.")
                    .to_string(),
            );
            cx.notify();
        }
    }

    fn sync_select_provider(&mut self, provider: SyncProvider, cx: &mut Context<Self>) {
        if self.sync.config.provider != provider {
            self.sync_destination_changed(cx);
            self.sync.config.provider = provider;
            self.sync.test_result = None;
            self.sync.error = None;
            self.sync.notice = None;
            self.sync_persist(cx);
        }
    }

    /// Called after the first frame. Automatic sync is opt-in and starts a few seconds after launch, then every
    /// configured number of minutes while the app remains open.
    pub(super) fn sync_after_first_frame(&mut self, cx: &mut Context<Self>) {
        if self.sync.started {
            return;
        }
        self.sync.started = true;
        if self.sync.config.auto_sync && !self.demo {
            self.sync_arm_timer(true, cx);
        }
    }

    fn sync_arm_timer(&mut self, first: bool, cx: &mut Context<Self>) {
        self.sync.timer = None;
        if !self.sync.config.auto_sync {
            return;
        }
        let wait = if first {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(self.sync.config.interval_mins as u64 * 60)
        };
        self.sync.timer = Some(cx.spawn(async move |ws, cx| {
            cx.background_executor().timer(wait).await;
            let _ = ws.update(cx, |ws, cx| ws.sync_timer_fired(cx));
        }));
    }

    fn sync_timer_fired(&mut self, cx: &mut Context<Self>) {
        self.sync.timer = None;
        if !self.sync.config.auto_sync {
            return;
        }
        if self.sync.busy.is_some() {
            self.sync_arm_timer(false, cx);
            return;
        }
        if self.editor.is_some() {
            // Never replace the store underneath an open session editor; try again at the next interval.
            self.sync_arm_timer(false, cx);
            return;
        }
        self.sync_exec(JobKind::Auto, cx);
    }

    fn sync_take_webdav_password(&mut self, cx: &mut Context<Self>) -> Option<Zeroizing<String>> {
        let input = self.sync.inputs.as_ref()?.webdav_password.clone();
        let password = input.update(cx, |field, cx| {
            if field.is_empty() {
                None
            } else {
                Some(field.take_zeroizing(cx))
            }
        });
        if password.is_some() {
            self.sync.test_result = None;
        }
        password
    }

    /// Manual "Sync now" from the settings card.
    pub(super) fn sync_run_now(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        if self.demo {
            self.sync.error = Some(tr!("Sync is unavailable in demo mode.").to_string());
            cx.notify();
            return;
        }
        if self.editor.is_some() {
            self.sync.error = Some(tr!("Close the session editor before syncing.").to_string());
            cx.notify();
            return;
        }
        self.sync_exec(JobKind::Manual, cx);
    }

    fn sync_run_test(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        self.sync_exec(JobKind::Test, cx);
    }

    fn sync_exec(&mut self, kind: JobKind, cx: &mut Context<Self>) {
        if self.demo {
            self.sync.error = Some(tr!("Sync is unavailable in demo mode.").to_string());
            cx.notify();
            return;
        }
        let Some(dir) = myxterm_paths::config_dir() else {
            self.sync.error = Some(tr!("MyXterm has no configuration folder.").to_string());
            cx.notify();
            return;
        };
        let test = kind == JobKind::Test;
        let config = self.sync.config.clone().sanitized();
        let password = if config.provider == SyncProvider::Webdav {
            self.sync_take_webdav_password(cx)
        } else {
            None
        };
        let rx = sync_worker(move || -> std::result::Result<ExecOutcome, String> {
            let store = sync_store();
            if let Some(password) = password {
                myxterm_sync::save_webdav_password(store.as_ref(), &config.webdav, &password)
                    .map_err(|e| e.to_string())?;
            }
            if test {
                myxterm_sync::test_connection(&config, store)
                    .map(|_| ExecOutcome::Tested)
                    .map_err(|e| e.to_string())
            } else {
                myxterm_sync::sync_now(&config, &dir, store)
                    .map(ExecOutcome::Synced)
                    .map_err(|e| e.to_string())
            }
        });
        self.sync.busy = Some(kind);
        self.sync.error = None;
        self.sync.notice = None;
        self.sync.test_result = None;
        self.sync.job = Some(cx.spawn(async move |ws, cx| {
            let outcome = rx.await.unwrap_or_else(|_| Err(worker_lost()));
            let _ = ws.update(cx, |ws, cx| ws.sync_exec_done(kind, outcome, cx));
        }));
        cx.notify();
    }

    fn sync_exec_done(
        &mut self,
        kind: JobKind,
        outcome: std::result::Result<ExecOutcome, String>,
        cx: &mut Context<Self>,
    ) {
        self.sync.busy = None;
        match (kind, outcome) {
            (JobKind::Test, Ok(ExecOutcome::Tested)) => {
                self.sync.test_result = Some(Ok(tr!("Connection succeeded.").to_string()));
            }
            (JobKind::SaveTokens, Ok(ExecOutcome::TokensSaved)) => {
                self.set_sync_action_notice(
                    ActionArea::BaiduTokens,
                    tr!("Baidu Netdisk credentials were saved in the OS keychain."),
                );
            }
            (JobKind::ClearTokens, Ok(ExecOutcome::TokensCleared)) => {
                self.set_sync_action_notice(
                    ActionArea::BaiduTokens,
                    tr!("Baidu Netdisk credentials were removed from the OS keychain."),
                );
            }
            (JobKind::Encrypt, Ok(ExecOutcome::EncryptionEnabled)) => {
                self.sync.config.e2ee = true;
                self.sync_persist(cx);
                let message = tr!("End-to-end encryption is enabled. Press Sync now to upload the first encrypted files; other computers need the same passphrase to unlock them.")
                    .to_string();
                self.set_sync_action_notice(ActionArea::Encryption, message.clone());
                self.sync.notice = Some(message);
            }
            (JobKind::Encrypt, Ok(ExecOutcome::EncryptionUnlocked)) => {
                self.sync.config.e2ee = true;
                self.sync_persist(cx);
                let message = tr!("The encrypted sync folder is unlocked on this computer. Press Sync now to receive or update encrypted files.")
                    .to_string();
                self.set_sync_action_notice(ActionArea::Encryption, message.clone());
                self.sync.notice = Some(message);
            }
            (JobKind::ForgetKey, Ok(ExecOutcome::EncryptionCleared)) => {
                self.sync.config.e2ee = false;
                self.sync.config.auto_sync = false;
                self.sync.timer = None;
                self.sync_persist(cx);
                let message = tr!("The encryption key was removed from this computer's OS keychain. The remote folder stays encrypted; enter the passphrase again to unlock it.")
                    .to_string();
                self.set_sync_action_notice(ActionArea::Encryption, message.clone());
                self.sync.notice = Some(message);
            }
            (_, Ok(ExecOutcome::Synced(report))) => {
                self.sync.status =
                    myxterm_paths::config_dir().and_then(|d| myxterm_sync::last_status(&d));
                self.sync.last_report = Some(report.clone());
                self.sync_reload_after(&report);
            }
            (JobKind::Test, Err(e)) => {
                self.sync.test_result = Some(Err(e));
            }
            (JobKind::Encrypt | JobKind::ForgetKey, Err(e)) => {
                self.set_sync_action_error(ActionArea::Encryption, e);
            }
            (JobKind::SaveTokens | JobKind::ClearTokens, Err(e)) => {
                self.set_sync_action_error(ActionArea::BaiduTokens, e);
            }
            (_, Err(e)) => {
                self.sync.error = Some(e);
            }
            _ => {}
        }
        if self.sync.config.auto_sync && matches!(kind, JobKind::Auto | JobKind::Manual) {
            self.sync_arm_timer(false, cx);
        }
        cx.notify();
    }

    /// Makes pulled sessions/workspaces visible to this running window without restarting.
    fn sync_reload_after(&mut self, report: &SyncReport) {
        let pulled = |doc: &str| {
            report.downloaded.iter().any(|d| d == doc)
                || report.deleted_locally.iter().any(|d| d == doc)
        };
        if pulled("sessions.toml") {
            let Some(dir) = myxterm_paths::config_dir() else {
                return;
            };
            match myxterm_sessions::Store::load(dir.join("sessions.toml")) {
                Ok(mut store) => {
                    if let Err(why) = myxterm_sessions::data_writable() {
                        store.lock(why);
                    }
                    self.store = Some(store);
                    if let Some(selected) = &self.selected
                        && self
                            .store
                            .as_ref()
                            .is_some_and(|s| s.get(selected).is_none())
                    {
                        self.selected = None;
                    }
                    self.safety_seen = None;
                    self.usage_seen = None;
                    self.refresh_tree();
                }
                Err(e) => {
                    self.sync.error = Some(tr!(
                        "Synced sessions arrived, but couldn't be reloaded ({e}). Restart MyXterm to use them.",
                        e = e
                    ).to_string());
                }
            }
        }
        if pulled("workspaces.toml") {
            // Lazy-loaded: dropping the cache makes the next Workspaces operation read the synced file.
            self.wsp.forget_loaded();
        }
    }

    fn sync_save_baidu_tokens(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        self.clear_sync_action(ActionArea::BaiduTokens);
        let (secret_input, access_input, refresh_input) = {
            let Some(inputs) = self.sync.inputs.as_ref() else {
                return;
            };
            (
                inputs.baidu_app_secret.clone(),
                inputs.baidu_access_token.clone(),
                inputs.baidu_refresh_token.clone(),
            )
        };
        if access_input.read(cx).is_empty() {
            self.set_sync_action_error(
                ActionArea::BaiduTokens,
                tr!("Authorize your own Baidu application in the browser, then paste the complete redirected URL or the access token here."),
            );
            cx.notify();
            return;
        }
        let app_secret = secret_input.update(cx, |f, cx| f.take_zeroizing(cx));
        let access = access_input.update(cx, |f, cx| f.take_zeroizing(cx));
        let refresh = refresh_input.update(cx, |f, cx| f.take_zeroizing(cx));
        let rx = sync_worker(move || -> std::result::Result<ExecOutcome, String> {
            let store = sync_store();
            let creds = BaiduCredentials::import(
                app_secret.as_str().to_string(),
                access.as_str(),
                (!refresh.is_empty()).then(|| refresh.as_str()),
            )
            .map_err(|_| {
                tr!("That is not a valid Baidu authorization result. Copy the entire address from the browser after approval, or paste only the access token.")
                    .to_string()
            })?;
            myxterm_sync::save_baidu_credentials(store.as_ref(), &creds)
                .map(|_| ExecOutcome::TokensSaved)
                .map_err(|e| e.to_string())
        });
        self.sync.busy = Some(JobKind::SaveTokens);
        self.sync.error = None;
        self.sync.notice = None;
        self.sync.test_result = None;
        self.sync.job = Some(cx.spawn(async move |ws, cx| {
            let outcome = rx.await.unwrap_or_else(|_| Err(worker_lost()));
            let _ = ws.update(cx, |ws, cx| {
                ws.sync_exec_done(JobKind::SaveTokens, outcome, cx)
            });
        }));
        cx.notify();
    }

    fn sync_clear_baidu_tokens(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        self.clear_sync_action(ActionArea::BaiduTokens);
        let rx = sync_worker(move || -> std::result::Result<ExecOutcome, String> {
            let store = sync_store();
            myxterm_sync::clear_baidu_credentials(store.as_ref())
                .map(|_| ExecOutcome::TokensCleared)
                .map_err(|e| e.to_string())
        });
        self.sync.busy = Some(JobKind::ClearTokens);
        self.sync.error = None;
        self.sync.notice = None;
        self.sync.test_result = None;
        self.sync.job = Some(cx.spawn(async move |ws, cx| {
            let outcome = rx.await.unwrap_or_else(|_| Err(worker_lost()));
            let _ = ws.update(cx, |ws, cx| {
                ws.sync_exec_done(JobKind::ClearTokens, outcome, cx)
            });
        }));
        cx.notify();
    }

    /// Enables encryption on a new, empty remote folder or unlocks an existing encrypted vault on this computer.
    /// Argon2id runs on the worker thread; neither the passphrase nor its derived key is ever persisted as plain text.
    fn sync_enable_encryption(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        self.clear_sync_action(ActionArea::Encryption);
        if self.demo {
            self.set_sync_action_error(
                ActionArea::Encryption,
                tr!("Sync is unavailable in demo mode."),
            );
            cx.notify();
            return;
        }
        let config = self.sync.config.clone().sanitized();
        // Check the destination before taking the passphrase: a validation failure must not wipe the fields.
        match config.provider {
            SyncProvider::Webdav => {
                if config.webdav.url.trim().is_empty() {
                    self.set_sync_action_error(
                        ActionArea::Encryption,
                        tr!("Enter the WebDAV server URL first, then enable or unlock encryption."),
                    );
                    cx.notify();
                    return;
                }
            }
            SyncProvider::Baidu => {
                let signed_in = if config.baidu.app_key.trim().is_empty() {
                    false
                } else {
                    match myxterm_sync::load_baidu_credentials(sync_store().as_ref()) {
                        Ok(Some(creds)) => creds.authorized(),
                        _ => false,
                    }
                };
                if !signed_in {
                    self.set_sync_action_error(
                        ActionArea::Encryption,
                        tr!("Enter the Baidu Netdisk AppKey and sign in with the browser first, then enable or unlock encryption."),
                    );
                    cx.notify();
                    return;
                }
            }
        }
        let Some(inputs) = self.sync.inputs.as_ref() else {
            return;
        };
        let passphrase_input = inputs.e2ee_passphrase.clone();
        let confirm_input = inputs.e2ee_confirm.clone();
        let (passphrase, confirm) = (
            passphrase_input.update(cx, |f, cx| f.take_zeroizing(cx)),
            confirm_input.update(cx, |f, cx| f.take_zeroizing(cx)),
        );
        if passphrase.is_empty() || confirm.is_empty() {
            self.set_sync_action_error(
                ActionArea::Encryption,
                tr!("Enter the encryption passphrase in both fields."),
            );
            cx.notify();
            return;
        }
        if passphrase.as_str() != confirm.as_str() {
            self.set_sync_action_error(
                ActionArea::Encryption,
                tr!("The encryption passphrases do not match."),
            );
            cx.notify();
            return;
        }
        if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            let message = tr!(
                "The encryption passphrase must be at least {min} characters.",
                min = MIN_PASSPHRASE_CHARS
            );
            self.set_sync_action_error(ActionArea::Encryption, message);
            cx.notify();
            return;
        }
        let rx = sync_worker(move || -> std::result::Result<ExecOutcome, String> {
            let store = sync_store();
            let setup =
                myxterm_sync::unlock_or_enable_encryption(&config, passphrase.as_str(), store)
                    .map_err(|e| e.to_string())?;
            Ok(match setup {
                EncryptionSetup::Enabled => ExecOutcome::EncryptionEnabled,
                EncryptionSetup::Unlocked => ExecOutcome::EncryptionUnlocked,
            })
        });
        self.sync.busy = Some(JobKind::Encrypt);
        self.sync.error = None;
        self.sync.notice = None;
        self.sync.test_result = None;
        self.sync.job = Some(cx.spawn(async move |ws, cx| {
            let outcome = rx.await.unwrap_or_else(|_| Err(worker_lost()));
            let _ = ws.update(cx, |ws, cx| {
                ws.sync_exec_done(JobKind::Encrypt, outcome, cx)
            });
        }));
        cx.notify();
    }

    fn sync_forget_encryption_key(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        self.clear_sync_action(ActionArea::Encryption);
        let rx = sync_worker(move || -> std::result::Result<ExecOutcome, String> {
            let store = sync_store();
            myxterm_sync::forget_encryption_key(store.as_ref())
                .map(|_| ExecOutcome::EncryptionCleared)
                .map_err(|e| e.to_string())
        });
        self.sync.busy = Some(JobKind::ForgetKey);
        self.sync.error = None;
        self.sync.notice = None;
        self.sync.test_result = None;
        self.sync.job = Some(cx.spawn(async move |ws, cx| {
            let outcome = rx.await.unwrap_or_else(|_| Err(worker_lost()));
            let _ = ws.update(cx, |ws, cx| {
                ws.sync_exec_done(JobKind::ForgetKey, outcome, cx)
            });
        }));
        cx.notify();
    }

    /// Opens Baidu's browser authorization immediately with the user's own AppKey. No SecretKey or pre-issued device
    /// code is needed; after approval the redirected URL or token is imported with the Save tokens button below.
    fn sync_baidu_browser_auth(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        self.clear_sync_action(ActionArea::BaiduLogin);
        if self.demo {
            self.set_sync_action_error(
                ActionArea::BaiduLogin,
                tr!("Sync is unavailable in demo mode."),
            );
            cx.notify();
            return;
        }
        let Some(key_input) = self
            .sync
            .inputs
            .as_ref()
            .map(|inputs| inputs.baidu_app_key.clone())
        else {
            return;
        };
        let app_key = key_input.read(cx).text().trim().to_string();
        if app_key.is_empty() {
            self.set_sync_action_error(
                ActionArea::BaiduLogin,
                tr!("Enter your own Baidu Netdisk Open Platform AppKey first. MyXterm does not provide or share an OAuth application identity."),
            );
            cx.notify();
            return;
        }
        if self.sync.config.baidu.app_key != app_key {
            self.sync.config.baidu.app_key = app_key.clone();
            self.sync_persist(cx);
        }
        let Ok(url) = myxterm_sync::baidu_browser_auth_url(&app_key) else {
            self.set_sync_action_error(
                ActionArea::BaiduLogin,
                tr!("Enter a valid AppKey for your own Baidu Netdisk Open Platform application."),
            );
            cx.notify();
            return;
        };
        cx.open_url(&url);
        self.set_sync_action_notice(
            ActionArea::BaiduLogin,
            tr!("Baidu authorization opened in your browser using your AppKey. Sign in and approve access, then copy the complete address from the browser (or its access_token value) into Authorization URL or access token below, and click Save tokens."),
        );
        cx.notify();
    }

    fn sync_baidu_login(&mut self, cx: &mut Context<Self>) {
        if self.sync.busy.is_some() {
            return;
        }
        self.clear_sync_action(ActionArea::BaiduLogin);
        let (app_key_input, secret_input) = {
            let Some(inputs) = self.sync.inputs.as_ref() else {
                return;
            };
            (
                inputs.baidu_app_key.clone(),
                inputs.baidu_app_secret.clone(),
            )
        };
        // Read the visible field directly: the click must use exactly what was typed, even before a debounced save.
        let app_key = app_key_input.read(cx).text().trim().to_string();
        if app_key.is_empty() {
            self.set_sync_action_error(
                ActionArea::BaiduLogin,
                tr!("Enter the AppKey of your Baidu Netdisk Open Platform application first."),
            );
            cx.notify();
            return;
        }
        if self.sync.config.baidu.app_key != app_key {
            self.sync.config.baidu.app_key = app_key.clone();
            self.sync_persist(cx);
        }
        if secret_input.read(cx).is_empty() {
            self.set_sync_action_error(
                ActionArea::BaiduLogin,
                tr!("Enter the application's SecretKey for browser sign-in."),
            );
            cx.notify();
            return;
        }
        let app_secret = secret_input.update(cx, |f, cx| f.take_zeroizing(cx));
        let key_for_worker = app_key.clone();
        let rx = sync_worker(move || myxterm_sync::baidu_start_device_auth(&key_for_worker));
        self.sync.busy = Some(JobKind::BaiduStart);
        self.sync.error = None;
        self.sync.notice = None;
        self.sync.test_result = None;
        self.sync.job = Some(cx.spawn(async move |ws, cx| {
            let outcome = rx.await.unwrap_or_else(|_| Err(myxterm_sync::SyncError::Local(worker_lost())));
            let _ = ws.update(cx, |ws, cx| {
                ws.sync.busy = None;
                match outcome {
                    Ok(start) => {
                        let url = start.verification_url.clone();
                        ws.set_sync_action_notice(
                            ActionArea::BaiduLogin,
                            tr!("Finish signing in to Baidu Netdisk in the browser. This window keeps checking for up to a few minutes."),
                        );
                        ws.sync.baidu_auth = Some(PendingBaiduLogin {
                            app_key,
                            app_secret,
                            device_code: start.device_code.clone(),
                            user_code: start.user_code.clone(),
                            verification_url: start.verification_url.clone(),
                            interval: start.interval.clamp(1, 30),
                        });
                        cx.open_url(&url);
                        ws.sync_baidu_poll(cx);
                    }
                    Err(e) => {
                        ws.set_sync_action_error(ActionArea::BaiduLogin, e.to_string());
                    }
                }
                cx.notify();
            });
        }));
        cx.notify();
    }

    fn sync_baidu_poll(&mut self, cx: &mut Context<Self>) {
        let Some(pending) = self.sync.baidu_auth.as_ref() else {
            return;
        };
        let app_key = pending.app_key.clone();
        let app_secret = pending.app_secret.clone();
        let device_code = pending.device_code.clone();
        let mut delay = pending.interval;
        self.sync.busy = Some(JobKind::BaiduAuth);
        self.sync.job = Some(cx.spawn(async move |ws, cx| loop {
            let (key, secret, code) = (app_key.clone(), app_secret.clone(), device_code.clone());
            let rx = sync_worker(move || -> std::result::Result<BaiduPoll, SyncError> {
                let poll = myxterm_sync::baidu_poll_device_auth(&key, &secret, &code)?;
                if let BaiduPoll::Authorized { credentials } = poll {
                    let store = sync_store();
                    myxterm_sync::save_baidu_credentials(store.as_ref(), &credentials)?;
                    return Ok(BaiduPoll::Authorized {
                        credentials: BaiduCredentials::manual(String::new(), String::new(), None, None),
                    });
                }
                Ok(poll)
            });
            let outcome = rx.await.unwrap_or_else(|_| Err(SyncError::Local(worker_lost())));
            let (keep_waiting, next_delay) = ws
                .update(cx, |ws, cx| {
                    let mut next = delay;
                    let go_on = match outcome {
                        Ok(BaiduPoll::Pending { .. }) => {
                            ws.set_sync_action_notice(
                                ActionArea::BaiduLogin,
                                tr!("Waiting for Baidu Netdisk authorization in the browser…"),
                            );
                            true
                        }
                        Ok(BaiduPoll::SlowDown) => {
                            next = next.saturating_add(5).min(60);
                            ws.set_sync_action_notice(
                                ActionArea::BaiduLogin,
                                tr!("Baidu Netdisk asked to slow down the sign-in checks; still waiting…"),
                            );
                            true
                        }
                        Ok(BaiduPoll::Authorized { .. }) => {
                            ws.sync.busy = None;
                            ws.sync.baidu_auth = None;
                            ws.sync.error = None;
                            ws.set_sync_action_notice(
                                ActionArea::BaiduLogin,
                                tr!("Baidu Netdisk is connected. Its tokens are stored in the OS keychain."),
                            );
                            false
                        }
                        Ok(BaiduPoll::Denied { .. }) => {
                            ws.sync.busy = None;
                            ws.sync.baidu_auth = None;
                            ws.set_sync_action_error(
                                ActionArea::BaiduLogin,
                                tr!("Baidu Netdisk sign-in was denied or expired."),
                            );
                            false
                        }
                        Err(e) => {
                            ws.sync.busy = None;
                            ws.sync.baidu_auth = None;
                            ws.set_sync_action_error(ActionArea::BaiduLogin, e.to_string());
                            false
                        }
                    };
                    cx.notify();
                    (go_on, next)
                })
                .unwrap_or((false, delay));
            if !keep_waiting {
                break;
            }
            cx.background_executor().timer(Duration::from_secs(next_delay)).await;
            delay = next_delay;
            // Cancelled while the timer was waiting: stop without another poll.
            let still_pending = ws
                .update(cx, |ws, _| ws.sync.baidu_auth.is_some())
                .unwrap_or(false);
            if !still_pending {
                break;
            }
        }));
        cx.notify();
    }

    fn sync_cancel_baidu(&mut self, cx: &mut Context<Self>) {
        self.sync.baidu_auth = None;
        self.sync.busy = None;
        self.sync.job = None;
        self.set_sync_action_notice(
            ActionArea::BaiduLogin,
            tr!("Baidu Netdisk sign-in was cancelled."),
        );
        cx.notify();
    }

    fn sync_busy(&self) -> bool {
        self.sync.busy.is_some()
    }

    fn clear_sync_action(&mut self, area: ActionArea) {
        if self
            .sync
            .action_message
            .as_ref()
            .is_some_and(|m| m.area == area)
        {
            self.sync.action_message = None;
        }
    }

    fn set_sync_action_error(&mut self, area: ActionArea, text: impl Into<String>) {
        self.sync.action_message = Some(ActionMessage {
            area,
            is_error: true,
            text: text.into(),
        });
    }

    fn set_sync_action_notice(&mut self, area: ActionArea, text: impl Into<String>) {
        self.sync.action_message = Some(ActionMessage {
            area,
            is_error: false,
            text: text.into(),
        });
    }

    /// Progress and the last outcome directly below the control that started the work.
    fn sync_action_feedback(&self, area: ActionArea) -> Option<AnyElement> {
        let busy_label = match (area, self.sync.busy) {
            (ActionArea::Encryption, Some(kind @ (JobKind::Encrypt | JobKind::ForgetKey)))
            | (ActionArea::BaiduLogin, Some(kind @ (JobKind::BaiduStart | JobKind::BaiduAuth))) => {
                Some(kind.label())
            }
            (
                ActionArea::BaiduTokens,
                Some(kind @ (JobKind::SaveTokens | JobKind::ClearTokens)),
            ) => Some(kind.label()),
            _ => None,
        };
        let message = self.sync.action_message.as_ref().filter(|m| m.area == area);
        if busy_label.is_none() && message.is_none() {
            return None;
        }
        let mut col = div().flex().flex_col().gap_1().min_w_0();
        if let Some(label) = busy_label {
            col = col.child(div().text_color(c(color::ACCENT)).child(label));
        }
        if let Some(message) = message {
            col = col.child(
                div()
                    .flex()
                    .items_start()
                    .gap_2()
                    .text_color(c(if message.is_error {
                        color::ERROR
                    } else {
                        color::TEXT_SECONDARY
                    }))
                    .child(
                        icon(
                            if message.is_error { "warning" } else { "info" },
                            14.0,
                            if message.is_error {
                                color::ERROR
                            } else {
                                color::TEXT_SECONDARY
                            },
                        )
                        .flex_none(),
                    )
                    .child(div().flex_1().min_w_0().child(message.text.clone())),
            );
        }
        Some(col.into_any_element())
    }

    pub(super) fn sync_settings_section(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(inputs) = self.sync.inputs.as_ref() else {
            return div().into_any_element();
        };
        let cfg = &self.sync.config;
        let busy = self.sync_busy();
        let mut col = div()
            .w_full()
            .max_w(px(680.0))
            .flex()
            .flex_col()
            .gap_4()
            .min_w_0();

        // Provider choice and what is synced.
        let mut choices = div().flex().items_center().gap_2().flex_wrap();
        for provider in SyncProvider::ALL {
            let selected = cfg.provider == provider;
            let label = match provider {
                SyncProvider::Webdav => "WebDAV",
                SyncProvider::Baidu => tr!("Baidu Netdisk"),
            };
            choices = choices.child(
                Self::button_kind(
                    match provider {
                        SyncProvider::Webdav => "sync-provider-webdav",
                        SyncProvider::Baidu => "sync-provider-baidu",
                    },
                    "",
                    label,
                    if selected {
                        ButtonKind::Primary
                    } else {
                        ButtonKind::Secondary
                    },
                )
                .when(!busy, |d| {
                    d.on_click(
                        cx.listener(move |ws, _, _, cx| ws.sync_select_provider(provider, cx)),
                    )
                }),
            );
        }
        col = col
            .child(sync_field(tr!("Sync service"), None, choices))
            .child(
                div()
                    .text_size(px(size::UI_SECONDARY))
                    .text_color(c(color::TEXT_SECONDARY))
                    .child(if cfg.e2ee {
                        tr!(
                            "Syncs saved hosts and folders (sessions.toml) and workspaces (workspaces.toml). Passwords, SSH keys, tokens, known hosts, logs and machine-local settings never leave this computer. With end-to-end encryption on, the remote folder receives only authenticated ciphertext."
                        )
                    } else {
                        tr!(
                            "Syncs saved hosts and folders (sessions.toml) and workspaces (workspaces.toml). Passwords, SSH keys, tokens, known hosts, logs and machine-local settings never leave this computer. Encryption is off: the dedicated remote folder stores both files unencrypted."
                        )
                    }),
            );

        // End-to-end encryption applies to either provider. The passphrase only exists in these masked fields until
        // the worker derives the key; the keychain copy is bound to this destination and can be forgotten here.
        let mut encryption = div()
            .p_3()
            .rounded(px(size::R_MD))
            .bg(c(color::APP))
            .border_1()
            .border_color(c(color::BORDER))
            .flex()
            .flex_col()
            .gap_3()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(
                        "lock",
                        14.0,
                        if cfg.e2ee { color::OK } else { color::WARN },
                    ))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(c(color::TEXT))
                            .child(tr!("End-to-end encryption")),
                    )
                    .child(
                        div()
                            .text_size(px(size::UI_SECONDARY))
                            .text_color(c(if cfg.e2ee { color::OK } else { color::WARN }))
                            .child(if cfg.e2ee {
                                tr!(ctx = "encryption status", "On for this computer")
                            } else {
                                tr!(ctx = "encryption status", "Off")
                            }),
                    ),
            )
            .child(
                div()
                    .text_size(px(size::UI_SECONDARY))
                    .text_color(c(color::TEXT_SECONDARY))
                    .child(if cfg.e2ee {
                        tr!(
                            "Manifest shards and file objects are authenticated and encrypted with XChaCha20-Poly1305 before upload. The passphrase is never stored or uploaded; the derived key is kept in this computer's OS keychain for this remote folder. If sync says the key no longer matches, forget the key here and enter the folder's passphrase again."
                        )
                    } else {
                        tr!(
                            "Encryption is off. To protect your hosts and workspaces, enable it before the first sync on an empty MyXterm remote folder. To use an already encrypted folder from another computer, enter that folder's passphrase here to unlock it."
                        )
                    }),
            );
        if cfg.e2ee {
            encryption = encryption.child(
                Self::button_kind(
                    "sync-forget-key",
                    "lock",
                    tr!("Forget encryption key on this computer"),
                    ButtonKind::Secondary,
                )
                .opacity(if busy { 0.5 } else { 1.0 })
                .when(!busy, |d| {
                    d.on_click(cx.listener(|ws, _, _, cx| ws.sync_forget_encryption_key(cx)))
                }),
            );
        } else {
            encryption = encryption
                .child(sync_field(
                    tr!(ctx = "sync settings", "Encryption passphrase"),
                    Some(
                        tr!(
                            "At least {min} characters. For a new empty folder, type the passphrase twice to create its encrypted vault. For an existing encrypted folder, enter the passphrase chosen on the first computer (the repeat must match). The passphrase is never stored or uploaded and cannot be recovered.",
                            min = MIN_PASSPHRASE_CHARS
                        )
                        .to_string(),
                    ),
                    inputs.e2ee_passphrase.clone(),
                ))
                .child(sync_field(
                    tr!("Repeat encryption passphrase"),
                    None,
                    inputs.e2ee_confirm.clone(),
                ))
                .child(
                    Self::button_kind(
                        "sync-enable-encryption",
                        "lock",
                        if self.sync.busy == Some(JobKind::Encrypt) {
                            tr!("Checking encryption…")
                        } else {
                            tr!("Enable or unlock encryption")
                        },
                        ButtonKind::Secondary,
                    )
                    .opacity(if busy { 0.5 } else { 1.0 })
                    .when(!busy, |d| {
                        d.on_click(cx.listener(|ws, _, _, cx| ws.sync_enable_encryption(cx)))
                    }),
                );
        }
        if let Some(feedback) = self.sync_action_feedback(ActionArea::Encryption) {
            encryption = encryption.child(feedback);
        }
        col = col.child(encryption);

        match cfg.provider {
            SyncProvider::Webdav => {
                col = col
                    .child(sync_field(
                        tr!("Server URL"),
                        Some(tr!("The WebDAV collection to use, for example a Nextcloud, Nutstore, Synology or AList WebDAV address.").to_string()),
                        inputs.webdav_url.clone(),
                    ))
                    .child(sync_field(tr!("Username"), None, inputs.webdav_username.clone()))
                    .child(sync_field(
                        tr!(ctx = "sync settings", "Password"),
                        Some(tr!("Stored in the OS keychain, never in sync.toml or the sync folder. Leave empty to keep the saved password for the same server URL and username; changing either asks for it again.").to_string()),
                        inputs.webdav_password.clone(),
                    ))
                    .child(sync_field(
                        tr!(ctx = "sync settings", "Sync folder"),
                        Some(tr!("A folder below the server URL. MyXterm creates it on the first sync.").to_string()),
                        inputs.webdav_folder.clone(),
                    ));
            }
            SyncProvider::Baidu => {
                col = col
                    .child(sync_field(
                        tr!("AppKey"),
                        Some(tr!("Create an application on the Baidu Netdisk Open Platform and enter its AppKey. MyXterm does not ship a shared third-party OAuth identity.").to_string()),
                        inputs.baidu_app_key.clone(),
                    ))
                    .child(sync_field(
                        tr!("SecretKey"),
                        Some(tr!("Only for automatic sign-in and token refresh with your own OAuth app. Not needed for one-click browser authorization. Saved only in the OS keychain.").to_string()),
                        inputs.baidu_app_secret.clone(),
                    ))
                    .child(sync_field(
                        tr!(ctx = "sync settings", "Sync folder"),
                        Some(tr!("Baidu only allows an application's own folder under /apps. A relative name is placed under /apps automatically.").to_string()),
                        inputs.baidu_folder.clone(),
                    ));
                let custom_device_ready = !inputs.baidu_app_key.read(cx).text().trim().is_empty()
                    && !inputs.baidu_app_secret.read(cx).is_empty();
                let mut login_actions = div().flex().items_center().gap_2().flex_wrap();
                login_actions = login_actions.child(
                    Self::button_kind(
                        "sync-baidu-login",
                        "globe",
                        tr!("Open browser authorization"),
                        ButtonKind::Secondary,
                    )
                    .opacity(if busy { 0.5 } else { 1.0 })
                    .when(!busy, |d| {
                        d.on_click(cx.listener(|ws, _, _, cx| ws.sync_baidu_browser_auth(cx)))
                    }),
                );
                if custom_device_ready {
                    login_actions = login_actions.child(
                        Self::button_kind(
                            "sync-baidu-device-login",
                            "key",
                            tr!("Automatic sign-in with my app"),
                            ButtonKind::Ghost,
                        )
                        .opacity(if busy { 0.5 } else { 1.0 })
                        .when(!busy, |d| {
                            d.on_click(cx.listener(|ws, _, _, cx| ws.sync_baidu_login(cx)))
                        }),
                    );
                }
                if self.sync.baidu_auth.is_some() {
                    login_actions = login_actions.child(
                        Self::button_kind(
                            "sync-baidu-cancel",
                            "close",
                            tr!("Cancel sign-in"),
                            ButtonKind::Ghost,
                        )
                        .on_click(cx.listener(|ws, _, _, cx| ws.sync_cancel_baidu(cx))),
                    );
                }
                col = col.child(login_actions);
                if let Some(feedback) = self.sync_action_feedback(ActionArea::BaiduLogin) {
                    col = col.child(feedback);
                }
                if let Some(auth) = self.sync.baidu_auth.as_ref() {
                    col = col.child(
                        div()
                            .p_3()
                            .rounded(px(size::R_MD))
                            .bg(c(color::APP))
                            .border_1()
                            .border_color(c(color::BORDER))
                            .flex()
                            .flex_col()
                            .gap_1()
                            .when(!auth.user_code.is_empty(), |d| {
                                d.child(
                                    div()
                                        .text_size(px(size::UI_SECONDARY))
                                        .text_color(c(color::TEXT_SECONDARY))
                                        .child(tr!("Enter this code on the Baidu authorization page if it asks:")),
                                )
                                .child(
                                    div()
                                        .font_family(theme::MONO_FONT)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(c(color::ACCENT))
                                        .child(auth.user_code.clone()),
                                )
                            })
                            .child(
                                div()
                                    .text_size(px(size::UI_SECONDARY))
                                    .text_color(c(color::TEXT_TERTIARY))
                                    .child(auth.verification_url.clone()),
                            ),
                    );
                }
                col = col
                    .child(
                        div()
                            .pt_1()
                            .text_size(px(size::UI_SECONDARY))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c(color::TEXT))
                            .child(tr!("After approving access in the browser, paste the complete redirected address or just the access_token value:")),
                    )
                    .child(sync_field(
                        tr!(ctx = "sync settings", "Authorization URL or access token"),
                        None,
                        inputs.baidu_access_token.clone(),
                    ))
                    .child(sync_field(
                        tr!("Refresh token"),
                        Some(tr!("Optional. With the SecretKey and a refresh token MyXterm renews an expiring access token automatically.").to_string()),
                        inputs.baidu_refresh_token.clone(),
                    ));
                let mut token_actions = div().flex().items_center().gap_2().flex_wrap();
                token_actions = token_actions
                    .child(
                        Self::button_kind(
                            "sync-baidu-save-token",
                            "key",
                            tr!("Save tokens"),
                            ButtonKind::Secondary,
                        )
                        .opacity(if busy { 0.5 } else { 1.0 })
                        .when(!busy, |d| {
                            d.on_click(cx.listener(|ws, _, _, cx| ws.sync_save_baidu_tokens(cx)))
                        }),
                    )
                    .child(
                        Self::button_kind(
                            "sync-baidu-clear-token",
                            "trash",
                            tr!("Clear Baidu tokens"),
                            ButtonKind::Ghost,
                        )
                        .opacity(if busy { 0.5 } else { 1.0 })
                        .when(!busy, |d| {
                            d.on_click(cx.listener(|ws, _, _, cx| ws.sync_clear_baidu_tokens(cx)))
                        }),
                    );
                col = col.child(token_actions);
                if let Some(feedback) = self.sync_action_feedback(ActionArea::BaiduTokens) {
                    col = col.child(feedback);
                }
            }
        }

        // Automatic schedule.
        col = col.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_4()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(size::UI_SECONDARY))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(c(color::TEXT))
                                .child(tr!("Sync automatically")),
                        )
                        .child(
                            div()
                                .text_size(px(size::UI_SECONDARY))
                                .text_color(c(color::TEXT_TERTIARY))
                                .child(tr!("Off by default. When on, sync runs shortly after launch and then repeatedly while MyXterm is open.")),
                        ),
                )
                .child(self.switch("sync-auto", cfg.auto_sync, !busy, cx, sync_toggle_auto)),
        );
        if cfg.auto_sync {
            col = col.child(sync_field(
                tr!("Minutes between automatic syncs"),
                Some(interval_hint()),
                inputs.interval.clone(),
            ));
        }

        // Actions.
        let mut actions = div().flex().items_center().gap_2().flex_wrap();
        actions = actions
            .child(
                Self::button_kind(
                    "sync-test-connection",
                    "plug",
                    if self.sync.busy == Some(JobKind::Test) {
                        tr!("Testing…")
                    } else {
                        tr!("Test connection")
                    },
                    ButtonKind::Secondary,
                )
                .opacity(if busy { 0.5 } else { 1.0 })
                .when(!busy, |d| {
                    d.on_click(cx.listener(|ws, _, _, cx| ws.sync_run_test(cx)))
                }),
            )
            .child(
                Self::button_kind(
                    "sync-now",
                    "refresh",
                    if matches!(self.sync.busy, Some(JobKind::Manual | JobKind::Auto)) {
                        tr!(ctx = "sync status", "Syncing…")
                    } else {
                        tr!("Sync now")
                    },
                    ButtonKind::Primary,
                )
                .opacity(if busy { 0.5 } else { 1.0 })
                .when(!busy, |d| {
                    d.on_click(cx.listener(|ws, _, _, cx| ws.sync_run_now(cx)))
                }),
            );
        col = col.child(actions);

        // Status and recovery information.
        let mut status = div().flex().flex_col().gap_2().min_w_0();
        if let Some(error) = self.sync.error.as_ref().or(self.sync.save_error.as_ref()) {
            status = status.child(
                div()
                    .flex()
                    .items_start()
                    .gap_2()
                    .text_color(c(color::ERROR))
                    .child(icon("warning", 14.0, color::ERROR).flex_none())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(tr!("Sync error: {error}", error = error)),
                    ),
            );
        }
        if let Some(Ok(message)) = &self.sync.test_result {
            status = status.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_color(c(color::OK))
                    .child(icon("check", 14.0, color::OK).flex_none())
                    .child(message.clone()),
            );
        }
        if let Some(Err(error)) = &self.sync.test_result {
            status = status.child(
                div()
                    .flex()
                    .items_start()
                    .gap_2()
                    .text_color(c(color::ERROR))
                    .child(icon("warning", 14.0, color::ERROR).flex_none())
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(tr!("Connection failed: {error}", error = error)),
                    ),
            );
        }
        if let Some(busy_kind) = self.sync.busy {
            status = status.child(div().text_color(c(color::ACCENT)).child(busy_kind.label()));
        } else if let Some(notice) = &self.sync.notice {
            status = status.child(
                div()
                    .text_color(c(color::TEXT_SECONDARY))
                    .child(notice.clone()),
            );
        }
        if let Some(status_data) = &self.sync.status
            && let Some(at) = status_data.last_sync_at
        {
            status = status.child(
                div()
                    .text_color(c(color::TEXT_SECONDARY))
                    .child(tr!("Last successful sync: {time}", time = sync_time(at))),
            );
        }
        if let Some(report) = &self.sync.last_report {
            status = status.child(
                div()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(c(color::TEXT))
                    .child(report_line(report)),
            );
            if report.bytes_uploaded + report.bytes_downloaded > 0 {
                status = status.child(
                    div()
                        .text_size(px(size::UI_SECONDARY))
                        .text_color(c(color::TEXT_TERTIARY))
                        .child(tr!(
                            "Transferred {up} upload, {down} download",
                            up = report.bytes_uploaded,
                            down = report.bytes_downloaded
                        )),
                );
            }
            for conflict in &report.conflicts {
                let explanation = conflict_label(conflict.kind);
                let line = match &conflict.backup {
                    Some(path) => tr!(
                        "{document}: {explanation} {path}",
                        document = conflict.document,
                        explanation = explanation,
                        path = path
                    )
                    .to_string(),
                    None => tr!(
                        "{document}: {explanation}",
                        document = conflict.document,
                        explanation = explanation
                    )
                    .to_string(),
                };
                status = status.child(
                    div()
                        .flex()
                        .items_start()
                        .gap_2()
                        .text_color(c(color::WARN))
                        .child(icon("info", 14.0, color::WARN).flex_none())
                        .child(div().flex_1().min_w_0().child(line)),
                );
            }
            for warning in &report.warnings {
                status = status.child(
                    div()
                        .text_size(px(size::UI_SECONDARY))
                        .text_color(c(color::WARN))
                        .child(warning.clone()),
                );
            }
        }
        if let Some(dir) = myxterm_paths::config_dir() {
            status = status.child(
                div()
                    .text_size(px(size::UI_SECONDARY))
                    .text_color(c(color::TEXT_TERTIARY))
                    .child(tr!(
                        "Conflict copies are kept in {path}. Only sessions.toml and workspaces.toml are uploaded.",
                        path = dir.join("sync").join("conflicts").display().to_string()
                    )),
            );
        }
        col = col.child(status);

        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .text_size(px(size::UI_TEXT))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c(color::TEXT))
                    .child(tr!("Sync")),
            )
            .child(
                div()
                    .w_full()
                    .max_w(px(720.0))
                    .p_4()
                    .rounded(px(size::R_LG))
                    .bg(c(color::SURFACE))
                    .border_1()
                    .border_color(c(color::BORDER))
                    .shadow(theme::elevation(1))
                    .child(col),
            )
            .into_any_element()
    }
}
