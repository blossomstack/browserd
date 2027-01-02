use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

use crate::backend::{
    validate_click_coords, BrowserBackend, ClickAtResult, CookieInfo, ScreenshotFormat,
    ScreenshotOptions, ScreenshotResult, Viewport, MAX_SCREENSHOT_BYTES,
};
use crate::cdp::CdpClient;
use crate::cdp_page::{
    check_action_result, check_guard_violation, check_inject_result, check_mask_result,
    check_verify_result, click_at_check_js, click_js, default_extra_headers_params,
    enable_request_interception, inject_value_js, install_guard_bootstrap, interactive_els_js,
    parse_ref_index, resource_types_to_blocked_patterns, screenshot_mask_js,
    start_request_interceptor, submit_js, GuardWorld, RefTarget, SecretFillGuard, DOM_SETTLE_JS,
    FRAMES_GUARD_VIOLATION_JS, GUARD_KEY, GUARD_WORLD, MAX_CAPTURE_PIXELS, PAGE_METRICS_JS,
    SCREENSHOT_UNMASK_JS, SCREENSHOT_VERIFY_JS,
};
use crate::config::{ChromiumConfig, Config, EffectiveDomainProfile};
use crate::distiller::{distill_html, DomSnapshot};
use crate::downloads::{validate_download_filename, DownloadInfo, MAX_DOWNLOAD_BYTES};
use crate::error::{BrowserError, Result};
use crate::nav_guard::NavGuard;
use crate::secrets::{
    canonical_origin, decode_b64_any, normalize_rp_id, rp_id_matches_host, NewPasskey, SecretBroker,
};
use crate::session_jar::{normalize_same_site, SessionJar, StoredCookie};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use base64::Engine;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct LauncherSession {
    pub id: String,
    pub ws_url: String,
    pub download_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateLauncherSessionResp {
    id: String,
    #[serde(default)]
    download_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListDownloadsResp {
    downloads: Vec<DownloadInfo>,
}

#[derive(Debug, Deserialize)]
struct DeleteDownloadResp {
    deleted: bool,
}

#[derive(Debug, Deserialize)]
struct ListLauncherSessionsResp {
    ids: Vec<String>,
}

#[derive(Default)]
struct SlotLedger {
    /// Launcher session IDs currently held by browserd sessions.
    held: HashSet<String>,
    /// Slots reserved for in-flight `POST /sessions` calls.
    pending: usize,
}

impl SlotLedger {
    fn in_use(&self) -> usize {
        self.held.len() + self.pending
    }
}

/// Manages on-demand headed Chromium sessions via the `browserd-chromium-launcher` sidecar.
/// Enforces the `max_sessions` cap and tears down sidecar sessions cleanly on close/drop.
pub struct ChromiumLauncherManager {
    config: ChromiumConfig,
    /// Client for `POST /sessions` (see [`spawn_request_timeout`]).
    spawn_http: reqwest::Client,
    /// Client for quick control calls (`GET`/`DELETE /sessions`).
    ctl_http: reqwest::Client,
    slots: StdMutex<SlotLedger>,
}

/// Launcher worst case for `POST /sessions` is Xvfb readiness (5 s) + Chromium CDP
/// readiness (`LAUNCHER_STARTUP_TIMEOUT_MS`, kept equal to `startup_timeout_ms`) plus
/// process spawn. Give browserd ample headroom so it never abandons a spawn the
/// launcher is about to complete: 2x startup + 15 s (45 s with defaults).
pub fn spawn_request_timeout(startup_timeout_ms: u64) -> Duration {
    Duration::from_millis(startup_timeout_ms.max(5_000) * 2 + 15_000)
}

/// Releases a reserved-but-unfulfilled slot on every exit path, including when the
/// awaiting future is cancelled (e.g. the MCP client disconnects mid-spawn).
struct PendingSlot<'a> {
    mgr: &'a ChromiumLauncherManager,
}

impl PendingSlot<'_> {
    fn fulfil(self, id: &str) {
        let mut l = self.mgr.ledger();
        l.pending = l.pending.saturating_sub(1);
        l.held.insert(id.to_string());
        drop(l);
        std::mem::forget(self);
    }
}

impl Drop for PendingSlot<'_> {
    fn drop(&mut self) {
        let mut l = self.mgr.ledger();
        l.pending = l.pending.saturating_sub(1);
    }
}

impl ChromiumLauncherManager {
    pub fn new(config: ChromiumConfig) -> Self {
        let build = |t: Duration| {
            reqwest::Client::builder()
                .timeout(t)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        };
        Self {
            spawn_http: build(spawn_request_timeout(config.startup_timeout_ms)),
            ctl_http: build(Duration::from_secs(10)),
            config,
            slots: StdMutex::new(SlotLedger::default()),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.config.is_configured()
    }

    pub fn config(&self) -> &ChromiumConfig {
        &self.config
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, SlotLedger> {
        self.slots.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn active_sessions(&self) -> usize {
        self.ledger().in_use()
    }

    pub fn status_summary(&self) -> Value {
        json!({
            "configured": self.is_configured(),
            "active_sessions": self.active_sessions(),
            "max_sessions": self.config.max_sessions,
        })
    }

    fn base_url(&self) -> Result<&str> {
        self.config
            .launcher_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/'))
            .ok_or_else(|| {
                BrowserError::ServiceUnavailable(
                    "chromium engine is not configured (set [chromium].launcher_url or BROWSERD_CHROMIUM_URL)".to_string(),
                )
            })
    }

    fn bearer_token(&self) -> Option<&str> {
        self.config
            .launcher_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    fn try_reserve_slot(&self) -> Option<PendingSlot<'_>> {
        let mut l = self.ledger();
        if l.in_use() >= self.config.max_sessions {
            return None;
        }
        l.pending += 1;
        Some(PendingSlot { mgr: self })
    }

    /// Drop locally-held slots whose sidecar session no longer exists (reaped by the
    /// launcher's idle timer or crashed). The owning backend reconnects on next use.
    async fn prune_stale_slots(&self, base: &str) {
        // Only consider IDs held *before* the listing request, so a session spawned
        // concurrently (absent from a stale listing) is never pruned.
        let candidates: HashSet<String> = self.ledger().held.clone();
        let mut req = self.ctl_http.get(format!("{base}/sessions"));
        if let Some(tok) = self.bearer_token() {
            req = req.bearer_auth(tok);
        }
        let Ok(resp) = req.send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Ok(list) = resp.json::<ListLauncherSessionsResp>().await else {
            return;
        };
        let live: HashSet<String> = list.ids.into_iter().collect();
        self.ledger()
            .held
            .retain(|id| !candidates.contains(id) || live.contains(id));
    }

    /// Ask the launcher sidecar to spawn an isolated Xvfb + headed Chromium instance.
    ///
    /// The User-Agent is applied per page over CDP (with matching client hints), not as
    /// a launch flag, so it can change per profile/domain without a respawn.
    pub async fn spawn_session(&self) -> Result<LauncherSession> {
        let base = self.base_url()?.to_string();
        let slot = match self.try_reserve_slot() {
            Some(s) => s,
            None => {
                self.prune_stale_slots(&base).await;
                self.try_reserve_slot().ok_or_else(|| self.cap_error())?
            }
        };

        let session = match self.spawn_reserved(&base).await {
            // The launcher's own cap can lag ours by an in-flight DELETE from a just-
            // closed session; retry once shortly after.
            Err(BrowserError::TooManyRequests(_)) => {
                tokio::time::sleep(Duration::from_millis(750)).await;
                self.spawn_reserved(&base).await?
            }
            other => other?,
        };
        slot.fulfil(&session.id);
        Ok(session)
    }

    fn cap_error(&self) -> BrowserError {
        let cap = self.config.max_sessions;
        BrowserError::TooManyRequests(format!("chromium max_sessions cap reached ({cap}/{cap})"))
    }

    async fn spawn_reserved(&self, base: &str) -> Result<LauncherSession> {
        let body = json!({
            "viewport_width": self.config.viewport_width,
            "viewport_height": self.config.viewport_height,
            "idle_timeout_secs": self.config.idle_timeout_secs,
        });

        let mut req = self.spawn_http.post(format!("{base}/sessions")).json(&body);
        if let Some(tok) = self.bearer_token() {
            req = req.bearer_auth(tok);
        }

        let resp = req.send().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!(
                "failed to reach chromium launcher sidecar: {e}"
            ))
        })?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            let detail = serde_json::from_str::<Value>(&err_text)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                .unwrap_or_else(|| format!("launcher returned HTTP {status}"));
            return Err(match status.as_u16() {
                429 => BrowserError::TooManyRequests(detail),
                401 | 403 => BrowserError::ServiceUnavailable(
                    "chromium launcher rejected authentication credentials".to_string(),
                ),
                _ => BrowserError::ServiceUnavailable(format!("chromium launcher error: {detail}")),
            });
        }

        let parsed: CreateLauncherSessionResp = resp.json().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!(
                "invalid response from chromium launcher: {e}"
            ))
        })?;
        if !is_valid_session_id(&parsed.id) {
            return Err(BrowserError::ServiceUnavailable(
                "chromium launcher returned an invalid session id".to_string(),
            ));
        }

        // SECURITY: the CDP URL is always derived from the configured launcher origin
        // (never taken verbatim from the response) so the bearer token cannot be
        // redirected to another host.
        let ws_url = build_ws_url(base, &format!("/cdp/{}", parsed.id))?;
        Ok(LauncherSession {
            id: parsed.id,
            ws_url,
            download_dir: parsed.download_dir,
        })
    }

    /// Tear down a sidecar Chromium session (`DELETE /sessions/{id}`) and release the slot.
    /// Idempotent: releasing an already-pruned slot is a no-op.
    pub async fn destroy_session(&self, session_id: &str) {
        self.ledger().held.remove(session_id);
        if let Ok(base) = self.base_url() {
            let mut req = self
                .ctl_http
                .delete(format!("{base}/sessions/{session_id}"));
            if let Some(tok) = self.bearer_token() {
                req = req.bearer_auth(tok);
            }
            if let Err(e) = req.send().await {
                tracing::warn!(
                    session_id = %session_id,
                    "failed to delete chromium launcher session: {e}"
                );
            }
        }
    }

    /// Start on-demand loopback `x11vnc` for a sidecar Chromium session.
    pub async fn start_vnc(&self, session_id: &str) -> Result<String> {
        let base = self.base_url()?;
        if !is_valid_session_id(session_id) {
            return Err(BrowserError::InvalidArgument("invalid session id".into()));
        }
        let mut req = self
            .ctl_http
            .post(format!("{base}/sessions/{session_id}/vnc"));
        if let Some(tok) = self.bearer_token() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("failed to reach chromium launcher: {e}"))
        })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let detail = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                .unwrap_or_else(|| format!("launcher returned HTTP {status}"));
            return Err(BrowserError::ServiceUnavailable(format!(
                "failed to start x11vnc: {detail}"
            )));
        }
        build_ws_url(base, &format!("/vnc/{session_id}"))
    }

    /// Stop on-demand `x11vnc` for a sidecar Chromium session. Best-effort/idempotent.
    pub async fn stop_vnc(&self, session_id: &str) {
        if !is_valid_session_id(session_id) {
            return;
        }
        if let Ok(base) = self.base_url() {
            let mut req = self
                .ctl_http
                .delete(format!("{base}/sessions/{session_id}/vnc"));
            if let Some(tok) = self.bearer_token() {
                req = req.bearer_auth(tok);
            }
            if let Err(e) = req.send().await {
                tracing::warn!(session_id = %session_id, "failed to stop launcher x11vnc: {e}");
            }
        }
    }

    /// Build the authenticated WebSocket URL for a session's VNC RFB bridge.
    pub fn vnc_ws_url(&self, session_id: &str) -> Result<(String, Option<String>)> {
        let base = self.base_url()?;
        if !is_valid_session_id(session_id) {
            return Err(BrowserError::InvalidArgument("invalid session id".into()));
        }
        Ok((
            build_ws_url(base, &format!("/vnc/{session_id}"))?,
            self.bearer_token().map(str::to_string),
        ))
    }

    /// Fetch a static noVNC asset from the sidecar launcher.
    pub async fn fetch_novnc_asset(&self, rel_path: &str) -> Result<(String, Vec<u8>)> {
        if !is_safe_novnc_relpath(rel_path) {
            return Err(BrowserError::InvalidArgument(
                "invalid noVNC asset path".to_string(),
            ));
        }
        let base = self.base_url()?;
        let mut req = self.ctl_http.get(format!("{base}/novnc/{rel_path}"));
        if let Some(tok) = self.bearer_token() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("failed to fetch noVNC asset: {e}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(BrowserError::ElementNotFound("asset not found".to_string()));
        }
        if !status.is_success() {
            return Err(BrowserError::ServiceUnavailable(format!(
                "launcher returned HTTP {status} for noVNC asset"
            )));
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let bytes = resp.bytes().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("failed to read noVNC asset: {e}"))
        })?;
        Ok((content_type, bytes.to_vec()))
    }

    /// List download metadata for a sidecar Chromium session (never file contents).
    pub async fn list_downloads(&self, session_id: &str) -> Result<Vec<DownloadInfo>> {
        let base = self.base_url()?;
        if !is_valid_session_id(session_id) {
            return Err(BrowserError::InvalidArgument("invalid session id".into()));
        }
        let mut req = self
            .ctl_http
            .get(format!("{base}/sessions/{session_id}/downloads"));
        if let Some(tok) = self.bearer_token() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("failed to list downloads: {e}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !status.is_success() {
            return Err(BrowserError::ServiceUnavailable(format!(
                "launcher returned HTTP {status} listing downloads"
            )));
        }
        let parsed: ListDownloadsResp = resp.json().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("invalid downloads response: {e}"))
        })?;
        Ok(parsed.downloads)
    }

    /// Fetch raw bytes of a downloaded file from a sidecar Chromium session.
    /// Enforces filename validation and [`MAX_DOWNLOAD_BYTES`].
    pub async fn get_download(&self, session_id: &str, filename: &str) -> Result<Vec<u8>> {
        validate_download_filename(filename)?;
        let base = self.base_url()?;
        if !is_valid_session_id(session_id) {
            return Err(BrowserError::InvalidArgument("invalid session id".into()));
        }
        let encoded = urlencoding::encode(filename);
        let mut req = self
            .ctl_http
            .get(format!("{base}/sessions/{session_id}/downloads/{encoded}"));
        if let Some(tok) = self.bearer_token() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("failed to fetch download: {e}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(BrowserError::ElementNotFound(format!(
                "download not found: {filename}"
            )));
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            return Err(BrowserError::Forbidden(
                "download refused (symlinks and non-regular files are forbidden)".to_string(),
            ));
        }
        if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
            return Err(BrowserError::PayloadTooLarge(format!(
                "download exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes)"
            )));
        }
        if !status.is_success() {
            return Err(BrowserError::ServiceUnavailable(format!(
                "launcher returned HTTP {status} fetching download"
            )));
        }
        if let Some(len) = resp.content_length() {
            if len > MAX_DOWNLOAD_BYTES {
                return Err(BrowserError::PayloadTooLarge(format!(
                    "download exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes)"
                )));
            }
        }
        let bytes = resp.bytes().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("failed to read download body: {e}"))
        })?;
        if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
            return Err(BrowserError::PayloadTooLarge(format!(
                "download exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes)"
            )));
        }
        Ok(bytes.to_vec())
    }

    /// Delete a downloaded file from a sidecar Chromium session.
    pub async fn delete_download(&self, session_id: &str, filename: &str) -> Result<bool> {
        validate_download_filename(filename)?;
        let base = self.base_url()?;
        if !is_valid_session_id(session_id) {
            return Err(BrowserError::InvalidArgument("invalid session id".into()));
        }
        let encoded = urlencoding::encode(filename);
        let mut req = self
            .ctl_http
            .delete(format!("{base}/sessions/{session_id}/downloads/{encoded}"));
        if let Some(tok) = self.bearer_token() {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("failed to delete download: {e}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if status == reqwest::StatusCode::FORBIDDEN {
            return Err(BrowserError::Forbidden(
                "download delete refused (symlinks and non-regular files are forbidden)"
                    .to_string(),
            ));
        }
        if !status.is_success() {
            return Err(BrowserError::ServiceUnavailable(format!(
                "launcher returned HTTP {status} deleting download"
            )));
        }
        let parsed: DeleteDownloadResp = resp.json().await.map_err(|e| {
            BrowserError::ServiceUnavailable(format!("invalid delete download response: {e}"))
        })?;
        Ok(parsed.deleted)
    }
}

fn is_safe_novnc_relpath(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('?')
        || rel.contains('#')
        || rel.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && !seg.starts_with('.'))
}

fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn build_ws_url(base_http: &str, ws_path: &str) -> Result<String> {
    let base_ws = if let Some(rest) = base_http.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base_http.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if base_http.starts_with("ws://") || base_http.starts_with("wss://") {
        base_http.to_string()
    } else {
        return Err(BrowserError::Config(format!(
            "invalid chromium launcher_url '{base_http}': expected http:// or https://"
        )));
    };
    let path = if ws_path.starts_with('/') {
        ws_path.to_string()
    } else {
        format!("/{ws_path}")
    };
    Ok(format!("{}{path}", base_ws.trim_end_matches('/')))
}

/// Tracks credentials currently loaded into a Chromium virtual authenticator so we
/// inject each matching credential once and remove unrelated ones on host change.
#[derive(Default)]
struct VirtualAuthState {
    authenticator_id: Option<String>,
    /// Set of `(rp_id, credential_id_b64url)` currently loaded in Chromium.
    loaded: HashSet<(String, String)>,
}

/// Opt-in Tier-2 Headed Chromium (Xvfb) Backend implementing `BrowserBackend` over CDP.
/// Spawns an isolated Chromium instance on demand via `browserd-chromium-launcher` and
/// destroys it cleanly on session close/reap/drop. If the sidecar reaps or loses the
/// instance, the next action transparently respawns it, re-seeds cookies from the jar
/// and reloads the last URL.
pub struct ChromiumBackend {
    config: Arc<Config>,
    launcher: Arc<ChromiumLauncherManager>,
    session_jar: Arc<SessionJar>,
    secrets: Arc<SecretBroker>,
    passkey_profile: Option<String>,
    allowed_profiles: Vec<String>,
    client: Option<Arc<CdpClient>>,
    launcher_session_id: Option<String>,
    cdp_session_id: Option<String>,
    /// Background browser-level `Fetch.requestPaused` handler: adds per-origin headers
    /// and, once a secret was filled, checks every navigation with `nav_guard`.
    header_task: Option<tokio::task::JoinHandle<()>>,
    /// Background handler installing the guard in auto-attached popups.
    attach_task: Option<tokio::task::JoinHandle<()>>,
    /// Background lossless listener for `WebAuthn.credentialAdded` and `credentialAsserted`.
    webauthn_task: Option<tokio::task::JoinHandle<()>>,
    /// State of the per-session CDP WebAuthn virtual authenticator.
    virtual_auth: Arc<StdMutex<VirtualAuthState>>,
    /// Secrets filled in this Chromium instance, for the browser-level navigation check.
    nav_guard: Arc<NavGuard>,
    /// Whether navigations are intercepted for `nav_guard` yet (from the first fill).
    nav_interception: bool,
    current_url: Option<Url>,
    current_snapshot: Option<DomSnapshot>,
    filled_values: HashMap<String, String>,
    secret_filled_refs: HashSet<String>,
    configured_host: Option<String>,
    applied_ua: Option<String>,
    init_script_ids: Vec<String>,
    closed: bool,
    /// Bumped whenever a new Chromium instance is connected (first spawn or respawn).
    instance_epoch: u64,
    /// Where the last successful screenshot was taken, so `click_at` can refuse
    /// coordinates that no longer point at what that screenshot showed.
    last_shot: Option<ShotState>,
}

/// Page state a screenshot's coordinates refer to (see [`ChromiumBackend::click_at`]).
#[derive(Debug, Clone, PartialEq)]
struct ShotState {
    epoch: u64,
    href: String,
    w: f64,
    h: f64,
    sx: f64,
    sy: f64,
}

impl ShotState {
    fn new(epoch: u64, m: &PageMetrics) -> Self {
        Self {
            epoch,
            href: m.href.clone(),
            w: m.w,
            h: m.h,
            sx: m.sx,
            sy: m.sy,
        }
    }

    /// Why coordinates from this screenshot no longer apply to the live page `m` of
    /// instance `epoch`, if they don't.
    fn stale_reason(&self, epoch: u64, m: &PageMetrics) -> Option<&'static str> {
        let moved = |a: f64, b: f64| !a.is_finite() || !b.is_finite() || (a - b).abs() > 1.0;
        if self.epoch != epoch {
            Some("the chromium session was respawned and the page reloaded since the last screenshot")
        } else if self.href != m.href {
            Some("the page URL changed since the last screenshot")
        } else if moved(self.w, m.w) || moved(self.h, m.h) {
            Some("the viewport was resized since the last screenshot")
        } else if moved(self.sx, m.sx) || moved(self.sy, m.sy) {
            Some("the page scrolled since the last screenshot")
        } else {
            None
        }
    }
}

/// Outcome of [`ChromiumBackend::ensure_connected`].
#[derive(PartialEq, Eq)]
enum Connection {
    Existing,
    Fresh,
}

impl ChromiumBackend {
    pub fn new(
        config: Arc<Config>,
        launcher: Arc<ChromiumLauncherManager>,
        session_jar: Arc<SessionJar>,
    ) -> Self {
        Self::with_secrets(
            config,
            launcher,
            session_jar,
            Arc::new(SecretBroker::new_in_memory()),
            None,
            vec!["*".to_string()],
        )
    }

    pub fn with_secrets(
        config: Arc<Config>,
        launcher: Arc<ChromiumLauncherManager>,
        session_jar: Arc<SessionJar>,
        secrets: Arc<SecretBroker>,
        passkey_profile: Option<String>,
        allowed_profiles: Vec<String>,
    ) -> Self {
        Self {
            config,
            launcher,
            session_jar,
            secrets,
            passkey_profile,
            allowed_profiles,
            client: None,
            launcher_session_id: None,
            cdp_session_id: None,
            header_task: None,
            attach_task: None,
            webauthn_task: None,
            virtual_auth: Arc::new(StdMutex::new(VirtualAuthState::default())),
            nav_guard: Arc::new(NavGuard::new()),
            nav_interception: false,
            current_url: None,
            current_snapshot: None,
            filled_values: HashMap::new(),
            secret_filled_refs: HashSet::new(),
            configured_host: None,
            applied_ua: None,
            init_script_ids: Vec::new(),
            closed: false,
            instance_epoch: 0,
            last_shot: None,
        }
    }

    fn allows_passkey_profile(&self, passkey_profile: Option<&str>) -> bool {
        if self.allowed_profiles.iter().any(|p| p == "*") {
            return true;
        }
        passkey_profile
            .map(|p| {
                self.allowed_profiles
                    .iter()
                    .any(|a| crate::auth::glob_match(a, p))
            })
            .unwrap_or(false)
    }

    fn live_client(&self) -> Option<&Arc<CdpClient>> {
        self.client.as_ref().filter(|c| !c.is_closed())
    }

    async fn cdp_call(&self, method: &str, params: Value) -> Result<Value> {
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        client
            .call_with_session(method, params, self.cdp_session_id.as_deref())
            .await
    }

    /// Drop the CDP connection + sidecar session and all per-instance state.
    async fn teardown_instance(&mut self) {
        self.sync_passkeys_from_cdp().await;
        for task in [
            self.header_task.take(),
            self.attach_task.take(),
            self.webauthn_task.take(),
        ]
        .into_iter()
        .flatten()
        {
            task.abort();
        }
        if let Ok(mut va) = self.virtual_auth.lock() {
            va.authenticator_id = None;
            va.loaded.clear();
        }
        // A new instance starts without fills (the page is reloaded, never refilled).
        self.nav_guard = Arc::new(NavGuard::new());
        self.nav_interception = false;
        if let Some(client) = self.client.take() {
            client.close().await;
        }
        if let Some(id) = self.launcher_session_id.take() {
            self.launcher.destroy_session(&id).await;
        }
        self.cdp_session_id = None;
        self.configured_host = None;
        self.applied_ua = None;
        self.init_script_ids.clear();
    }

    async fn ensure_connected(&mut self) -> Result<Connection> {
        if self.closed {
            return Err(BrowserError::NoActivePage);
        }
        if self.live_client().is_some() {
            return Ok(Connection::Existing);
        }
        if self.client.is_some() {
            // The sidecar reaped (idle) or lost (crash) this Chromium instance: release
            // the stale slot before respawning.
            tracing::info!("chromium CDP connection closed; respawning sidecar session");
            self.teardown_instance().await;
        }

        let launcher_session = self.launcher.spawn_session().await?;
        let timeout = Duration::from_millis(
            self.config
                .defaults
                .timeout_ms
                .max(self.launcher.config().startup_timeout_ms),
        );
        let client = match CdpClient::connect_with_bearer(
            &launcher_session.ws_url,
            timeout,
            self.launcher.bearer_token(),
        )
        .await
        {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.launcher.destroy_session(&launcher_session.id).await;
                return Err(e);
            }
        };

        // Attach to a page target when connected to Chromium's browser-level CDP endpoint.
        // If connected directly to a page-level endpoint (or mock CDP server), these are
        // best-effort and fall back to root-level CDP calls.
        let mut cdp_session_id = None;
        let mut main_target_id = None;
        if let Ok(target_res) = client
            .call("Target.createTarget", json!({ "url": "about:blank" }))
            .await
        {
            if let Some(tid) = target_res.get("targetId").and_then(|v| v.as_str()) {
                main_target_id = Some(tid.to_string());
                if let Ok(attach_res) = client
                    .call(
                        "Target.attachToTarget",
                        json!({ "targetId": tid, "flatten": true }),
                    )
                    .await
                {
                    if let Some(sid) = attach_res.get("sessionId").and_then(|v| v.as_str()) {
                        cdp_session_id = Some(sid.to_string());
                    }
                }
            }
        }

        self.launcher_session_id = Some(launcher_session.id);
        self.cdp_session_id = cdp_session_id;
        self.client = Some(client);
        self.instance_epoch += 1;

        // Configure per-session download directory via browser-level CDP.
        if let (Some(ref dl_dir), Some(ref c)) = (&launcher_session.download_dir, &self.client) {
            if let Err(e) = c
                .call(
                    "Browser.setDownloadBehavior",
                    json!({
                        "behavior": "allow",
                        "downloadPath": dl_dir,
                        "eventsEnabled": true,
                    }),
                )
                .await
            {
                tracing::warn!("Browser.setDownloadBehavior failed: {e}");
            }
        }

        // NOTE: deliberately no `Runtime.enable` — it is a well-known CDP bot-detection
        // signal and `Runtime.evaluate` works without it.
        let _ = self.cdp_call("Page.enable", json!({})).await;
        let _ = self.cdp_call("Network.enable", json!({})).await;
        self.setup_webauthn_authenticator().await;
        // Secret submission guard first, so it runs before any page script: registered
        // before the first navigation, in its own isolated world.
        if let Some(client) = self.client.clone() {
            install_guard_bootstrap(
                &client,
                self.cdp_session_id.as_deref(),
                GuardWorld::Isolated,
            )
            .await;
            self.attach_task = start_popup_guard(&client, main_target_id).await;
        }

        // Global default headers go everywhere; per-domain headers are added only to
        // matching requests by the Fetch interceptor.
        let _ = self
            .cdp_call(
                "Network.setExtraHTTPHeaders",
                default_extra_headers_params(&self.config),
            )
            .await;
        // Browser-level (no session): covers every target, popups included.
        if let Some(client) = self.client.clone() {
            self.header_task = start_request_interceptor(
                &client,
                None,
                &self.config,
                Some(Arc::clone(&self.nav_guard)),
            )
            .await;
        }

        // Carry over existing cookies from SessionJar (e.g. encrypted profile or 1-click extension handoff)
        let cookies = self.session_jar.export_cookies();
        if !cookies.is_empty() {
            self.push_cookies_to_cdp(&cookies).await;
        }

        Ok(Connection::Fresh)
    }

    /// Ensure a live instance; if it had to be (re)spawned, reload the last page so
    /// ref-based actions keep working after a sidecar idle-reap or crash.
    /// Returns `true` when the page was reloaded.
    async fn ensure_live_page(&mut self) -> Result<bool> {
        if self.ensure_connected().await? == Connection::Fresh {
            if let Some(url) = self.current_url.clone() {
                tracing::info!(url = %url, "reloading page after chromium respawn");
                self.load(&url).await?;
                self.restore_scroll().await;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// After a respawn reload, scroll back to where the last screenshot was taken if it
    /// was of this page. Best-effort and only a convenience: `click_at` still requires a
    /// new screenshot, since the reloaded page may render differently.
    async fn restore_scroll(&self) {
        let Some(shot) = self.last_shot.as_ref() else {
            return;
        };
        let here = self.current_url.as_ref().map(Url::as_str);
        if here != Some(shot.href.as_str()) || (shot.sx == 0.0 && shot.sy == 0.0) {
            return;
        }
        if !(shot.sx.is_finite() && shot.sy.is_finite()) {
            return;
        }
        let js = format!("window.scrollTo({}, {}); \"OK\"", shot.sx, shot.sy);
        if let Err(e) = self.eval_string(&js).await {
            tracing::debug!("restoring the scroll position after respawn failed: {e}");
        }
    }

    async fn push_cookies_to_cdp(&self, cookies: &[StoredCookie]) {
        for c in cookies {
            let mut param = json!({
                "name": c.name,
                "value": c.value,
                "path": c.path,
                "secure": c.secure,
                "httpOnly": c.http_only,
            });
            let host = c.domain.trim_start_matches('.');
            if c.host_only {
                // A `domain` would widen a host-only cookie to all subdomains.
                let scheme = if c.secure { "https" } else { "http" };
                param["url"] = json!(format!("{scheme}://{host}{}", c.path));
            } else {
                param["domain"] = json!(format!(".{host}"));
            }
            if let Some(exp) = c.expires {
                param["expires"] = json!(exp as f64);
            }
            if let Some(ss) = c.same_site.as_deref().and_then(normalize_same_site) {
                param["sameSite"] = json!(ss);
            }
            let _ = self.cdp_call("Network.setCookie", param).await;
        }
    }

    /// Apply per-host UA / init scripts / resource blocking, resetting whatever the
    /// previous host configured so nothing leaks across hosts.
    async fn apply_domain_hooks(&mut self, url: &Url) -> Result<()> {
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        if self.configured_host.as_deref() == Some(host.as_str()) {
            return Ok(());
        }

        let profile: EffectiveDomainProfile = self.config.resolve_domain(&host);

        // Only override User-Agent if explicitly set via profile handoff, domain rule, or
        // [chromium].user_agent — never clobber headed Chromium's realistic desktop UA with
        // defaults.user_agent ("browserd/0.2 (AI-Agent)").
        let effective_ua = self
            .session_jar
            .user_agent()
            .or(profile.domain_user_agent.clone())
            .or_else(|| self.launcher.config().user_agent.clone());
        if effective_ua != self.applied_ua {
            // An empty userAgent clears the override (back to native Chromium UA).
            let params = match effective_ua.as_deref() {
                Some(ua) => ua_override_params(ua),
                None => json!({ "userAgent": "" }),
            };
            let _ = self.cdp_call("Network.setUserAgentOverride", params).await;
            self.applied_ua = effective_ua;
        }

        for id in std::mem::take(&mut self.init_script_ids) {
            let _ = self
                .cdp_call(
                    "Page.removeScriptToEvaluateOnNewDocument",
                    json!({ "identifier": id }),
                )
                .await;
        }
        for script in &profile.init_scripts {
            if let Ok(res) = self
                .cdp_call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    json!({ "source": script }),
                )
                .await
            {
                if let Some(id) = res.get("identifier").and_then(|v| v.as_str()) {
                    self.init_script_ids.push(id.to_string());
                }
            }
        }

        // Always set (an empty list clears the previous host's blocking).
        let blocked_urls = resource_types_to_blocked_patterns(&profile.block_resource_types);
        let _ = self
            .cdp_call("Network.setBlockedURLs", json!({ "urls": blocked_urls }))
            .await;

        // Strictly scope virtual-authenticator passkeys to the current host's RP ID.
        self.sync_passkeys_for_host(&host).await;

        self.configured_host = Some(host);
        Ok(())
    }

    /// Enable CDP WebAuthn virtual authenticator (CTAP2 internal platform authenticator)
    /// and spawn lossless event listeners to persist newly registered credentials and
    /// updated `signCount` values immediately into the encrypted vault.
    async fn setup_webauthn_authenticator(&mut self) {
        let Some(client) = self.client.clone() else {
            return;
        };
        if let Err(e) = self
            .cdp_call("WebAuthn.enable", json!({ "enableUI": false }))
            .await
        {
            tracing::debug!("WebAuthn.enable unavailable: {e}");
            return;
        }
        let auth_res = match self
            .cdp_call(
                "WebAuthn.addVirtualAuthenticator",
                json!({
                    "options": {
                        "protocol": "ctap2",
                        "transport": "internal",
                        "hasResidentKey": true,
                        "hasUserVerification": true,
                        "isUserVerified": true,
                        "automaticPresenceSimulation": true
                    }
                }),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("WebAuthn.addVirtualAuthenticator failed: {e}");
                return;
            }
        };
        let Some(auth_id) = auth_res
            .get("authenticatorId")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            tracing::warn!("WebAuthn.addVirtualAuthenticator returned no authenticatorId");
            return;
        };

        if let Ok(mut va) = self.virtual_auth.lock() {
            va.authenticator_id = Some(auth_id.clone());
            va.loaded.clear();
        }

        let mut added_rx = client.subscribe_webauthn_added();
        let mut asserted_rx = client.subscribe_webauthn_asserted();
        let secrets = Arc::clone(&self.secrets);
        let virtual_auth = Arc::clone(&self.virtual_auth);
        let passkey_profile = self.passkey_profile.clone();

        self.webauthn_task = Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    ev = added_rx.recv() => {
                        let Some(ev) = ev else { break };
                        if ev.params.get("authenticatorId").and_then(Value::as_str) != Some(auth_id.as_str()) {
                            continue;
                        }
                        if let Some(cred) = ev.params.get("credential") {
                            persist_cdp_credential_added(&secrets, &virtual_auth, cred, passkey_profile.as_deref());
                        }
                    }
                    ev = asserted_rx.recv() => {
                        let Some(ev) = ev else { break };
                        if ev.params.get("authenticatorId").and_then(Value::as_str) != Some(auth_id.as_str()) {
                            continue;
                        }
                        if let Some(cred) = ev.params.get("credential") {
                            persist_cdp_credential_asserted(&secrets, cred, passkey_profile.as_deref());
                        }
                    }
                }
            }
        }));
    }

    /// Reconcile the virtual authenticator's credentials with the vault for `host`:
    /// first persist any newly added/updated credentials from CDP, remove any credentials
    /// whose `rp_id` does not match `host`, then inject vault passkeys matching `host`.
    async fn sync_passkeys_for_host(&self, host: &str) {
        let auth_id = {
            let Ok(va) = self.virtual_auth.lock() else {
                return;
            };
            va.authenticator_id.clone()
        };
        let Some(auth_id) = auth_id else {
            return;
        };

        // 1. Persist any pending registrations or signCount bumps before switching hosts.
        self.sync_passkeys_from_cdp().await;

        // 2. Remove previously injected credentials that do not match the new host.
        let to_remove: Vec<(String, String)> = {
            let Ok(va) = self.virtual_auth.lock() else {
                return;
            };
            va.loaded
                .iter()
                .filter(|(rp, _)| !rp_id_matches_host(rp, host))
                .cloned()
                .collect()
        };
        for (rp, cred_key) in to_remove {
            let Ok(raw) = decode_b64_any(&cred_key, "credential_id") else {
                tracing::warn!(
                    rp_id = %rp,
                    "failed to decode credential id for WebAuthn.removeCredential"
                );
                continue;
            };
            let b64_std = base64::engine::general_purpose::STANDARD.encode(raw);
            match self
                .cdp_call(
                    "WebAuthn.removeCredential",
                    json!({ "authenticatorId": auth_id, "credentialId": b64_std }),
                )
                .await
            {
                Ok(_) => {
                    if let Ok(mut va) = self.virtual_auth.lock() {
                        va.loaded.remove(&(rp, cred_key));
                    }
                }
                Err(e) => {
                    // Keep tracked in va.loaded so the next host change retries removal.
                    tracing::warn!(
                        rp_id = %rp,
                        "WebAuthn.removeCredential failed: {e}"
                    );
                }
            }
        }

        // 3. Inject vault passkeys strictly scoped to `(profile, rp_id)`.
        // Fails closed: ephemeral sessions (`passkey_profile == None`) receive ZERO passkeys.
        let Some(active_profile) = self
            .passkey_profile
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        else {
            return;
        };
        if !self.allows_passkey_profile(Some(active_profile)) {
            return;
        }
        let matching = self.secrets.passkeys_for_host(Some(active_profile), host);
        for cred in matching {
            if cred.profile.as_deref() != Some(active_profile)
                || !self.allows_passkey_profile(cred.profile.as_deref())
            {
                continue;
            }
            let key = (cred.rp_id.clone(), cred.credential_id_key.clone());
            let already_loaded = self
                .virtual_auth
                .lock()
                .map(|va| va.loaded.contains(&key))
                .unwrap_or(false);
            if already_loaded {
                continue;
            }
            let mut cred_obj = json!({
                "credentialId": cred.credential_id_b64,
                "isResidentCredential": true,
                "rpId": cred.rp_id,
                "privateKey": cred.private_key_pkcs8_b64.as_str(),
                "signCount": cred.sign_count,
                "userHandle": cred.user_handle_b64.clone().unwrap_or_default(),
            });
            if let Some(be) = cred.backup_eligibility {
                cred_obj["backupEligibility"] = json!(be);
            }
            if let Some(bs) = cred.backup_state {
                cred_obj["backupState"] = json!(bs);
            }
            if cred_obj["userHandle"].as_str() == Some("") {
                // Some Chromium versions require a non-empty userHandle for resident credentials.
                cred_obj.as_object_mut().unwrap().remove("userHandle");
            }
            match self
                .cdp_call(
                    "WebAuthn.addCredential",
                    json!({
                        "authenticatorId": auth_id,
                        "credential": cred_obj,
                    }),
                )
                .await
            {
                Ok(_) => {
                    if let Ok(mut va) = self.virtual_auth.lock() {
                        va.loaded.insert(key);
                    }
                    tracing::info!(
                        rp_id = %cred.rp_id,
                        profile = %active_profile,
                        sign_count = cred.sign_count,
                        "injected passkey into virtual authenticator"
                    );
                }
                Err(e) => {
                    // Never log credential material or private key.
                    tracing::warn!(
                        rp_id = %cred.rp_id,
                        profile = %active_profile,
                        "WebAuthn.addCredential failed: {e}"
                    );
                }
            }
        }
    }

    /// Poll `WebAuthn.getCredentials` and persist any newly registered passkeys or
    /// incremented `signCount` values back to the encrypted vault.
    /// Ephemeral sessions (`passkey_profile == None`) never persist passkeys.
    async fn sync_passkeys_from_cdp(&self) {
        let Some(active_profile) = self
            .passkey_profile
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        else {
            return;
        };
        if self.live_client().is_none() {
            return;
        }
        let auth_id = {
            let Ok(va) = self.virtual_auth.lock() else {
                return;
            };
            va.authenticator_id.clone()
        };
        let Some(auth_id) = auth_id else {
            return;
        };
        let Ok(res) = self
            .cdp_call(
                "WebAuthn.getCredentials",
                json!({ "authenticatorId": auth_id }),
            )
            .await
        else {
            return;
        };
        let Some(creds) = res.get("credentials").and_then(Value::as_array) else {
            return;
        };
        for cred in creds {
            persist_cdp_credential_added(
                &self.secrets,
                &self.virtual_auth,
                cred,
                Some(active_profile),
            );
        }
    }

    /// Re-apply hooks when a click/submit navigated to another host.
    async fn reapply_hooks_if_host_changed(&mut self) {
        if let Some(url) = self.current_url.clone() {
            let host = url.host_str().map(str::to_ascii_lowercase);
            if host.is_some() && host != self.configured_host {
                let _ = self.apply_domain_hooks(&url).await;
            }
        }
    }

    async fn sync_cookies_from_cdp(&self) {
        if self.live_client().is_none() {
            return;
        }
        if let Ok(res) = self.cdp_call("Network.getAllCookies", json!({})).await {
            if let Some(arr) = res.get("cookies").and_then(|c| c.as_array()) {
                let mut imported = Vec::with_capacity(arr.len());
                for item in arr {
                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let value = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    let domain = item.get("domain").and_then(|v| v.as_str()).unwrap_or("");
                    let path = item.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                    let secure = item
                        .get("secure")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let http_only = item
                        .get("httpOnly")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let expires = item
                        .get("expires")
                        .and_then(|v| v.as_f64())
                        .filter(|&e| e > 0.0)
                        .map(|e| e as i64);
                    let same_site = item
                        .get("sameSite")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);

                    if !name.is_empty() && !domain.is_empty() {
                        imported.push(StoredCookie {
                            name: name.to_string(),
                            value: value.to_string(),
                            domain: domain.to_string(),
                            path: path.to_string(),
                            secure,
                            http_only,
                            expires,
                            same_site,
                            // CDP reports domain cookies with a leading dot.
                            host_only: !domain.starts_with('.'),
                        });
                    }
                }
                if !imported.is_empty() {
                    self.session_jar.import_cookies(imported);
                }
            }
        }
    }

    async fn eval_string(&self, expression: &str) -> Result<String> {
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        eval_on(client, self.cdp_session_id.as_deref(), expression, None).await
    }

    /// Evaluate guard JS in the main frame's guard world (see [`guard_context`]).
    async fn eval_guard(&self, expression: &str) -> Result<String> {
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        let sid = self.cdp_session_id.as_deref();
        let ctx = guard_context(client, sid).await?;
        eval_on(client, sid, expression, Some(ctx)).await
    }

    async fn fetch_html(&self) -> Result<String> {
        if let Ok(html) = self
            .eval_string("document.documentElement ? document.documentElement.outerHTML : ''")
            .await
        {
            if !html.is_empty() {
                return Ok(html);
            }
        }

        let doc = self
            .cdp_call("DOM.getDocument", json!({ "depth": 1 }))
            .await?;
        let node_id = doc
            .pointer("/root/nodeId")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| BrowserError::Internal("DOM.getDocument missing root.nodeId".into()))?;
        let outer = self
            .cdp_call("DOM.getOuterHTML", json!({ "nodeId": node_id }))
            .await?;
        Ok(outer
            .get("outerHTML")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string())
    }

    /// Read live non-secret `.value` properties from interactive DOM elements over CDP.
    /// SECURITY: `type="password"` inputs are skipped inside JS and `secret_filled_refs`
    /// are excluded before distillation so secret values never leak into snapshots.
    async fn fetch_live_input_values(&self) -> HashMap<String, String> {
        let mut values = self.filled_values.clone();
        let js = format!(
            r#"(function() {{
                {els}
                const out = {{}};
                for (let i = 0; i < els.length; i++) {{
                    const el = els[i];
                    const tag = (el.tagName || "").toLowerCase();
                    if (tag !== "input" && tag !== "textarea" && tag !== "select") continue;
                    if (tag === "input" && (el.type || "").toLowerCase() === "password") continue;
                    if (typeof el.value === "string" && el.value.length > 0) {{
                        out["@" + (i + 1)] = el.value;
                    }}
                }}
                return JSON.stringify(out);
            }})()"#,
            els = interactive_els_js()
        );
        if let Ok(raw) = self.eval_string(&js).await {
            if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&raw) {
                for (k, v) in map {
                    if !self.secret_filled_refs.contains(&k) {
                        values.insert(k, v);
                    }
                }
            }
        }
        for secret_ref in &self.secret_filled_refs {
            values.remove(secret_ref);
        }
        values
    }

    async fn refresh_live_snapshot(&mut self) -> Result<DomSnapshot> {
        if let Ok(href) = self.eval_string("window.location.href").await {
            if let Ok(parsed) = Url::parse(&href) {
                if self.current_url.as_ref() != Some(&parsed) {
                    self.filled_values.clear();
                    self.secret_filled_refs.clear();
                    self.current_url = Some(parsed);
                }
            }
        }
        let url = self.current_url.clone().ok_or(BrowserError::NoActivePage)?;
        let html = self.fetch_html().await?;
        let live_values = self.fetch_live_input_values().await;
        let distilled = distill_html(&url, &html, &live_values, &self.secret_filled_refs);
        self.current_snapshot = Some(distilled.snapshot.clone());
        Ok(distilled.snapshot)
    }

    async fn wait_for_load_event(
        rx: &mut tokio::sync::broadcast::Receiver<crate::cdp::CdpEvent>,
        wait_ms: u64,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(ev)) if ev.method == "Page.loadEventFired" => break,
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
    }

    /// Navigate the connected instance to `target` and snapshot it.
    async fn load(&mut self, target: &Url) -> Result<DomSnapshot> {
        self.apply_domain_hooks(target).await?;
        self.filled_values.clear();
        self.secret_filled_refs.clear();

        let mut events = self
            .client
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?
            .subscribe();
        let res = self
            .cdp_call("Page.navigate", json!({ "url": target.as_str() }))
            .await?;
        if let Some(err) = res
            .get("errorText")
            .and_then(|v| v.as_str())
            .filter(|e| !e.is_empty())
        {
            return Err(BrowserError::Navigation(format!("{target}: {err}")));
        }

        Self::wait_for_load_event(&mut events, 5_000).await;
        self.current_url = Some(target.clone());
        self.sync_cookies_from_cdp().await;
        self.refresh_live_snapshot().await
    }

    /// Set an element's value; with `guard`, re-verified against the live page (see
    /// [`inject_value_js`]).
    async fn inject_value_via_cdp(
        &self,
        ref_id: &str,
        value: &str,
        guard: Option<&SecretFillGuard>,
    ) -> Result<()> {
        let target = RefTarget::resolve(self.current_snapshot.as_ref(), ref_id)?;
        let js = inject_value_js(&target, value, guard, GuardWorld::Isolated)?;
        check_inject_result(ref_id, &self.eval_guard(&js).await?)
    }

    /// Wait after a coordinate click: briefly (most clicks, e.g. CAPTCHA tiles, don't
    /// navigate), longer if a frame started loading, until the load event.
    async fn wait_for_click_settle(
        rx: &mut tokio::sync::broadcast::Receiver<crate::cdp::CdpEvent>,
    ) {
        let start = tokio::time::Instant::now();
        let mut deadline = start + Duration::from_millis(400);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(ev)) if ev.method == "Page.loadEventFired" => break,
                Ok(Ok(ev))
                    if matches!(
                        ev.method.as_str(),
                        "Page.frameStartedLoading"
                            | "Page.frameRequestedNavigation"
                            | "Page.frameScheduledNavigation"
                    ) =>
                {
                    deadline = start + Duration::from_millis(3_000);
                }
                Ok(Ok(_)) | Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                _ => break,
            }
        }
    }

    async fn page_metrics(&self) -> Result<PageMetrics> {
        let raw = self.eval_string(PAGE_METRICS_JS).await?;
        serde_json::from_str(&raw)
            .map_err(|_| BrowserError::Internal("could not read page metrics".to_string()))
    }

    /// Mask secrets, capture, verify, and always unmask (see [`masked_capture`]). Runs
    /// in its own task so the unmask still happens if the caller (e.g. an HTTP request
    /// whose client disconnected) is dropped mid-capture.
    async fn spawn_masked_capture(&self, params: Value) -> Result<(Value, u64)> {
        let client = Arc::clone(self.client.as_ref().ok_or(BrowserError::NoActivePage)?);
        let sid = self.cdp_session_id.clone();
        let secret_idxs: Vec<usize> = self
            .secret_filled_refs
            .iter()
            .filter_map(|r| parse_ref_index(r).ok())
            .collect();
        tokio::spawn(
            async move { masked_capture(&client, sid.as_deref(), &secret_idxs, params).await },
        )
        .await
        .map_err(|_| BrowserError::Internal("screenshot task failed".to_string()))?
    }

    /// Report (as a 403) any submission blocked since the last check, by the in-page
    /// guard of the main document or of a same-origin frame, or by the browser-level
    /// navigation check; it was already cancelled. Evaluation errors are ignored
    /// (nothing to report from a page that can't be reached).
    async fn report_guard_violation(&self) -> Result<()> {
        let in_page = match self.eval_guard(FRAMES_GUARD_VIOLATION_JS).await {
            Ok(res) => check_guard_violation(&res),
            Err(_) => Ok(()),
        };
        if self.nav_guard.take_blocked() > 0 {
            return check_guard_violation("BLOCKED:1");
        }
        in_page
    }

    /// Record a secret about to be filled with the browser-level navigation check, and
    /// start intercepting navigations for it if that's not on yet. Fails closed: no
    /// interception, no fill.
    async fn arm_nav_guard(&mut self, value: &str, guard: &SecretFillGuard) -> Result<()> {
        let mut origins = vec![guard.page_origin.clone()];
        origins.extend(guard.form_origin.clone());
        self.nav_guard.record(value, origins);
        if self.nav_interception {
            return Ok(());
        }
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        if self.header_task.is_none() {
            return Err(BrowserError::SecurityViolation(
                "navigation check unavailable; secret not filled".to_string(),
            ));
        }
        enable_request_interception(client, None, &self.config)
            .await
            .map_err(|_| {
                BrowserError::SecurityViolation(
                    "could not start the navigation check; secret not filled".to_string(),
                )
            })?;
        self.nav_interception = true;
        Ok(())
    }
}

/// Auto-attach to every page the browser opens (popups from `window.open`, links with
/// `target=_blank`, ...), each paused before it runs, and register the isolated-world
/// guard in it before resuming it. A popup's initial `about:blank` document can be
/// scripted by its opener before this runs (it is created synchronously), so that one
/// document may lack the guard; the browser-level navigation check covers it.
async fn start_popup_guard(
    client: &Arc<CdpClient>,
    main_target_id: Option<String>,
) -> Option<tokio::task::JoinHandle<()>> {
    let mut attached = client.subscribe_attached_targets();
    if let Err(e) = client
        .call(
            "Target.setAutoAttach",
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": true,
                "flatten": true,
                "filter": [{ "type": "page", "exclude": false }],
            }),
        )
        .await
    {
        tracing::warn!(error = %e, "Target.setAutoAttach failed; popups get no in-page guard");
        return None;
    }
    let client = Arc::clone(client);
    Some(tokio::spawn(async move {
        while let Some(ev) = attached.recv().await {
            let Some(sid) = ev.params.get("sessionId").and_then(Value::as_str) else {
                continue;
            };
            let target = ev
                .params
                .pointer("/targetInfo/targetId")
                .and_then(Value::as_str);
            if target.is_some() && target == main_target_id.as_deref() {
                // Our own page (already guarded), attached a second time.
                continue;
            }
            let (client, sid) = (Arc::clone(&client), sid.to_string());
            tokio::spawn(async move {
                install_guard_bootstrap(&client, Some(&sid), GuardWorld::Isolated).await;
                let _ = client
                    .call_with_session("Runtime.runIfWaitingForDebugger", json!({}), Some(&sid))
                    .await;
            });
        }
    }))
}

/// The execution context of the guard's isolated world ([`GUARD_WORLD`]) in the main
/// frame's current document.
///
/// Chromium runs an isolated world's init script when the document's main-world context
/// is created, and creates that lazily: a page without script has none yet. So the main
/// world is touched first; the guard is then in place (or the document is broken and
/// the guard JS fails closed with `GUARD_UNAVAILABLE`).
async fn guard_context(client: &CdpClient, sid: Option<&str>) -> Result<i64> {
    eval_on(client, sid, "0", None).await?;
    let tree = client
        .call_with_session("Page.getFrameTree", json!({}), sid)
        .await?;
    let frame_id = tree
        .pointer("/frameTree/frame/id")
        .and_then(Value::as_str)
        .ok_or_else(|| BrowserError::Internal("Page.getFrameTree returned no frame".into()))?;
    client
        .call_with_session(
            "Page.createIsolatedWorld",
            json!({ "frameId": frame_id, "worldName": GUARD_WORLD }),
            sid,
        )
        .await?
        .get("executionContextId")
        .and_then(Value::as_i64)
        .ok_or_else(|| BrowserError::Internal("no guard execution context".into()))
}

/// Hand the closed shadow roots of the page (and its same-process frames) to the
/// guard's `addRoot`, so the mask JS reaches into them: the isolated world can't wrap
/// the page's `attachShadow` to see them created. Best-effort (the DOM is read to a
/// bounded depth). On a large app (the GCP console) this reply alone is tens of MiB,
/// so every hop must accept `cdp::CDP_MAX_MESSAGE_BYTES`, the launcher's proxy too.
async fn hand_closed_shadow_roots(client: &CdpClient, sid: Option<&str>, ctx: i64) {
    let Ok(doc) = client
        .call_with_session(
            "DOM.getDocument",
            json!({ "depth": 48, "pierce": true }),
            sid,
        )
        .await
    else {
        return;
    };
    let mut roots = Vec::new();
    collect_closed_shadow_roots(&doc["root"], &mut roots);
    for backend_id in roots {
        let Ok(node) = client
            .call_with_session(
                "DOM.resolveNode",
                json!({ "backendNodeId": backend_id, "executionContextId": ctx, "objectGroup": "browserd-mask" }),
                sid,
            )
            .await
        else {
            continue;
        };
        let Some(object_id) = node.pointer("/object/objectId").and_then(Value::as_str) else {
            continue;
        };
        let _ = client
            .call_with_session(
                "Runtime.callFunctionOn",
                json!({
                    "objectId": object_id,
                    "functionDeclaration": format!(
                        "function () {{ const G = window[{GUARD_KEY:?}]; if (G && G.addRoot) G.addRoot(this); }}"
                    ),
                }),
                sid,
            )
            .await;
    }
    let _ = client
        .call_with_session(
            "Runtime.releaseObjectGroup",
            json!({ "objectGroup": "browserd-mask" }),
            sid,
        )
        .await;
}

/// `backendNodeId`s of the closed shadow roots in a `DOM.getDocument` (pierce) tree.
fn collect_closed_shadow_roots(node: &Value, out: &mut Vec<i64>) {
    if let Some(roots) = node.get("shadowRoots").and_then(Value::as_array) {
        for r in roots {
            if r.get("shadowRootType").and_then(Value::as_str) == Some("closed") {
                out.extend(r.get("backendNodeId").and_then(Value::as_i64));
            }
        }
    }
    for key in ["children", "shadowRoots"] {
        for child in node
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            collect_closed_shadow_roots(child, out);
        }
    }
    for key in ["contentDocument", "templateContent"] {
        if let Some(child) = node.get(key) {
            collect_closed_shadow_roots(child, out);
        }
    }
}

/// `Runtime.evaluate` of `expression` (in `context`, else the main world), returning its
/// string value.
async fn eval_on(
    client: &CdpClient,
    sid: Option<&str>,
    expression: &str,
    context: Option<i64>,
) -> Result<String> {
    let mut params = json!({
        "expression": expression,
        "returnByValue": true,
        "awaitPromise": true
    });
    if let Some(ctx) = context {
        params["contextId"] = json!(ctx);
    }
    let res = client
        .call_with_session("Runtime.evaluate", params, sid)
        .await?;

    if let Some(exc) = res.get("exceptionDetails") {
        let text = exc
            .get("text")
            .and_then(|t| t.as_str())
            .unwrap_or("JS evaluation exception");
        return Err(BrowserError::Internal(format!("CDP Runtime error: {text}")));
    }

    Ok(res
        .pointer("/result/value")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string())
}

/// Attempts of [`masked_capture_once`] per screenshot.
const MASKED_CAPTURE_ATTEMPTS: usize = 3;

/// [`masked_capture_once`], retried up to [`MASKED_CAPTURE_ATTEMPTS`] times when masking
/// or its verification failed (e.g. an Angular form re-rendering its fields between the
/// mask and the capture), after waiting for the DOM to settle ([`DOM_SETTLE_JS`]). Every
/// attempt is fail-closed on its own: an image is only ever returned from an attempt
/// whose mask was applied and verified, and every attempt unmasks. Other failures (the
/// capture itself, a lost connection) are not retried.
async fn masked_capture(
    client: &CdpClient,
    sid: Option<&str>,
    secret_idxs: &[usize],
    params: Value,
) -> Result<(Value, u64)> {
    let mut attempt = 1;
    loop {
        let res = masked_capture_once(client, sid, secret_idxs, params.clone()).await;
        if res.is_ok() {
            return res;
        }
        if client.is_closed() {
            // The instance is gone, and whatever was masked with it: nothing to retry on.
            return Err(BrowserError::Internal(
                "chromium connection lost during the screenshot; take it again".to_string(),
            ));
        }
        if !matches!(res, Err(BrowserError::SecurityViolation(_)))
            || attempt >= MASKED_CAPTURE_ATTEMPTS
        {
            return res;
        }
        tracing::info!(
            attempt,
            "screenshot: masking could not be verified; retrying once the page settles"
        );
        attempt += 1;
        settle_dom(client, sid).await;
    }
}

/// Wait (bounded, see [`DOM_SETTLE_JS`]) until the page's DOM stops changing.
async fn settle_dom(client: &CdpClient, sid: Option<&str>) {
    let settled = match guard_context(client, sid).await {
        Ok(ctx) => eval_on(client, sid, DOM_SETTLE_JS, Some(ctx)).await.is_ok(),
        Err(_) => false,
    };
    if !settled {
        // No document to observe (e.g. mid-navigation): give it a moment instead.
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Mask secrets ([`screenshot_mask_js`]), capture, verify that nothing was unmasked or
/// added during the capture ([`SCREENSHOT_VERIFY_JS`]), and always unmask. Fails
/// closed: no capture unless masking verifiably succeeded, and the image is discarded
/// unless the verify step passes.
async fn masked_capture_once(
    client: &CdpClient,
    sid: Option<&str>,
    secret_idxs: &[usize],
    params: Value,
) -> Result<(Value, u64)> {
    // Mask, verify and unmask all run in the guard's isolated world of the same
    // document: if the page navigates in between, the verify step fails (discarded).
    let ctx = match guard_context(client, sid).await {
        Ok(ctx) => ctx,
        // Fails closed like a mask JS failure: no capture.
        Err(_) => return check_mask_result("").map(|_| (Value::Null, 0)),
    };
    // A popup opened by page script can put this tab in the background, where
    // Page.captureScreenshot may hang and time out. Bring it forward before masking
    // so nothing extra sits between the mask and the capture.
    let _ = client
        .call_with_session("Page.bringToFront", json!({}), sid)
        .await;
    hand_closed_shadow_roots(client, sid, ctx).await;
    let masked = match eval_on(client, sid, &screenshot_mask_js(secret_idxs), Some(ctx)).await {
        Ok(res) => check_mask_result(&res),
        Err(_) => check_mask_result(""),
    };
    let outcome = match masked {
        Ok(n) => match client
            .call_with_session("Page.captureScreenshot", params, sid)
            .await
        {
            Ok(capture) => {
                let verified = match eval_on(client, sid, SCREENSHOT_VERIFY_JS, Some(ctx)).await {
                    Ok(res) => check_verify_result(&res),
                    Err(_) => check_verify_result(""),
                };
                verified.map(|()| (capture, n))
            }
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    // Always restore, even if masking, the capture or the verify step failed.
    if eval_on(client, sid, SCREENSHOT_UNMASK_JS, Some(ctx))
        .await
        .is_err()
    {
        tracing::warn!("screenshot: restoring masked field styles failed");
    }
    outcome
}

#[derive(Deserialize)]
struct PageMetrics {
    w: f64,
    h: f64,
    dpr: f64,
    sx: f64,
    sy: f64,
    dw: f64,
    dh: f64,
    href: String,
}

/// Largest capture edge in device pixels (Chromium's max texture size).
const MAX_CAPTURE_EDGE: f64 = 16_384.0;

/// `Page.captureScreenshot` params for `opts`, and the resulting image pixels per CSS
/// pixel. A `full_page` clip is scaled down (never refused) so the image has at most
/// [`MAX_CAPTURE_PIXELS`] device pixels and no edge over [`MAX_CAPTURE_EDGE`]: the
/// reply then stays far below the CDP message limit, so an oversized page can't end
/// the connection (and with it the session's page state).
fn capture_params(opts: &ScreenshotOptions, metrics: &PageMetrics) -> (Value, f64) {
    let dpr = if metrics.dpr.is_finite() && metrics.dpr > 0.0 {
        metrics.dpr.min(8.0)
    } else {
        1.0
    };
    let mut params = json!({ "format": opts.format.cdp_name(), "fromSurface": true });
    if opts.format == ScreenshotFormat::Jpeg {
        params["quality"] = json!(opts.effective_quality());
    }
    if !opts.full_page {
        return (params, dpr);
    }
    // CSS size of the page, bounded first so a bogus metric can't overflow anything.
    let w = metrics.dw.clamp(1.0, MAX_CAPTURE_EDGE * 4.0);
    let h = metrics.dh.clamp(1.0, MAX_CAPTURE_EDGE * 4.0);
    let scale = 1.0_f64
        .min((MAX_CAPTURE_PIXELS / (w * h * dpr * dpr)).sqrt())
        .min(MAX_CAPTURE_EDGE / (w * dpr))
        .min(MAX_CAPTURE_EDGE / (h * dpr));
    params["captureBeyondViewport"] = json!(true);
    params["clip"] = json!({ "x": 0, "y": 0, "width": w, "height": h, "scale": scale });
    (params, scale * dpr)
}

/// Decoded size of standard (padded) base64 data, without decoding it.
fn base64_decoded_len(data: &str) -> usize {
    let pad = data
        .bytes()
        .rev()
        .take_while(|&b| b == b'=')
        .take(2)
        .count();
    (data.len() / 4 * 3).saturating_sub(pad)
}

/// `Network.setUserAgentOverride` params with `platform` + client-hint metadata derived
/// from the UA, so `navigator.platform`, `navigator.userAgentData` and `Sec-CH-UA*`
/// agree with the (e.g. macOS) UA instead of leaking the sidecar's Linux.
fn ua_override_params(ua: &str) -> Value {
    let (platform, ch_platform, platform_version) = if ua.contains("Windows") {
        ("Win32", "Windows", "10.0.0".to_string())
    } else if ua.contains("Android") {
        ("Linux armv8l", "Android", String::new())
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        let v = ua
            .split("Mac OS X ")
            .nth(1)
            .and_then(|s| s.split([')', ';']).next())
            .map(|s| s.replace('_', "."))
            .unwrap_or_default();
        ("MacIntel", "macOS", v)
    } else {
        ("Linux x86_64", "Linux", String::new())
    };
    let mut params = json!({ "userAgent": ua, "platform": platform });

    let version_of = |token: &str| {
        ua.split(token)
            .nth(1)
            .and_then(|s| s.split_whitespace().next())
            .map(str::to_string)
    };
    // Only Chromium-family UAs expose client hints.
    if let Some(full) = version_of("Chrome/") {
        let major = full.split('.').next().unwrap_or("").to_string();
        let (brand, brand_full) = match version_of("Edg/") {
            Some(edge) => ("Microsoft Edge", edge),
            None => ("Google Chrome", full.clone()),
        };
        let brand_major = brand_full.split('.').next().unwrap_or("").to_string();
        params["userAgentMetadata"] = json!({
            "brands": [
                { "brand": "Not_A Brand", "version": "24" },
                { "brand": "Chromium", "version": major },
                { "brand": brand, "version": brand_major },
            ],
            "fullVersionList": [
                { "brand": "Not_A Brand", "version": "24.0.0.0" },
                { "brand": "Chromium", "version": full },
                { "brand": brand, "version": brand_full },
            ],
            "platform": ch_platform,
            "platformVersion": platform_version,
            "architecture": if ch_platform == "Android" { "arm" } else { "x86" },
            "model": "",
            "mobile": ua.contains("Mobile"),
            "bitness": "64",
            "wow64": false,
        });
    }
    params
}

impl Drop for ChromiumBackend {
    fn drop(&mut self) {
        for task in [
            self.header_task.take(),
            self.attach_task.take(),
            self.webauthn_task.take(),
        ]
        .into_iter()
        .flatten()
        {
            task.abort();
        }
        if let Some(session_id) = self.launcher_session_id.take() {
            let launcher = Arc::clone(&self.launcher);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    launcher.destroy_session(&session_id).await;
                });
            }
        }
    }
}

#[async_trait]
impl BrowserBackend for ChromiumBackend {
    async fn navigate(&mut self, url: &str) -> Result<DomSnapshot> {
        let target = if let Ok(abs) = Url::parse(url) {
            abs
        } else if let Some(ref base) = self.current_url {
            base.join(url)
                .map_err(|e| BrowserError::InvalidUrl(format!("cannot resolve '{url}': {e}")))?
        } else {
            return Err(BrowserError::InvalidUrl(format!("invalid URL '{url}'")));
        };
        // SECURITY: a real Chromium would happily open file://, chrome://, view-source:,
        // etc. inside the sidecar. Only web origins are reachable through browserd.
        if !matches!(target.scheme(), "http" | "https") {
            return Err(BrowserError::InvalidUrl(format!(
                "unsupported URL scheme '{}' for chromium engine (only http/https)",
                target.scheme()
            )));
        }
        self.ensure_connected().await?;
        self.report_guard_violation().await?;
        self.load(&target).await
    }

    async fn snapshot(&mut self) -> Result<DomSnapshot> {
        if let Some(ref url) = self.current_url {
            if self.live_client().is_some() {
                self.report_guard_violation().await?;
                let html = self.fetch_html().await?;
                let live_values = self.fetch_live_input_values().await;
                let distilled = distill_html(url, &html, &live_values, &self.secret_filled_refs);
                // Actions resolve refs against the snapshot the agent last saw.
                self.current_snapshot = Some(distilled.snapshot.clone());
                return Ok(distilled.snapshot);
            }
        }
        // Instance reaped/lost (nothing was driven since the last action, which is why it
        // went idle): serve the last snapshot; the next action respawns and reloads.
        self.current_snapshot
            .clone()
            .ok_or(BrowserError::NoActivePage)
    }

    async fn click(&mut self, ref_id: &str) -> Result<DomSnapshot> {
        self.ensure_live_page().await?;
        self.report_guard_violation().await?;
        let target = RefTarget::resolve(self.current_snapshot.as_ref(), ref_id)?;
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        let mut events = client.subscribe();

        let res = self
            .eval_guard(&click_js(&target, GuardWorld::Isolated))
            .await?;
        check_action_result(Some(ref_id), &res)?;

        Self::wait_for_load_event(&mut events, 2_000).await;
        self.sync_cookies_from_cdp().await;
        self.sync_passkeys_from_cdp().await;
        let snap = self.refresh_live_snapshot().await;
        self.reapply_hooks_if_host_changed().await;
        snap
    }

    async fn fill(&mut self, ref_id: &str, value: &str) -> Result<()> {
        self.ensure_live_page().await?;
        self.report_guard_violation().await?;
        let snap = self
            .current_snapshot
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?;
        let el = snap
            .elements
            .iter()
            .find(|e| e.ref_id == ref_id)
            .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))?;
        if !el.is_fillable() {
            return Err(BrowserError::InvalidAction {
                ref_id: ref_id.to_string(),
                reason: format!("element kind {:?} is not fillable", el.kind),
            });
        }

        let is_password = el.is_password();
        self.inject_value_via_cdp(ref_id, value, None).await?;
        if is_password {
            self.filled_values.remove(ref_id);
        } else {
            self.filled_values
                .insert(ref_id.to_string(), value.to_string());
        }
        self.secret_filled_refs.remove(ref_id);
        let _ = self.refresh_live_snapshot().await;
        // The fill's input/change events may have triggered a (blocked) auto-submit.
        self.report_guard_violation().await
    }

    async fn fill_secret(
        &mut self,
        ref_id: &str,
        secret_handle: &str,
        broker: &SecretBroker,
    ) -> Result<()> {
        if self.ensure_live_page().await? {
            // Never put a secret into a reloaded page the agent hasn't seen: refs may
            // now point at a different field.
            return Err(BrowserError::InvalidAction {
                ref_id: ref_id.to_string(),
                reason: "chromium session was respawned and the page reloaded; take a new snapshot before fill_secret".to_string(),
            });
        }
        self.report_guard_violation().await?;
        let current_url = self
            .current_url
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?
            .clone();
        let snap = self
            .current_snapshot
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?;
        let guard = SecretFillGuard::from_snapshot(&current_url, snap, ref_id)?;
        let secret = broker.resolve_for_fill(
            secret_handle,
            &guard.page_origin,
            guard.form_origin.as_deref(),
        )?;
        // Navigations are checked before the value is in the page.
        self.arm_nav_guard(secret.expose(), &guard).await?;
        self.inject_value_via_cdp(ref_id, secret.expose(), Some(&guard))
            .await?;
        self.filled_values.remove(ref_id);
        self.secret_filled_refs.insert(ref_id.to_string());
        let _ = self.refresh_live_snapshot().await;
        // The fill's input/change events may have triggered a (blocked) auto-submit.
        self.report_guard_violation().await
    }

    async fn submit(&mut self, ref_id: Option<&str>) -> Result<DomSnapshot> {
        self.ensure_live_page().await?;
        self.report_guard_violation().await?;
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        let mut events = client.subscribe();

        let target = ref_id
            .map(|r| RefTarget::resolve(self.current_snapshot.as_ref(), r))
            .transpose()?;
        let res = self
            .eval_guard(&submit_js(target.as_ref(), GuardWorld::Isolated))
            .await?;
        check_action_result(ref_id, &res)?;

        Self::wait_for_load_event(&mut events, 3_000).await;
        self.sync_cookies_from_cdp().await;
        self.sync_passkeys_from_cdp().await;
        let snap = self.refresh_live_snapshot().await;
        self.reapply_hooks_if_host_changed().await;
        snap
    }

    async fn cookies(&self) -> Result<Vec<CookieInfo>> {
        self.sync_cookies_from_cdp().await;
        Ok(self.session_jar.list_info())
    }

    async fn import_cookies(
        &mut self,
        cookies: Vec<StoredCookie>,
        user_agent: Option<String>,
    ) -> Result<usize> {
        let count = cookies.len();
        self.session_jar.import_cookies(cookies.clone());
        if let Some(ref ua) = user_agent {
            self.session_jar.set_user_agent(Some(ua.clone()));
            if self.live_client().is_some() {
                let _ = self
                    .cdp_call("Network.setUserAgentOverride", ua_override_params(ua))
                    .await;
                self.applied_ua = Some(ua.clone());
            }
        }
        if self.live_client().is_some() && !cookies.is_empty() {
            self.push_cookies_to_cdp(&cookies).await;
        }
        Ok(count)
    }

    async fn close(&mut self) -> Result<()> {
        // Persist cookies set asynchronously after the last action (e.g. by page JS).
        self.sync_cookies_from_cdp().await;
        self.teardown_instance().await;
        self.filled_values.clear();
        self.secret_filled_refs.clear();
        self.current_snapshot = None;
        self.current_url = None;
        self.closed = true;
        Ok(())
    }

    fn current_url(&self) -> Option<&Url> {
        self.current_url.as_ref()
    }

    fn current_origin(&self) -> Option<String> {
        self.current_url
            .as_ref()
            .and_then(|u| canonical_origin(u).ok())
    }

    fn current_title(&self) -> Option<String> {
        self.current_snapshot
            .as_ref()
            .map(|s| s.title.clone())
            .filter(|t| !t.is_empty())
    }

    fn engine_name(&self) -> &'static str {
        "chromium"
    }

    async fn screenshot(&mut self, opts: ScreenshotOptions) -> Result<ScreenshotResult> {
        if self.current_url.is_none() {
            return Err(BrowserError::NoActivePage);
        }
        self.ensure_live_page().await?;
        self.report_guard_violation().await?;
        let metrics = self.page_metrics().await?;
        let (params, image_scale) = capture_params(&opts, &metrics);
        let (mut capture, masked_fields) = self.spawn_masked_capture(params).await?;
        let data_base64 = match capture.get_mut("data").map(Value::take) {
            Some(Value::String(d)) if !d.is_empty() => d,
            _ => {
                return Err(BrowserError::Internal(
                    "Page.captureScreenshot returned no image data".to_string(),
                ))
            }
        };
        let byte_len = base64_decoded_len(&data_base64);
        if byte_len > MAX_SCREENSHOT_BYTES {
            return Err(BrowserError::InvalidArgument(format!(
                "screenshot is {byte_len} bytes, over the {MAX_SCREENSHOT_BYTES}-byte limit; \
                 use format \"jpeg\" with a lower quality, or full_page: false"
            )));
        }
        self.last_shot = Some(ShotState::new(self.instance_epoch, &metrics));
        Ok(ScreenshotResult {
            mime_type: opts.format.mime_type().to_string(),
            data_base64,
            byte_len,
            url: metrics.href,
            viewport: Viewport {
                width: metrics.w,
                height: metrics.h,
                device_pixel_ratio: metrics.dpr,
                scroll_x: metrics.sx,
                scroll_y: metrics.sy,
            },
            full_page: opts.full_page,
            image_scale,
            masked_fields,
        })
    }

    async fn click_at(&mut self, x: f64, y: f64) -> Result<ClickAtResult> {
        validate_click_coords(x, y)?;
        if self.current_url.is_none() {
            return Err(BrowserError::NoActivePage);
        }
        if self.ensure_live_page().await? {
            // Coordinates came from a screenshot of the page before the respawn.
            return Err(BrowserError::InvalidArgument(
                "chromium session was respawned and the page reloaded; take a new screenshot before click_at".to_string(),
            ));
        }
        self.report_guard_violation().await?;
        // Coordinates from a screenshot only apply while the page still shows what it
        // showed: refuse instead of clicking whatever is there now.
        if let Some(shot) = self.last_shot.clone() {
            let stale = match self.page_metrics().await {
                Ok(m) => shot.stale_reason(self.instance_epoch, &m),
                Err(_) => Some("the page's viewport could not be read"),
            };
            if let Some(why) = stale {
                return Err(BrowserError::InvalidArgument(format!(
                    "{why}; take a new screenshot before click_at"
                )));
            }
        }
        let label = format!("({x}, {y})");
        let res = self.eval_guard(&click_at_check_js(x, y)).await?;
        check_action_result(Some(&label), &res)?;

        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        let mut events = client.subscribe();
        // A popup opened by page script (window.open) takes focus in headed Chromium;
        // Input.dispatchMouseEvent on a backgrounded tab can stall and drop the click.
        let _ = self.cdp_call("Page.bringToFront", json!({})).await;
        for (kind, button, buttons) in [
            ("mouseMoved", "none", 0),
            ("mousePressed", "left", 1),
            ("mouseReleased", "left", 0),
        ] {
            let mut params = json!({
                "type": kind, "x": x, "y": y, "button": button, "buttons": buttons,
            });
            if kind != "mouseMoved" {
                params["clickCount"] = json!(1);
            }
            self.cdp_call("Input.dispatchMouseEvent", params).await?;
        }

        Self::wait_for_click_settle(&mut events).await;
        self.sync_cookies_from_cdp().await;
        self.sync_passkeys_from_cdp().await;
        let _ = self.refresh_live_snapshot().await;
        self.reapply_hooks_if_host_changed().await;
        // A submission the click triggered and the guard of the main document or of a
        // same-origin frame, or the navigation check, blocked.
        self.report_guard_violation().await?;
        Ok(ClickAtResult {
            ok: true,
            url: self
                .current_url
                .as_ref()
                .map(Url::to_string)
                .unwrap_or_default(),
            x,
            y,
        })
    }

    fn launcher_session_id(&self) -> Option<&str> {
        self.launcher_session_id.as_deref()
    }

    async fn ensure_chromium_for_takeover(&mut self) -> Result<String> {
        self.ensure_connected().await?;
        self.launcher_session_id
            .clone()
            .ok_or_else(|| BrowserError::ServiceUnavailable("no active chromium session".into()))
    }

    async fn sync_cookies_after_takeover(&self) {
        self.sync_cookies_from_cdp().await;
        self.sync_passkeys_from_cdp().await;
    }
}

/// Persist a credential reported by `WebAuthn.credentialAdded` or `WebAuthn.getCredentials`.
/// Ephemeral sessions (`profile == None` or empty) never persist passkeys to the vault.
/// Never logs private key material or raw credential IDs.
fn persist_cdp_credential_added(
    secrets: &SecretBroker,
    virtual_auth: &Arc<StdMutex<VirtualAuthState>>,
    cred: &Value,
    profile: Option<&str>,
) {
    let Some(active_profile) = profile.map(str::trim).filter(|p| !p.is_empty()) else {
        tracing::debug!("skipping passkey persistence for ephemeral session");
        return;
    };
    let Some(rp_id_raw) = cred.get("rpId").and_then(Value::as_str) else {
        return;
    };
    let Ok(rp_id) = normalize_rp_id(rp_id_raw) else {
        return;
    };
    let Some(cred_id_raw) = cred.get("credentialId").and_then(Value::as_str) else {
        return;
    };
    let Ok(cred_bytes) = decode_b64_any(cred_id_raw, "credentialId") else {
        return;
    };
    let cred_key = B64_URL.encode(&cred_bytes);
    let sign_count = cred
        .get("signCount")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    let backup_eligibility = cred.get("backupEligibility").and_then(Value::as_bool);
    let backup_state = cred.get("backupState").and_then(Value::as_bool);

    if let Some(pk_raw) = cred.get("privateKey").and_then(Value::as_str) {
        let user_handle = cred
            .get("userHandle")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let user_name = cred
            .get("userName")
            .or_else(|| cred.get("userDisplayName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        match secrets.upsert_discovered_passkey(NewPasskey {
            rp_id: rp_id.clone(),
            credential_id: cred_id_raw.to_string(),
            private_key_pkcs8: Zeroizing::new(pk_raw.to_string()),
            user_handle,
            user_name,
            label: None,
            sign_count,
            backup_eligibility,
            backup_state,
            profile: Some(active_profile.to_string()),
        }) {
            Ok(meta) => {
                if let Ok(mut va) = virtual_auth.lock() {
                    va.loaded.insert((rp_id.clone(), cred_key));
                }
                tracing::info!(
                    passkey_id = %meta.id,
                    rp_id = %meta.rp_id,
                    profile = %active_profile,
                    sign_count = meta.sign_count,
                    "persisted WebAuthn passkey in encrypted vault"
                );
            }
            Err(e) => {
                tracing::warn!(rp_id = %rp_id, "failed to persist discovered passkey: {e}");
            }
        }
    } else {
        let _ = secrets.record_passkey_assertion(&rp_id, cred_id_raw, sign_count);
    }
}

/// Persist an updated `signCount` from `WebAuthn.credentialAsserted`.
/// Ephemeral sessions (`profile == None` or empty) never mutate vault state.
/// Never logs private key material or raw credential IDs.
fn persist_cdp_credential_asserted(secrets: &SecretBroker, cred: &Value, profile: Option<&str>) {
    if profile.map(str::trim).filter(|p| !p.is_empty()).is_none() {
        return;
    }
    let Some(rp_id_raw) = cred.get("rpId").and_then(Value::as_str) else {
        return;
    };
    let Some(cred_id_raw) = cred.get("credentialId").and_then(Value::as_str) else {
        return;
    };
    let sign_count = cred
        .get("signCount")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;
    match secrets.record_passkey_assertion(rp_id_raw, cred_id_raw, sign_count) {
        Ok(true) => {
            tracing::info!(
                rp_id = %rp_id_raw,
                sign_count,
                "persisted updated passkey signCount"
            );
        }
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(rp_id = %rp_id_raw, "failed to persist passkey signCount: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metrics() -> PageMetrics {
        PageMetrics {
            w: 800.0,
            h: 600.0,
            dpr: 1.0,
            sx: 0.0,
            sy: 0.0,
            dw: 800.0,
            dh: 99_999.0,
            href: String::new(),
        }
    }

    fn metrics_sized(dw: f64, dh: f64, dpr: f64) -> PageMetrics {
        PageMetrics {
            dw,
            dh,
            dpr,
            ..metrics()
        }
    }

    #[test]
    fn capture_params_per_format_and_full_page() {
        let (p, image_scale) = capture_params(&ScreenshotOptions::default(), &metrics());
        assert_eq!(
            p,
            json!({ "format": "jpeg", "quality": 80, "fromSurface": true })
        );
        assert_eq!(image_scale, 1.0);
        let full_png = ScreenshotOptions {
            format: ScreenshotFormat::Png,
            quality: Some(5),
            full_page: true,
        };
        let (p, _) = capture_params(&full_png, &metrics());
        assert_eq!(p["format"], "png");
        assert!(p.get("quality").is_none());
        assert_eq!(p["captureBeyondViewport"], true);
        assert_eq!(p["clip"]["width"], 800.0);
        for (q, want) in [
            (Some(-3), 1),
            (Some(0), 1),
            (Some(55), 55),
            (Some(101), 100),
        ] {
            let o = ScreenshotOptions {
                quality: q,
                ..ScreenshotOptions::default()
            };
            assert_eq!(capture_params(&o, &metrics()).0["quality"], want);
        }
    }

    /// Device pixels a `full_page` capture with these params covers.
    fn device_px(p: &Value, dpr: f64) -> (f64, f64) {
        let c = &p["clip"];
        let k = c["scale"].as_f64().unwrap() * dpr;
        (
            c["width"].as_f64().unwrap() * k,
            c["height"].as_f64().unwrap() * k,
        )
    }

    #[test]
    fn full_page_capture_is_scaled_to_the_pixel_budget() {
        let full = ScreenshotOptions {
            full_page: true,
            ..ScreenshotOptions::default()
        };
        // A small page is captured 1:1.
        let (p, k) = capture_params(&full, &metrics_sized(1280.0, 2000.0, 1.0));
        assert_eq!((p["clip"]["scale"].as_f64(), k), (Some(1.0), 1.0));
        // Huge, tall, wide and high-DPR pages are scaled down, never refused.
        for (dw, dh, dpr) in [
            (1440.0, 60_000.0, 1.0),
            (16_384.0, 16_384.0, 2.0),
            (1e12, 1e12, 3.0),
            (200_000.0, 300.0, 1.0),
            (1440.0, 900.0, f64::NAN),
        ] {
            let m = metrics_sized(dw, dh, dpr);
            let (p, k) = capture_params(&full, &m);
            let eff_dpr = if dpr.is_finite() { dpr } else { 1.0 };
            let (w, h) = device_px(&p, eff_dpr);
            assert!(
                w * h <= MAX_CAPTURE_PIXELS * 1.0001,
                "{dw}x{dh}@{dpr}: {w}x{h}"
            );
            assert!(w <= MAX_CAPTURE_EDGE + 0.01 && h <= MAX_CAPTURE_EDGE + 0.01);
            assert!(k > 0.0 && k.is_finite());
            assert!((k - p["clip"]["scale"].as_f64().unwrap() * eff_dpr).abs() < 1e-9);
        }
    }

    #[test]
    fn base64_decoded_len_matches_decoding() {
        use base64::Engine;
        for n in [0usize, 1, 2, 3, 4, 5, 1000, 2 * 1024 * 1024 + 1] {
            let enc = base64::engine::general_purpose::STANDARD.encode(vec![7u8; n]);
            assert_eq!(base64_decoded_len(&enc), n, "{n}");
        }
    }

    #[test]
    fn debug_impl_redacts_launcher_token() {
        let cfg = ChromiumConfig {
            launcher_url: Some("http://browserd-chromium:9223".to_string()),
            launcher_token: Some("super-secret-launcher-token".to_string()),
            ..ChromiumConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-launcher-token"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn build_ws_url_converts_scheme_and_joins_path() {
        assert_eq!(
            build_ws_url("http://browserd-chromium:9223", "/cdp/abc").unwrap(),
            "ws://browserd-chromium:9223/cdp/abc"
        );
        assert_eq!(
            build_ws_url("https://chromium.internal/", "cdp/xyz").unwrap(),
            "wss://chromium.internal/cdp/xyz"
        );
    }

    #[test]
    fn validates_novnc_relpath() {
        assert!(is_safe_novnc_relpath("core/rfb.js"));
        assert!(is_safe_novnc_relpath("vendor/pako/lib/zlib/inflate.js"));
        assert!(!is_safe_novnc_relpath(""));
        assert!(!is_safe_novnc_relpath("/core/rfb.js"));
        assert!(!is_safe_novnc_relpath("../secret"));
        assert!(!is_safe_novnc_relpath("core/../secret"));
        assert!(!is_safe_novnc_relpath("core\\rfb.js"));
        assert!(!is_safe_novnc_relpath("core/rfb.js?x=1"));
        assert!(!is_safe_novnc_relpath("core/rfb.js#frag"));
        assert!(!is_safe_novnc_relpath("core/rfb\0.js"));
        assert!(!is_safe_novnc_relpath(".hidden"));
    }
}
