use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Proxy};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::cdp::LightpandaProcessManager;
use crate::chromium::{ChromiumBackend, ChromiumLauncherManager};
use crate::config::{Config, EffectiveDomainProfile, EngineMode, McpAuthMode};
use crate::distiller::{distill_html, DomSnapshot, ElementKind};
use crate::error::{BrowserError, Result};
use crate::lightpanda::LightpandaBackend;
use crate::secrets::{canonical_origin, SecretBroker};
use crate::session_jar::{SessionJar, StoredCookie};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieInfo {
    pub name: String,
    pub domain: String,
}

/// Largest screenshot browserd returns (decoded image bytes), so a huge PNG can't blow up
/// memory or an MCP payload.
pub const MAX_SCREENSHOT_BYTES: usize = 2 * 1024 * 1024;

/// Largest CSS pixel coordinate accepted by `click_at` (Chromium's max texture size).
pub const MAX_CLICK_COORD: f64 = 16384.0;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScreenshotFormat {
    #[default]
    Jpeg,
    Png,
}

impl ScreenshotFormat {
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
        }
    }

    pub fn cdp_name(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Png => "png",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScreenshotOptions {
    #[serde(default)]
    pub format: ScreenshotFormat,
    /// JPEG quality, clamped to `1..=100` (default 80); ignored for PNG.
    #[serde(default)]
    pub quality: Option<i64>,
    /// Capture the whole scrollable page instead of just the viewport.
    #[serde(default)]
    pub full_page: bool,
}

impl ScreenshotOptions {
    pub const DEFAULT_QUALITY: u8 = 80;

    pub fn effective_quality(&self) -> u8 {
        self.quality
            .unwrap_or(Self::DEFAULT_QUALITY as i64)
            .clamp(1, 100) as u8
    }
}

/// The CSS pixel coordinate space of the page when the screenshot was taken.
/// `click_at(x, y)` takes viewport CSS pixels: divide image pixels by the result's
/// `image_scale` (1 for a viewport screenshot at `device_pixel_ratio` 1), and for a
/// `full_page` one also subtract `scroll_x` / `scroll_y`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Viewport {
    pub width: f64,
    pub height: f64,
    pub device_pixel_ratio: f64,
    pub scroll_x: f64,
    pub scroll_y: f64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ScreenshotResult {
    pub mime_type: String,
    pub data_base64: String,
    /// Decoded image size in bytes.
    pub byte_len: usize,
    pub url: String,
    pub viewport: Viewport,
    pub full_page: bool,
    /// Image pixels per CSS pixel: `device_pixel_ratio`, times the down-scaling applied
    /// to a `full_page` capture of a very large page. CSS px = image px / `image_scale`.
    pub image_scale: f64,
    /// Number of secret / password fields masked out of the image.
    pub masked_fields: u64,
}

impl std::fmt::Debug for ScreenshotResult {
    // Never print the image data (it may be large, and is never logged).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScreenshotResult")
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.byte_len)
            .field("url", &self.url)
            .field("viewport", &self.viewport)
            .field("full_page", &self.full_page)
            .field("image_scale", &self.image_scale)
            .field("masked_fields", &self.masked_fields)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClickAtResult {
    pub ok: bool,
    pub url: String,
    pub x: f64,
    pub y: f64,
}

/// Reject non-finite, negative or absurdly large `click_at` coordinates.
pub fn validate_click_coords(x: f64, y: f64) -> Result<()> {
    for (name, v) in [("x", x), ("y", y)] {
        if !v.is_finite() || !(0.0..=MAX_CLICK_COORD).contains(&v) {
            return Err(BrowserError::InvalidArgument(format!(
                "{name} must be a finite CSS pixel coordinate in 0..={MAX_CLICK_COORD}"
            )));
        }
    }
    Ok(())
}

fn chromium_only(action: &str) -> BrowserError {
    BrowserError::Unsupported(format!("{action} is only supported on the chromium engine"))
}

/// Pluggable browser engine abstraction.
/// - Tier 0: `Tier0HttpBackend` (native Rust reqwest + rustls + scraper/html5ever)
/// - Tier 1: `LightpandaBackend` (Zig+V8 CDP over WebSocket)
/// - Hybrid: `HybridBackend` (automatic Tier-0 -> Tier-1 escalation + encrypted profile jar)
#[async_trait]
pub trait BrowserBackend: Send + Sync {
    async fn navigate(&mut self, url: &str) -> Result<DomSnapshot>;
    async fn snapshot(&mut self) -> Result<DomSnapshot>;
    async fn click(&mut self, ref_id: &str) -> Result<DomSnapshot>;
    async fn fill(&mut self, ref_id: &str, value: &str) -> Result<()>;
    async fn fill_secret(
        &mut self,
        ref_id: &str,
        secret_handle: &str,
        broker: &SecretBroker,
    ) -> Result<()>;
    async fn submit(&mut self, ref_id: Option<&str>) -> Result<DomSnapshot>;
    async fn cookies(&self) -> Result<Vec<CookieInfo>>;
    async fn import_cookies(
        &mut self,
        cookies: Vec<StoredCookie>,
        user_agent: Option<String>,
    ) -> Result<usize>;
    async fn close(&mut self) -> Result<()>;
    fn current_url(&self) -> Option<&Url>;
    fn current_origin(&self) -> Option<String>;
    fn current_title(&self) -> Option<String> {
        None
    }
    fn engine_name(&self) -> &'static str {
        "unknown"
    }
    fn profile_name(&self) -> Option<&str> {
        None
    }
    /// Capture the page as an image, with password and `fill_secret` fields masked.
    /// Chromium only.
    async fn screenshot(&mut self, _opts: ScreenshotOptions) -> Result<ScreenshotResult> {
        Err(chromium_only("screenshot"))
    }
    /// Left-click at viewport CSS pixel coordinates. Chromium only.
    async fn click_at(&mut self, _x: f64, _y: f64) -> Result<ClickAtResult> {
        Err(chromium_only("click_at"))
    }
    /// Sidecar launcher session ID, when backed by Chromium.
    fn launcher_session_id(&self) -> Option<&str> {
        None
    }
    /// Ensure a live Chromium instance for human takeover and return its launcher session ID.
    async fn ensure_chromium_for_takeover(&mut self) -> Result<String> {
        Err(chromium_only("request_human_takeover"))
    }
    /// Sync cookies/storage back into the shared session jar after human takeover finishes.
    async fn sync_cookies_after_takeover(&self) {}
}

/// Tier-0 Native Rust HTTP + DOM + Cookie Jar backend.
/// Zero Chromium, zero pixel rendering, ~5 MB RAM.
pub struct Tier0HttpBackend {
    config: Arc<Config>,
    cookie_jar: Arc<SessionJar>,
    current_url: Option<Url>,
    current_html: String,
    current_snapshot: Option<DomSnapshot>,
    html_default_values: HashMap<String, String>,
    field_values: HashMap<String, String>,
    secret_filled_refs: HashSet<String>,
    history: Vec<String>,
    closed: bool,
}

impl Tier0HttpBackend {
    pub fn new(config: Arc<Config>) -> Self {
        Self::with_jar(config, Arc::new(SessionJar::new()))
    }

    pub fn with_jar(config: Arc<Config>, cookie_jar: Arc<SessionJar>) -> Self {
        Self {
            config,
            cookie_jar,
            current_url: None,
            current_html: String::new(),
            current_snapshot: None,
            html_default_values: HashMap::new(),
            field_values: HashMap::new(),
            secret_filled_refs: HashSet::new(),
            history: Vec::new(),
            closed: false,
        }
    }

    pub fn history(&self) -> &[String] {
        &self.history
    }

    pub fn current_html(&self) -> &str {
        &self.current_html
    }

    fn clear_field_state(&mut self) {
        for v in self.field_values.values_mut() {
            v.zeroize();
        }
        self.field_values.clear();
        self.secret_filled_refs.clear();
    }

    fn build_client_for_url(&self, url: &Url) -> Result<(Client, HeaderMap)> {
        let host = url.host_str().unwrap_or("");
        let profile: EffectiveDomainProfile = self.config.resolve_domain(host);
        let effective_ua = self
            .cookie_jar
            .user_agent()
            .unwrap_or_else(|| profile.user_agent.clone());

        let mut builder = Client::builder()
            .user_agent(&effective_ua)
            .timeout(Duration::from_millis(profile.timeout_ms))
            .redirect(reqwest::redirect::Policy::limited(profile.max_redirects))
            .cookie_provider(Arc::clone(&self.cookie_jar));

        if let Some(ref proxy_url) = profile.proxy {
            let proxy = Proxy::all(proxy_url)
                .map_err(|e| BrowserError::Config(format!("invalid proxy '{proxy_url}': {e}")))?;
            builder = builder.proxy(proxy);
        }

        let mut headers = HeaderMap::new();
        for (k, v) in &profile.headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(name, val);
            }
        }

        let client = builder.build()?;
        Ok((client, headers))
    }

    fn apply_response(&mut self, final_url: Url, html: String) -> DomSnapshot {
        self.clear_field_state();
        let distilled = distill_html(
            &final_url,
            &html,
            &self.field_values,
            &self.secret_filled_refs,
        );
        self.history.push(final_url.to_string());
        self.current_url = Some(final_url);
        self.current_html = html;
        self.html_default_values = distilled.html_default_values;
        self.current_snapshot = Some(distilled.snapshot.clone());
        distilled.snapshot
    }

    fn refresh_snapshot(&mut self) {
        if let Some(ref url) = self.current_url {
            let distilled = distill_html(
                url,
                &self.current_html,
                &self.field_values,
                &self.secret_filled_refs,
            );
            self.html_default_values = distilled.html_default_values;
            self.current_snapshot = Some(distilled.snapshot);
        }
    }

    fn resolve_url(&self, raw: &str) -> Result<Url> {
        if let Ok(abs) = Url::parse(raw) {
            return Ok(abs);
        }
        if let Some(ref base) = self.current_url {
            base.join(raw)
                .map_err(|e| BrowserError::InvalidUrl(format!("cannot resolve '{raw}': {e}")))
        } else {
            Err(BrowserError::InvalidUrl(format!(
                "invalid URL '{raw}' (no base URL loaded)"
            )))
        }
    }
}

impl Drop for Tier0HttpBackend {
    fn drop(&mut self) {
        self.clear_field_state();
    }
}

#[async_trait]
impl BrowserBackend for Tier0HttpBackend {
    async fn navigate(&mut self, url: &str) -> Result<DomSnapshot> {
        if self.closed {
            return Err(BrowserError::NoActivePage);
        }
        let target = self.resolve_url(url)?;
        let (client, headers) = self.build_client_for_url(&target)?;
        let resp = client.get(target).headers(headers).send().await?;
        let final_url = resp.url().clone();
        let body = resp.text().await?;
        Ok(self.apply_response(final_url, body))
    }

    async fn snapshot(&mut self) -> Result<DomSnapshot> {
        self.current_snapshot
            .clone()
            .ok_or(BrowserError::NoActivePage)
    }

    async fn click(&mut self, ref_id: &str) -> Result<DomSnapshot> {
        let snap = self
            .current_snapshot
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?;

        let el = snap
            .elements
            .iter()
            .find(|e| e.ref_id == ref_id)
            .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))?
            .clone();

        match el.kind {
            ElementKind::Link => {
                let href = el.href.ok_or_else(|| BrowserError::InvalidAction {
                    ref_id: ref_id.to_string(),
                    reason: "link has no href".to_string(),
                })?;
                self.navigate(&href).await
            }
            ElementKind::Button => {
                if el.form_index.is_some() {
                    self.submit(Some(ref_id)).await
                } else {
                    Err(BrowserError::InvalidAction {
                        ref_id: ref_id.to_string(),
                        reason: "button is not associated with a form (Tier 0 does not execute JS)"
                            .to_string(),
                    })
                }
            }
            _ => Err(BrowserError::InvalidAction {
                ref_id: ref_id.to_string(),
                reason: format!("element kind {:?} is not clickable", el.kind),
            }),
        }
    }

    async fn fill(&mut self, ref_id: &str, value: &str) -> Result<()> {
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

        self.field_values
            .insert(ref_id.to_string(), value.to_string());
        self.secret_filled_refs.remove(ref_id);
        self.refresh_snapshot();
        Ok(())
    }

    async fn fill_secret(
        &mut self,
        ref_id: &str,
        secret_handle: &str,
        broker: &SecretBroker,
    ) -> Result<()> {
        let current_url = self
            .current_url
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?
            .clone();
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
                reason: format!("element kind {:?} cannot receive a secret", el.kind),
            });
        }

        let current_page_origin = canonical_origin(&current_url)?;

        // Guard 3 input: resolve enclosing <form action="..."> origin if present
        let form_action_origin = if let Some(form_idx) = el.form_index {
            let form = snap.forms.get(form_idx);
            let action_url = match form.and_then(|f| f.action.as_deref()) {
                Some(action) if !action.trim().is_empty() => {
                    current_url.join(action.trim()).map_err(|e| {
                        BrowserError::SecurityViolation(format!(
                            "cannot resolve form action '{action}': {e}"
                        ))
                    })?
                }
                _ => current_url.clone(),
            };
            Some(canonical_origin(&action_url)?)
        } else {
            None
        };

        let secret = broker.resolve_for_fill(
            secret_handle,
            &current_page_origin,
            form_action_origin.as_deref(),
        )?;

        self.field_values
            .insert(ref_id.to_string(), secret.expose().to_string());
        self.secret_filled_refs.insert(ref_id.to_string());
        self.refresh_snapshot();
        Ok(())
    }

    async fn submit(&mut self, ref_id: Option<&str>) -> Result<DomSnapshot> {
        let current_url = self
            .current_url
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?
            .clone();
        let snap = self
            .current_snapshot
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?
            .clone();

        let (form_idx, clicked_button_ref) = match ref_id {
            Some(r) => {
                let el = snap
                    .elements
                    .iter()
                    .find(|e| e.ref_id == r)
                    .ok_or_else(|| BrowserError::ElementNotFound(r.to_string()))?;
                let fidx = el.form_index.ok_or_else(|| BrowserError::InvalidAction {
                    ref_id: r.to_string(),
                    reason: "element is not inside a <form>".to_string(),
                })?;
                let btn = if el.kind == ElementKind::Button {
                    Some(r.to_string())
                } else {
                    None
                };
                (fidx, btn)
            }
            None => {
                if snap.forms.is_empty() {
                    return Err(BrowserError::InvalidAction {
                        ref_id: "<none>".to_string(),
                        reason: "page has no <form> to submit".to_string(),
                    });
                }
                (0, None)
            }
        };

        let form = snap
            .forms
            .get(form_idx)
            .ok_or_else(|| BrowserError::Internal(format!("form {form_idx} missing")))?;

        let action_url = match form.action.as_deref() {
            Some(action) if !action.trim().is_empty() => {
                current_url.join(action.trim()).map_err(|e| {
                    BrowserError::InvalidUrl(format!("invalid form action '{action}': {e}"))
                })?
            }
            _ => current_url.clone(),
        };

        let mut params: Vec<(String, String)> = form.hidden_fields.clone();

        for el in &snap.elements {
            if el.form_index != Some(form_idx) {
                continue;
            }
            let Some(ref name) = el.name else {
                continue;
            };
            if el.is_fillable() {
                let val = self
                    .field_values
                    .get(&el.ref_id)
                    .cloned()
                    .or_else(|| self.html_default_values.get(&el.ref_id).cloned())
                    .unwrap_or_default();
                params.push((name.clone(), val));
            } else if el.kind == ElementKind::Button
                && clicked_button_ref.as_deref() == Some(el.ref_id.as_str())
            {
                let val = self
                    .html_default_values
                    .get(&el.ref_id)
                    .cloned()
                    .unwrap_or_default();
                params.push((name.clone(), val));
            }
        }

        let (client, headers) = self.build_client_for_url(&action_url)?;
        let resp = if form.method.eq_ignore_ascii_case("POST") {
            client
                .post(action_url)
                .headers(headers)
                .form(&params)
                .send()
                .await?
        } else {
            client
                .get(action_url)
                .headers(headers)
                .query(&params)
                .send()
                .await?
        };

        let final_url = resp.url().clone();
        let body = resp.text().await?;
        Ok(self.apply_response(final_url, body))
    }

    async fn cookies(&self) -> Result<Vec<CookieInfo>> {
        Ok(self.cookie_jar.list_info())
    }

    async fn import_cookies(
        &mut self,
        cookies: Vec<StoredCookie>,
        user_agent: Option<String>,
    ) -> Result<usize> {
        let count = cookies.len();
        self.cookie_jar.import_cookies(cookies);
        if user_agent.is_some() {
            self.cookie_jar.set_user_agent(user_agent);
        }
        Ok(count)
    }

    async fn close(&mut self) -> Result<()> {
        self.clear_field_state();
        self.current_html.clear();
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
        "http"
    }
}

// ============================================================================
// Hybrid Tier-0 -> Tier-1 Auto-Escalating Backend + Encrypted Profile Persistence
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTier {
    Tier0,
    Tier1,
    Chromium,
}

struct ProfilePersistence {
    data_dir: PathBuf,
    profile_name: String,
    passphrase: Zeroizing<String>,
}

#[derive(Debug, Clone)]
pub struct SessionEnginePolicy {
    pub client_name: String,
    pub profile: Option<String>,
    pub allowed_profiles: Vec<String>,
    pub mode: McpAuthMode,
    pub allow_http: bool,
    pub allow_lightpanda: bool,
    pub allow_chromium: bool,
}

impl SessionEnginePolicy {
    pub fn unrestricted() -> Self {
        Self {
            client_name: "local".to_string(),
            profile: None,
            allowed_profiles: vec!["*".to_string()],
            mode: McpAuthMode::Off,
            allow_http: true,
            allow_lightpanda: true,
            allow_chromium: true,
        }
    }
}

/// Automatic Tier-0 (HTTP) -> Tier-1 (Lightpanda CDP) router plus opt-in Tier-2
/// (headed Chromium sidecar) sharing one encrypted `SessionJar`.
pub struct HybridBackend {
    config: Arc<Config>,
    lp_manager: Arc<LightpandaProcessManager>,
    chromium_launcher: Arc<ChromiumLauncherManager>,
    session_jar: Arc<SessionJar>,
    secrets: Arc<SecretBroker>,
    tier0: Tier0HttpBackend,
    tier1: Option<LightpandaBackend>,
    tier2: Option<ChromiumBackend>,
    active_tier: ActiveTier,
    engine_override: Option<EngineMode>,
    engine_policy: SessionEnginePolicy,
    profile: Option<ProfilePersistence>,
}

impl HybridBackend {
    pub fn with_engine_override(
        config: Arc<Config>,
        lp_manager: Arc<LightpandaProcessManager>,
        chromium_launcher: Arc<ChromiumLauncherManager>,
        session_jar: Arc<SessionJar>,
        profile: Option<(PathBuf, String, String)>,
        engine_override: Option<EngineMode>,
    ) -> Self {
        Self::with_policy(
            config,
            lp_manager,
            chromium_launcher,
            session_jar,
            profile,
            engine_override,
            SessionEnginePolicy::unrestricted(),
        )
    }

    pub fn with_policy(
        config: Arc<Config>,
        lp_manager: Arc<LightpandaProcessManager>,
        chromium_launcher: Arc<ChromiumLauncherManager>,
        session_jar: Arc<SessionJar>,
        profile: Option<(PathBuf, String, String)>,
        engine_override: Option<EngineMode>,
        engine_policy: SessionEnginePolicy,
    ) -> Self {
        Self::with_policy_and_secrets(
            config,
            lp_manager,
            chromium_launcher,
            session_jar,
            Arc::new(SecretBroker::new_in_memory()),
            profile,
            engine_override,
            engine_policy,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_policy_and_secrets(
        config: Arc<Config>,
        lp_manager: Arc<LightpandaProcessManager>,
        chromium_launcher: Arc<ChromiumLauncherManager>,
        session_jar: Arc<SessionJar>,
        secrets: Arc<SecretBroker>,
        profile: Option<(PathBuf, String, String)>,
        engine_override: Option<EngineMode>,
        engine_policy: SessionEnginePolicy,
    ) -> Self {
        let tier0 = Tier0HttpBackend::with_jar(Arc::clone(&config), Arc::clone(&session_jar));
        let profile = profile.map(|(data_dir, profile_name, passphrase)| ProfilePersistence {
            data_dir,
            profile_name,
            passphrase: Zeroizing::new(passphrase),
        });
        Self {
            config,
            lp_manager,
            chromium_launcher,
            session_jar,
            secrets,
            tier0,
            tier1: None,
            tier2: None,
            active_tier: ActiveTier::Tier0,
            engine_override,
            engine_policy,
            profile,
        }
    }

    pub fn active_tier(&self) -> ActiveTier {
        self.active_tier
    }

    fn ensure_tier1(&mut self) -> &mut LightpandaBackend {
        if self.tier1.is_none() {
            self.tier1 = Some(LightpandaBackend::new(
                Arc::clone(&self.config),
                Arc::clone(&self.lp_manager),
                Arc::clone(&self.session_jar),
            ));
        }
        self.tier1.as_mut().unwrap()
    }

    fn ensure_chromium(&mut self) -> &mut ChromiumBackend {
        if self.tier2.is_none() {
            let allowed_profiles = if self.engine_policy.mode == McpAuthMode::Enforce {
                self.engine_policy.allowed_profiles.clone()
            } else {
                vec!["*".to_string()]
            };
            self.tier2 = Some(ChromiumBackend::with_secrets(
                Arc::clone(&self.config),
                Arc::clone(&self.chromium_launcher),
                Arc::clone(&self.session_jar),
                Arc::clone(&self.secrets),
                // Passkeys are scoped to the profile this session actually loaded, not the
                // caller's policy (admin/takeover sessions use an unrestricted policy).
                self.profile.as_ref().map(|p| p.profile_name.clone()),
                allowed_profiles,
            ));
        }
        self.tier2.as_mut().unwrap()
    }

    fn save_profile_if_enabled(&self) {
        if let Some(ref p) = self.profile {
            if let Err(e) =
                self.session_jar
                    .save_profile(&p.data_dir, &p.profile_name, p.passphrase.as_str())
            {
                tracing::warn!(
                    "failed to persist encrypted profile '{}': {e}",
                    p.profile_name
                );
            }
        }
    }

    fn resolve_engine_for_url(&self, raw_url: &str) -> EngineMode {
        if let Some(ov) = self.engine_override {
            return ov;
        }
        let parsed = Url::parse(raw_url)
            .ok()
            .or_else(|| self.current_url().and_then(|base| base.join(raw_url).ok()));
        let host = parsed.as_ref().and_then(|u| u.host_str()).unwrap_or("");
        self.config.resolve_domain(host).engine
    }
}

/// Heuristic detecting unhydrated client-rendered SPA shells that require Tier-1 JS execution.
pub fn looks_like_spa_shell(html: &str, snap: &DomSnapshot) -> bool {
    let lower = html.to_ascii_lowercase();
    let visible_len = snap.text.trim().len();
    let has_interactive = !snap.elements.is_empty() || !snap.forms.is_empty();

    if has_interactive {
        return false;
    }

    // Check 1: <noscript> warning about JavaScript with minimal visible content
    if lower.contains("<noscript")
        && (lower.contains("enable javascript")
            || lower.contains("requires javascript")
            || lower.contains("javascript is required")
            || lower.contains("turn on javascript"))
        && visible_len < 160
    {
        return true;
    }

    // Check 2: Empty SPA mount point (<div id="root"></div>, <div id="app"></div>, __next) + <script
    let has_mount_point = lower.contains(r#"id="root""#)
        || lower.contains(r#"id='root'"#)
        || lower.contains(r#"id="app""#)
        || lower.contains(r#"id='app'"#)
        || lower.contains(r#"id="__next""#)
        || lower.contains(r#"id="__nuxt""#);
    has_mount_point && lower.contains("<script") && visible_len < 80
}

#[async_trait]
impl BrowserBackend for HybridBackend {
    async fn navigate(&mut self, url: &str) -> Result<DomSnapshot> {
        let engine = self.resolve_engine_for_url(url);
        if engine != EngineMode::Chromium {
            // Routed away from Chromium: free its slot now (cookies are synced into the
            // shared jar on close) instead of holding it until the idle reap.
            if let Some(mut t2) = self.tier2.take() {
                let _ = t2.close().await;
            }
        }
        let snap = match engine {
            EngineMode::Chromium => {
                if !self.engine_policy.allow_chromium {
                    match self.engine_policy.mode {
                        McpAuthMode::Enforce => {
                            return Err(BrowserError::Forbidden(format!(
                                "client '{}' is not allowed to use engine 'chromium'",
                                self.engine_policy.client_name
                            )));
                        }
                        McpAuthMode::Log => {
                            tracing::warn!(
                                client = %self.engine_policy.client_name,
                                profile = %self.engine_policy.profile.as_deref().unwrap_or("<none>"),
                                engine = "chromium",
                                action = "navigate_domain_engine",
                                mode = "log",
                                "mcp authz violation: resolved engine outside allow_engines (allowed in log mode)"
                            );
                        }
                        McpAuthMode::Off => {}
                    }
                }
                self.active_tier = ActiveTier::Chromium;
                self.ensure_chromium().navigate(url).await?
            }
            EngineMode::Lightpanda => {
                if !self.engine_policy.allow_lightpanda {
                    match self.engine_policy.mode {
                        McpAuthMode::Enforce => {
                            return Err(BrowserError::Forbidden(format!(
                                "client '{}' is not allowed to use engine 'lightpanda'",
                                self.engine_policy.client_name
                            )));
                        }
                        McpAuthMode::Log => {
                            tracing::warn!(
                                client = %self.engine_policy.client_name,
                                profile = %self.engine_policy.profile.as_deref().unwrap_or("<none>"),
                                engine = "lightpanda",
                                action = "navigate_domain_engine",
                                mode = "log",
                                "mcp authz violation: resolved engine outside allow_engines (allowed in log mode)"
                            );
                        }
                        McpAuthMode::Off => {}
                    }
                }
                self.active_tier = ActiveTier::Tier1;
                self.ensure_tier1().navigate(url).await?
            }
            EngineMode::Http => {
                if !self.engine_policy.allow_http {
                    match self.engine_policy.mode {
                        McpAuthMode::Enforce => {
                            return Err(BrowserError::Forbidden(format!(
                                "client '{}' is not allowed to use engine 'http'",
                                self.engine_policy.client_name
                            )));
                        }
                        McpAuthMode::Log => {
                            tracing::warn!(
                                client = %self.engine_policy.client_name,
                                profile = %self.engine_policy.profile.as_deref().unwrap_or("<none>"),
                                engine = "http",
                                action = "navigate_domain_engine",
                                mode = "log",
                                "mcp authz violation: resolved engine outside allow_engines (allowed in log mode)"
                            );
                        }
                        McpAuthMode::Off => {}
                    }
                }
                self.active_tier = ActiveTier::Tier0;
                self.tier0.navigate(url).await?
            }
            EngineMode::Auto => {
                if !self.engine_policy.allow_http && self.engine_policy.mode == McpAuthMode::Enforce
                {
                    if self.engine_policy.allow_lightpanda {
                        tracing::info!(
                            client = %self.engine_policy.client_name,
                            "auto navigation skipping Tier-0 http (not in allow_engines); routing directly to Tier-1 lightpanda"
                        );
                        self.active_tier = ActiveTier::Tier1;
                        self.ensure_tier1().navigate(url).await?
                    } else {
                        return Err(BrowserError::Forbidden(format!(
                            "client '{}' is not allowed to use engine 'http'",
                            self.engine_policy.client_name
                        )));
                    }
                } else {
                    if !self.engine_policy.allow_http && self.engine_policy.mode == McpAuthMode::Log
                    {
                        tracing::warn!(
                            client = %self.engine_policy.client_name,
                            profile = %self.engine_policy.profile.as_deref().unwrap_or("<none>"),
                            engine = "http",
                            action = "navigate_auto_http",
                            mode = "log",
                            "mcp authz violation: auto navigation using http outside allow_engines (allowed in log mode)"
                        );
                    }
                    let t0_snap = self.tier0.navigate(url).await?;
                    if looks_like_spa_shell(self.tier0.current_html(), &t0_snap) {
                        if !self.engine_policy.allow_lightpanda {
                            match self.engine_policy.mode {
                                McpAuthMode::Enforce => {
                                    tracing::info!(
                                        client = %self.engine_policy.client_name,
                                        "SPA shell detected but client is not allowed lightpanda; staying on Tier-0 http"
                                    );
                                    self.active_tier = ActiveTier::Tier0;
                                    t0_snap
                                }
                                McpAuthMode::Log => {
                                    tracing::warn!(
                                        client = %self.engine_policy.client_name,
                                        profile = %self.engine_policy.profile.as_deref().unwrap_or("<none>"),
                                        engine = "lightpanda",
                                        action = "navigate_auto_escalate",
                                        mode = "log",
                                        "mcp authz violation: auto-escalation to lightpanda outside allow_engines (allowed in log mode)"
                                    );
                                    let final_url = self
                                        .tier0
                                        .current_url()
                                        .map(|u| u.to_string())
                                        .unwrap_or_else(|| url.to_string());
                                    self.active_tier = ActiveTier::Tier1;
                                    self.ensure_tier1().navigate(&final_url).await?
                                }
                                McpAuthMode::Off => {
                                    let final_url = self
                                        .tier0
                                        .current_url()
                                        .map(|u| u.to_string())
                                        .unwrap_or_else(|| url.to_string());
                                    self.active_tier = ActiveTier::Tier1;
                                    self.ensure_tier1().navigate(&final_url).await?
                                }
                            }
                        } else {
                            let final_url = self
                                .tier0
                                .current_url()
                                .map(|u| u.to_string())
                                .unwrap_or_else(|| url.to_string());
                            tracing::info!(
                                "SPA shell detected at {final_url}; escalating Tier-0 -> Tier-1 (Lightpanda)"
                            );
                            self.active_tier = ActiveTier::Tier1;
                            self.ensure_tier1().navigate(&final_url).await?
                        }
                    } else {
                        self.active_tier = ActiveTier::Tier0;
                        t0_snap
                    }
                }
            }
        };
        self.save_profile_if_enabled();
        Ok(snap)
    }

    async fn snapshot(&mut self) -> Result<DomSnapshot> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.snapshot().await,
            ActiveTier::Tier1 => {
                self.tier1
                    .as_mut()
                    .ok_or(BrowserError::NoActivePage)?
                    .snapshot()
                    .await
            }
            ActiveTier::Chromium => {
                self.tier2
                    .as_mut()
                    .ok_or(BrowserError::NoActivePage)?
                    .snapshot()
                    .await
            }
        }
    }

    async fn click(&mut self, ref_id: &str) -> Result<DomSnapshot> {
        let snap = match self.active_tier {
            ActiveTier::Tier0 => self.tier0.click(ref_id).await?,
            ActiveTier::Tier1 => self.ensure_tier1().click(ref_id).await?,
            ActiveTier::Chromium => self.ensure_chromium().click(ref_id).await?,
        };
        self.save_profile_if_enabled();
        Ok(snap)
    }

    async fn fill(&mut self, ref_id: &str, value: &str) -> Result<()> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.fill(ref_id, value).await,
            ActiveTier::Tier1 => self.ensure_tier1().fill(ref_id, value).await,
            ActiveTier::Chromium => self.ensure_chromium().fill(ref_id, value).await,
        }
    }

    async fn fill_secret(
        &mut self,
        ref_id: &str,
        secret_handle: &str,
        broker: &SecretBroker,
    ) -> Result<()> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.fill_secret(ref_id, secret_handle, broker).await,
            ActiveTier::Tier1 => {
                self.ensure_tier1()
                    .fill_secret(ref_id, secret_handle, broker)
                    .await
            }
            ActiveTier::Chromium => {
                self.ensure_chromium()
                    .fill_secret(ref_id, secret_handle, broker)
                    .await
            }
        }
    }

    async fn submit(&mut self, ref_id: Option<&str>) -> Result<DomSnapshot> {
        let snap = match self.active_tier {
            ActiveTier::Tier0 => self.tier0.submit(ref_id).await?,
            ActiveTier::Tier1 => self.ensure_tier1().submit(ref_id).await?,
            ActiveTier::Chromium => self.ensure_chromium().submit(ref_id).await?,
        };
        self.save_profile_if_enabled();
        Ok(snap)
    }

    async fn cookies(&self) -> Result<Vec<CookieInfo>> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.cookies().await,
            ActiveTier::Tier1 => {
                if let Some(ref t1) = self.tier1 {
                    t1.cookies().await
                } else {
                    Ok(self.session_jar.list_info())
                }
            }
            ActiveTier::Chromium => {
                if let Some(ref t2) = self.tier2 {
                    t2.cookies().await
                } else {
                    Ok(self.session_jar.list_info())
                }
            }
        }
    }

    async fn import_cookies(
        &mut self,
        cookies: Vec<StoredCookie>,
        user_agent: Option<String>,
    ) -> Result<usize> {
        let count = cookies.len();
        self.session_jar.import_cookies(cookies.clone());
        if user_agent.is_some() {
            self.session_jar.set_user_agent(user_agent.clone());
        }
        if let Some(ref mut t1) = self.tier1 {
            let _ = t1.import_cookies(cookies.clone(), user_agent.clone()).await;
        }
        if let Some(ref mut t2) = self.tier2 {
            let _ = t2.import_cookies(cookies, user_agent).await;
        }
        self.save_profile_if_enabled();
        Ok(count)
    }

    async fn close(&mut self) -> Result<()> {
        // Close Chromium first: it syncs late cookies into the jar before teardown,
        // so they make it into the persisted profile below.
        if let Some(ref mut t2) = self.tier2 {
            let _ = t2.close().await;
        }
        self.save_profile_if_enabled();
        let _ = self.tier0.close().await;
        if let Some(ref mut t1) = self.tier1 {
            let _ = t1.close().await;
        }
        Ok(())
    }

    fn current_url(&self) -> Option<&Url> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.current_url(),
            ActiveTier::Tier1 => self.tier1.as_ref().and_then(|t| t.current_url()),
            ActiveTier::Chromium => self.tier2.as_ref().and_then(|t| t.current_url()),
        }
    }

    fn current_origin(&self) -> Option<String> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.current_origin(),
            ActiveTier::Tier1 => self.tier1.as_ref().and_then(|t| t.current_origin()),
            ActiveTier::Chromium => self.tier2.as_ref().and_then(|t| t.current_origin()),
        }
    }

    fn current_title(&self) -> Option<String> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.current_title(),
            ActiveTier::Tier1 => self.tier1.as_ref().and_then(|t| t.current_title()),
            ActiveTier::Chromium => self.tier2.as_ref().and_then(|t| t.current_title()),
        }
    }

    fn engine_name(&self) -> &'static str {
        if self.active_tier == ActiveTier::Chromium
            || self.engine_override == Some(EngineMode::Chromium)
        {
            "chromium"
        } else if self.active_tier == ActiveTier::Tier1
            || self.engine_override == Some(EngineMode::Lightpanda)
        {
            "lightpanda"
        } else {
            "http"
        }
    }

    fn profile_name(&self) -> Option<&str> {
        self.profile.as_ref().map(|p| p.profile_name.as_str())
    }

    async fn screenshot(&mut self, opts: ScreenshotOptions) -> Result<ScreenshotResult> {
        match self.active_tier {
            ActiveTier::Tier0 => self.tier0.screenshot(opts).await,
            ActiveTier::Tier1 => self.ensure_tier1().screenshot(opts).await,
            ActiveTier::Chromium => self.ensure_chromium().screenshot(opts).await,
        }
    }

    async fn click_at(&mut self, x: f64, y: f64) -> Result<ClickAtResult> {
        let res = match self.active_tier {
            ActiveTier::Tier0 => self.tier0.click_at(x, y).await?,
            ActiveTier::Tier1 => self.ensure_tier1().click_at(x, y).await?,
            ActiveTier::Chromium => self.ensure_chromium().click_at(x, y).await?,
        };
        self.save_profile_if_enabled();
        Ok(res)
    }

    fn launcher_session_id(&self) -> Option<&str> {
        match self.active_tier {
            ActiveTier::Chromium => self.tier2.as_ref().and_then(|t| t.launcher_session_id()),
            _ => None,
        }
    }

    async fn ensure_chromium_for_takeover(&mut self) -> Result<String> {
        if self.active_tier != ActiveTier::Chromium
            && self.engine_override != Some(EngineMode::Chromium)
        {
            return Err(chromium_only("request_human_takeover"));
        }
        self.active_tier = ActiveTier::Chromium;
        self.ensure_chromium().ensure_chromium_for_takeover().await
    }

    async fn sync_cookies_after_takeover(&self) {
        if let Some(ref t2) = self.tier2 {
            t2.sync_cookies_after_takeover().await;
            self.save_profile_if_enabled();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn click_coords_must_be_finite_non_negative_and_bounded() {
        assert!(validate_click_coords(0.0, 0.0).is_ok());
        assert!(validate_click_coords(12.5, MAX_CLICK_COORD).is_ok());
        for (x, y) in [
            (f64::NAN, 1.0),
            (1.0, f64::NAN),
            (f64::INFINITY, 1.0),
            (1.0, f64::NEG_INFINITY),
            (-0.1, 1.0),
            (1.0, -5.0),
            (MAX_CLICK_COORD + 1.0, 1.0),
        ] {
            assert!(
                matches!(
                    validate_click_coords(x, y),
                    Err(BrowserError::InvalidArgument(_))
                ),
                "({x}, {y})"
            );
        }
    }

    #[test]
    fn screenshot_options_parse_and_default_to_jpeg_80() {
        let o: ScreenshotOptions = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(
            (o.format, o.effective_quality(), o.full_page),
            (ScreenshotFormat::Jpeg, 80, false)
        );
        let o: ScreenshotOptions =
            serde_json::from_value(serde_json::json!({ "format": "png", "full_page": true }))
                .unwrap();
        assert_eq!((o.format, o.full_page), (ScreenshotFormat::Png, true));
        assert_eq!(o.format.mime_type(), "image/png");
        assert!(serde_json::from_value::<ScreenshotOptions>(
            serde_json::json!({ "format": "gif" })
        )
        .is_err());
    }

    #[test]
    fn screenshot_debug_never_prints_image_data() {
        let shot = ScreenshotResult {
            mime_type: "image/jpeg".into(),
            data_base64: "SECRETPIXELS".into(),
            byte_len: 9,
            url: "https://a.test/".into(),
            viewport: Viewport::default(),
            full_page: false,
            image_scale: 1.0,
            masked_fields: 0,
        };
        assert!(!format!("{shot:?}").contains("SECRETPIXELS"));
    }

    #[tokio::test]
    async fn tier0_screenshot_and_click_at_are_unsupported() {
        let mut t0 = Tier0HttpBackend::new(Arc::new(Config::default()));
        let err = t0
            .screenshot(ScreenshotOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, BrowserError::Unsupported(_)));
        assert!(err
            .to_string()
            .contains("only supported on the chromium engine"));
        assert!(matches!(
            t0.click_at(1.0, 1.0).await,
            Err(BrowserError::Unsupported(_))
        ));
    }
}
