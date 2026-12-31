use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Value};
use url::Url;

use crate::backend::{BrowserBackend, CookieInfo};
use crate::cdp::CdpClient;
use crate::config::{ChromiumConfig, Config, EffectiveDomainProfile};
use crate::distiller::{distill_html, DomSnapshot};
use crate::error::{BrowserError, Result};
use crate::secrets::{canonical_origin, SecretBroker};
use crate::session_jar::{normalize_same_site, SessionJar, StoredCookie};

/// Selector matching interactive elements in the exact document order assigned by `distiller.rs`.
const INTERACTIVE_SELECTOR: &str =
    r#"a[href], input:not([type="hidden"]), textarea, select, button"#;

#[derive(Debug, Clone)]
pub struct LauncherSession {
    pub id: String,
    pub ws_url: String,
}

#[derive(Debug, Deserialize)]
struct CreateLauncherSessionResp {
    id: String,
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

/// Opt-in Tier-2 Headed Chromium (Xvfb) Backend implementing `BrowserBackend` over CDP.
/// Spawns an isolated Chromium instance on demand via `browserd-chromium-launcher` and
/// destroys it cleanly on session close/reap/drop. If the sidecar reaps or loses the
/// instance, the next action transparently respawns it, re-seeds cookies from the jar
/// and reloads the last URL.
pub struct ChromiumBackend {
    config: Arc<Config>,
    launcher: Arc<ChromiumLauncherManager>,
    session_jar: Arc<SessionJar>,
    client: Option<Arc<CdpClient>>,
    launcher_session_id: Option<String>,
    cdp_session_id: Option<String>,
    /// Background `Fetch.requestPaused` handler adding per-origin headers.
    header_task: Option<tokio::task::JoinHandle<()>>,
    current_url: Option<Url>,
    current_snapshot: Option<DomSnapshot>,
    filled_values: HashMap<String, String>,
    secret_filled_refs: HashSet<String>,
    configured_host: Option<String>,
    applied_ua: Option<String>,
    init_script_ids: Vec<String>,
    closed: bool,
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
        Self {
            config,
            launcher,
            session_jar,
            client: None,
            launcher_session_id: None,
            cdp_session_id: None,
            header_task: None,
            current_url: None,
            current_snapshot: None,
            filled_values: HashMap::new(),
            secret_filled_refs: HashSet::new(),
            configured_host: None,
            applied_ua: None,
            init_script_ids: Vec::new(),
            closed: false,
        }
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
        if let Some(task) = self.header_task.take() {
            task.abort();
        }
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
        if let Ok(target_res) = client
            .call("Target.createTarget", json!({ "url": "about:blank" }))
            .await
        {
            if let Some(tid) = target_res.get("targetId").and_then(|v| v.as_str()) {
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

        // NOTE: deliberately no `Runtime.enable` — it is a well-known CDP bot-detection
        // signal and `Runtime.evaluate` works without it.
        let _ = self.cdp_call("Page.enable", json!({})).await;
        let _ = self.cdp_call("Network.enable", json!({})).await;

        // Global default headers go everywhere; per-domain headers are added only to
        // matching requests by the Fetch interceptor.
        let mut defaults: Vec<(&String, &String)> = self.config.defaults.headers.iter().collect();
        defaults.sort();
        let hdr_map: serde_json::Map<String, Value> = defaults
            .into_iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        let _ = self
            .cdp_call(
                "Network.setExtraHTTPHeaders",
                json!({ "headers": Value::Object(hdr_map) }),
            )
            .await;
        self.start_domain_header_interceptor().await;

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
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Per-domain `headers` (beyond `[defaults]`) must only reach matching hosts, never
    /// third-party subresources: intercept requests with the Fetch domain and add them
    /// per request URL. Interception is scoped to the hosts that define headers, events
    /// arrive on a lossless dedicated stream, and every paused request is always
    /// continued (concurrently), so a slow or failing path can't stall a page load.
    async fn start_domain_header_interceptor(&mut self) {
        let patterns = fetch_patterns_for_header_domains(&self.config);
        let Some(client) = self.client.clone() else {
            return;
        };
        if patterns.is_empty() {
            return;
        }
        let mut paused = client.subscribe_fetch_paused();
        if self
            .cdp_call("Fetch.enable", json!({ "patterns": patterns }))
            .await
            .is_err()
        {
            return;
        }
        let config = Arc::clone(&self.config);
        let sid = self.cdp_session_id.clone();
        self.header_task = Some(tokio::spawn(async move {
            while let Some(ev) = paused.recv().await {
                let Some(request_id) = ev.params.get("requestId").cloned() else {
                    continue;
                };
                let params = continue_params(&config, request_id, &ev.params);
                let client = Arc::clone(&client);
                let sid = sid.clone();
                tokio::spawn(async move {
                    let _ = client
                        .call_with_session("Fetch.continueRequest", params, sid.as_deref())
                        .await;
                });
            }
        }));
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

        self.configured_host = Some(host);
        Ok(())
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
        let res = self
            .cdp_call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true
                }),
            )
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
                const els = document.querySelectorAll({selector:?});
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
            selector = INTERACTIVE_SELECTOR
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

    /// Set an element's value in a single `Runtime.evaluate`. When `guard` is given
    /// (secret fills), the live document's origin, the element kind, and its form's
    /// action origin are re-verified in that same evaluation, so a redirect or
    /// re-render after the snapshot cannot steer the secret elsewhere.
    async fn inject_value_via_cdp(
        &self,
        ref_id: &str,
        value: &str,
        guard: Option<SecretFillGuard<'_>>,
    ) -> Result<()> {
        let idx = parse_ref_index(ref_id)?;
        let val_json = serde_json::to_string(value)
            .map_err(|e| BrowserError::Internal(format!("serialize value failed: {e}")))?;
        let guard_json = match guard {
            Some(g) => json!({ "page": g.page_origin, "form": g.form_origin }).to_string(),
            None => "null".to_string(),
        };

        let js = format!(
            r#"(function() {{
                const els = document.querySelectorAll({selector:?});
                const el = els[{idx}];
                if (!el) return "NOT_FOUND";
                const g = {guard_json};
                if (g) {{
                    if (location.origin !== g.page) return "ORIGIN_MISMATCH";
                    const t = (el.type || "").toLowerCase();
                    if (el.tagName !== "INPUT" && el.tagName !== "TEXTAREA") return "NOT_FILLABLE";
                    if (el.tagName === "INPUT" && ["hidden","submit","button","image","reset","checkbox","radio","file"].includes(t)) return "NOT_FILLABLE";
                    if (el.form) {{
                        let a;
                        try {{ a = new URL(el.form.getAttribute("action") || location.href, location.href).origin; }}
                        catch (e) {{ return "ORIGIN_MISMATCH"; }}
                        if (a !== g.form) return "ORIGIN_MISMATCH";
                    }}
                }}
                const proto = el.tagName === "TEXTAREA"
                    ? window.HTMLTextAreaElement && window.HTMLTextAreaElement.prototype
                    : el.tagName === "SELECT"
                    ? window.HTMLSelectElement && window.HTMLSelectElement.prototype
                    : window.HTMLInputElement && window.HTMLInputElement.prototype;
                const desc = proto && Object.getOwnPropertyDescriptor(proto, "value");
                if (desc && desc.set) {{
                    desc.set.call(el, {val_json});
                }} else {{
                    el.value = {val_json};
                }}
                el.dispatchEvent(new Event("input", {{ bubbles: true }}));
                el.dispatchEvent(new Event("change", {{ bubbles: true }}));
                return "OK";
            }})()"#,
            selector = INTERACTIVE_SELECTOR,
        );

        match self.eval_string(&js).await?.as_str() {
            "NOT_FOUND" => Err(BrowserError::ElementNotFound(ref_id.to_string())),
            "ORIGIN_MISMATCH" => Err(BrowserError::SecurityViolation(format!(
                "live page or form origin for {ref_id} no longer matches the snapshot; secret not filled"
            ))),
            "NOT_FILLABLE" => Err(BrowserError::InvalidAction {
                ref_id: ref_id.to_string(),
                reason: "live element cannot receive a secret".to_string(),
            }),
            _ => Ok(()),
        }
    }
}

struct SecretFillGuard<'a> {
    page_origin: &'a str,
    form_origin: &'a str,
}

/// `Fetch.enable` patterns covering every host whose domain profile defines headers
/// (exact host, or `*.suffix` / `.suffix` including the apex), with or without a port.
/// Patterns are only a filter; header selection re-parses the real request host.
fn fetch_patterns_for_header_domains(config: &Config) -> Vec<Value> {
    let mut hosts: Vec<String> = Vec::new();
    for (key, profile) in &config.domains {
        if profile.headers.is_empty() {
            continue;
        }
        let key = key.to_ascii_lowercase();
        match key.strip_prefix("*.").or_else(|| key.strip_prefix('.')) {
            Some(suffix) => {
                hosts.push(suffix.to_string());
                hosts.push(format!("*.{suffix}"));
            }
            None => hosts.push(key),
        }
    }
    hosts.sort();
    hosts.dedup();
    hosts
        .iter()
        .flat_map(|h| [format!("*://{h}/*"), format!("*://{h}:*/*")])
        .map(|p| json!({ "urlPattern": p, "requestStage": "Request" }))
        .collect()
}

/// `Fetch.continueRequest` params: always resumes the request, adding the matched
/// domain's headers when the request URL's host has any.
fn continue_params(config: &Config, request_id: Value, paused: &Value) -> Value {
    let mut params = json!({ "requestId": request_id });
    let extra = paused
        .pointer("/request/url")
        .and_then(|v| v.as_str())
        .and_then(|u| Url::parse(u).ok())
        .map(|u| domain_only_headers(config, u.host_str().unwrap_or("")))
        .unwrap_or_default();
    if extra.is_empty() {
        return params;
    }
    let mut merged: Vec<(String, String)> = paused
        .pointer("/request/headers")
        .and_then(|h| h.as_object())
        .map(|h| {
            h.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    for (k, v) in extra {
        merged.retain(|(mk, _)| !mk.eq_ignore_ascii_case(&k));
        merged.push((k, v));
    }
    params["headers"] = Value::Array(
        merged
            .into_iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect(),
    );
    params
}

/// Headers a matched `[domains."..."]` profile adds on top of `[defaults]`.
fn domain_only_headers(config: &Config, host: &str) -> Vec<(String, String)> {
    if host.is_empty() {
        return Vec::new();
    }
    config
        .resolve_domain(host)
        .headers
        .into_iter()
        .filter(|(k, v)| config.defaults.headers.get(k) != Some(v))
        .collect()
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
        if let Some(task) = self.header_task.take() {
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

fn parse_ref_index(ref_id: &str) -> Result<usize> {
    let num_str = ref_id
        .strip_prefix('@')
        .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))?;
    let one_based: usize = num_str
        .parse()
        .map_err(|_| BrowserError::ElementNotFound(ref_id.to_string()))?;
    one_based
        .checked_sub(1)
        .ok_or_else(|| BrowserError::ElementNotFound(ref_id.to_string()))
}

fn resource_types_to_blocked_patterns(types: &[String]) -> Vec<String> {
    let mut patterns = Vec::new();
    for rt in types {
        match rt.to_ascii_lowercase().as_str() {
            "image" | "images" => patterns.extend([
                "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.svg", "*.ico", "*.avif",
            ]),
            "font" | "fonts" => patterns.extend(["*.woff", "*.woff2", "*.ttf", "*.otf", "*.eot"]),
            "media" => patterns.extend(["*.mp4", "*.webm", "*.mp3", "*.wav", "*.ogg", "*.m3u8"]),
            "stylesheet" | "css" => patterns.extend(["*.css"]),
            _ => {}
        }
    }
    patterns.into_iter().map(str::to_string).collect()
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
        self.load(&target).await
    }

    async fn snapshot(&self) -> Result<DomSnapshot> {
        if let Some(ref url) = self.current_url {
            if self.live_client().is_some() {
                let html = self.fetch_html().await?;
                let live_values = self.fetch_live_input_values().await;
                let distilled = distill_html(url, &html, &live_values, &self.secret_filled_refs);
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
        let idx = parse_ref_index(ref_id)?;
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        let mut events = client.subscribe();

        let js = format!(
            r#"(function() {{
                const els = document.querySelectorAll({selector:?});
                const el = els[{idx}];
                if (!el) return "NOT_FOUND";
                el.click();
                return "OK";
            }})()"#,
            selector = INTERACTIVE_SELECTOR,
            idx = idx
        );
        let res = self.eval_string(&js).await?;
        if res == "NOT_FOUND" {
            return Err(BrowserError::ElementNotFound(ref_id.to_string()));
        }

        Self::wait_for_load_event(&mut events, 2_000).await;
        self.sync_cookies_from_cdp().await;
        let snap = self.refresh_live_snapshot().await;
        self.reapply_hooks_if_host_changed().await;
        snap
    }

    async fn fill(&mut self, ref_id: &str, value: &str) -> Result<()> {
        self.ensure_live_page().await?;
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
        Ok(())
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

        // Enforce the exact same 3-guard origin + <form action> check before sending over CDP
        let current_page_origin = canonical_origin(&current_url)?;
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

        // ...and re-verify the same origins against the *live* document atomically.
        let guard = SecretFillGuard {
            page_origin: &current_page_origin,
            form_origin: form_action_origin
                .as_deref()
                .unwrap_or(&current_page_origin),
        };
        self.inject_value_via_cdp(ref_id, secret.expose(), Some(guard))
            .await?;
        self.filled_values.remove(ref_id);
        self.secret_filled_refs.insert(ref_id.to_string());
        let _ = self.refresh_live_snapshot().await;
        Ok(())
    }

    async fn submit(&mut self, ref_id: Option<&str>) -> Result<DomSnapshot> {
        self.ensure_live_page().await?;
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        let mut events = client.subscribe();

        let js = match ref_id {
            Some(r) => {
                let idx = parse_ref_index(r)?;
                format!(
                    r#"(function() {{
                        const els = document.querySelectorAll({selector:?});
                        const el = els[{idx}];
                        if (!el) return "NOT_FOUND";
                        const form = el.form || el.closest("form");
                        if (!form) return "NO_FORM";
                        if (form.requestSubmit) form.requestSubmit(); else form.submit();
                        return "OK";
                    }})()"#,
                    selector = INTERACTIVE_SELECTOR,
                    idx = idx
                )
            }
            None => r#"(function() {
                const form = document.forms[0];
                if (!form) return "NO_FORM";
                if (form.requestSubmit) form.requestSubmit(); else form.submit();
                return "OK";
            })()"#
                .to_string(),
        };

        let res = self.eval_string(&js).await?;
        match res.as_str() {
            "NOT_FOUND" => {
                return Err(BrowserError::ElementNotFound(
                    ref_id.unwrap_or("<none>").to_string(),
                ))
            }
            "NO_FORM" => {
                return Err(BrowserError::InvalidAction {
                    ref_id: ref_id.unwrap_or("<none>").to_string(),
                    reason: "no form found to submit".to_string(),
                })
            }
            _ => {}
        }

        Self::wait_for_load_event(&mut events, 3_000).await;
        self.sync_cookies_from_cdp().await;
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
