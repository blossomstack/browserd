use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use url::Url;

use crate::backend::{BrowserBackend, CookieInfo};
use crate::cdp::{CdpClient, LightpandaProcessManager};
use crate::config::{Config, EffectiveDomainProfile};
use crate::distiller::{distill_html, DomSnapshot};
use crate::error::{BrowserError, Result};
use crate::secrets::{canonical_origin, SecretBroker};
use crate::session_jar::{SessionJar, StoredCookie};

/// Selector matching interactive elements in the exact document order assigned by `distiller.rs`.
const INTERACTIVE_SELECTOR: &str =
    r#"a[href], input:not([type="hidden"]), textarea, select, button"#;

/// Tier-1 Lightpanda (Zig+V8 CDP) Backend implementing `BrowserBackend`.
/// Zero Chromium, zero Node.js/Python — speaks CDP directly over WebSocket from Rust.
pub struct LightpandaBackend {
    config: Arc<Config>,
    lp_manager: Arc<LightpandaProcessManager>,
    session_jar: Arc<SessionJar>,
    client: Option<CdpClient>,
    cdp_session_id: Option<String>,
    current_url: Option<Url>,
    current_snapshot: Option<DomSnapshot>,
    filled_values: HashMap<String, String>,
    secret_filled_refs: HashSet<String>,
    configured_host: Option<String>,
    closed: bool,
}

impl LightpandaBackend {
    pub fn new(
        config: Arc<Config>,
        lp_manager: Arc<LightpandaProcessManager>,
        session_jar: Arc<SessionJar>,
    ) -> Self {
        Self {
            config,
            lp_manager,
            session_jar,
            client: None,
            cdp_session_id: None,
            current_url: None,
            current_snapshot: None,
            filled_values: HashMap::new(),
            secret_filled_refs: HashSet::new(),
            configured_host: None,
            closed: false,
        }
    }

    async fn cdp_call(&self, method: &str, params: Value) -> Result<Value> {
        let client = self.client.as_ref().ok_or(BrowserError::NoActivePage)?;
        client
            .call_with_session(method, params, self.cdp_session_id.as_deref())
            .await
    }

    async fn ensure_connected(&mut self) -> Result<()> {
        if self.closed {
            return Err(BrowserError::NoActivePage);
        }
        if self.client.is_some() {
            self.lp_manager.touch().await;
            return Ok(());
        }

        let endpoint = self.lp_manager.acquire_endpoint().await?;
        let timeout = Duration::from_millis(self.config.defaults.timeout_ms);
        let client = match CdpClient::connect(&endpoint, timeout).await {
            Ok(c) => c,
            Err(e) => {
                self.lp_manager.release_session().await;
                return Err(e);
            }
        };

        // Attach a flattened page target session (required by browser-level CDP endpoints like Lightpanda 1.0)
        let mut cdp_session_id = None;
        let ctx_id = client
            .call("Target.createBrowserContext", json!({}))
            .await
            .ok()
            .and_then(|v| {
                v.get("browserContextId")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            });

        let mut target_params = json!({ "url": "about:blank" });
        if let Some(ref cid) = ctx_id {
            target_params["browserContextId"] = Value::String(cid.clone());
        }
        if let Ok(target_res) = client.call("Target.createTarget", target_params).await {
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

        self.cdp_session_id = cdp_session_id;
        self.client = Some(client);

        // Enable core CDP domains (best-effort if a lightweight server omits one)
        let _ = self.cdp_call("Page.enable", json!({})).await;
        let _ = self.cdp_call("Network.enable", json!({})).await;
        let _ = self.cdp_call("Runtime.enable", json!({})).await;

        // Carry over existing cookies from SessionJar (e.g. from Tier-0 or encrypted profile)
        let cookies = self.session_jar.export_cookies();
        if !cookies.is_empty() {
            let cdp_cookies: Vec<Value> = cookies
                .into_iter()
                .map(|c| {
                    json!({
                        "name": c.name,
                        "value": c.value,
                        "domain": c.domain,
                        "path": c.path,
                        "secure": c.secure,
                        "httpOnly": c.http_only,
                    })
                })
                .collect();
            let _ = self
                .cdp_call("Network.setCookies", json!({ "cookies": cdp_cookies }))
                .await;
        }

        Ok(())
    }

    async fn apply_domain_hooks(&mut self, url: &Url) -> Result<()> {
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        if self.configured_host.as_deref() == Some(host.as_str()) {
            return Ok(());
        }

        let profile: EffectiveDomainProfile = self.config.resolve_domain(&host);
        let effective_ua = self
            .session_jar
            .user_agent()
            .unwrap_or_else(|| profile.user_agent.clone());

        // User-Agent override
        let _ = self
            .cdp_call(
                "Network.setUserAgentOverride",
                json!({ "userAgent": effective_ua }),
            )
            .await;

        // Extra HTTP headers
        if !profile.headers.is_empty() {
            let mut hdr_map = serde_json::Map::new();
            for (k, v) in &profile.headers {
                hdr_map.insert(k.clone(), Value::String(v.clone()));
            }
            let _ = self
                .cdp_call(
                    "Network.setExtraHTTPHeaders",
                    json!({ "headers": Value::Object(hdr_map) }),
                )
                .await;
        }

        // Init scripts injected on document creation
        for script in &profile.init_scripts {
            let _ = self
                .cdp_call(
                    "Page.addScriptToEvaluateOnNewDocument",
                    json!({ "source": script }),
                )
                .await;
        }

        // Resource type blocking via Network.setBlockedURLs
        let blocked_urls = resource_types_to_blocked_patterns(&profile.block_resource_types);
        if !blocked_urls.is_empty() {
            let _ = self
                .cdp_call("Network.setBlockedURLs", json!({ "urls": blocked_urls }))
                .await;
        }

        self.configured_host = Some(host);
        Ok(())
    }

    async fn sync_cookies_from_cdp(&self) {
        if self.client.is_none() {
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

                    if !name.is_empty() && !domain.is_empty() {
                        imported.push(StoredCookie {
                            name: name.to_string(),
                            value: value.to_string(),
                            domain: domain.to_string(),
                            path: path.to_string(),
                            secure,
                            http_only,
                            expires,
                            same_site: None,
                            host_only: false,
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
        // Primary: Runtime.evaluate outerHTML
        if let Ok(html) = self
            .eval_string("document.documentElement ? document.documentElement.outerHTML : ''")
            .await
        {
            if !html.is_empty() {
                return Ok(html);
            }
        }

        // Fallback: DOM.getDocument + DOM.getOuterHTML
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
    /// SECURITY: `type="password"` inputs are skipped inside JS so password values are never
    /// transmitted back over CDP; `secret_filled_refs` are also excluded before distillation.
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

    async fn inject_value_via_cdp(&self, ref_id: &str, value: &str) -> Result<()> {
        let idx = parse_ref_index(ref_id)?;
        let val_json = serde_json::to_string(value)
            .map_err(|e| BrowserError::Internal(format!("serialize value failed: {e}")))?;

        // React/Vue/SPA-compatible native value setter + input/change event dispatch
        let js = format!(
            r#"(function() {{
                const els = document.querySelectorAll({selector:?});
                const el = els[{idx}];
                if (!el) return "NOT_FOUND";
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
            idx = idx,
            val_json = val_json
        );

        let res = self.eval_string(&js).await?;
        if res == "NOT_FOUND" {
            return Err(BrowserError::ElementNotFound(ref_id.to_string()));
        }
        Ok(())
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
impl BrowserBackend for LightpandaBackend {
    async fn navigate(&mut self, url: &str) -> Result<DomSnapshot> {
        self.ensure_connected().await?;
        let target = if let Ok(abs) = Url::parse(url) {
            abs
        } else if let Some(ref base) = self.current_url {
            base.join(url)
                .map_err(|e| BrowserError::InvalidUrl(format!("cannot resolve '{url}': {e}")))?
        } else {
            return Err(BrowserError::InvalidUrl(format!("invalid URL '{url}'")));
        };

        self.apply_domain_hooks(&target).await?;
        self.filled_values.clear();
        self.secret_filled_refs.clear();

        let mut events = self
            .client
            .as_ref()
            .ok_or(BrowserError::NoActivePage)?
            .subscribe();
        self.cdp_call("Page.navigate", json!({ "url": target.as_str() }))
            .await?;

        Self::wait_for_load_event(&mut events, 3_000).await;
        self.current_url = Some(target);
        self.sync_cookies_from_cdp().await;
        self.refresh_live_snapshot().await
    }

    async fn snapshot(&self) -> Result<DomSnapshot> {
        if let Some(ref url) = self.current_url {
            if self.client.is_some() {
                let html = self.fetch_html().await?;
                let live_values = self.fetch_live_input_values().await;
                let distilled = distill_html(url, &html, &live_values, &self.secret_filled_refs);
                return Ok(distilled.snapshot);
            }
        }
        self.current_snapshot
            .clone()
            .ok_or(BrowserError::NoActivePage)
    }

    async fn click(&mut self, ref_id: &str) -> Result<DomSnapshot> {
        self.ensure_connected().await?;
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

        Self::wait_for_load_event(&mut events, 1_500).await;
        self.sync_cookies_from_cdp().await;
        self.refresh_live_snapshot().await
    }

    async fn fill(&mut self, ref_id: &str, value: &str) -> Result<()> {
        self.ensure_connected().await?;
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
        self.inject_value_via_cdp(ref_id, value).await?;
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
        self.ensure_connected().await?;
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

        // Enforce the EXACT same 3-guard origin + <form action> check before sending over CDP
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

        self.inject_value_via_cdp(ref_id, secret.expose()).await?;
        self.filled_values.remove(ref_id);
        self.secret_filled_refs.insert(ref_id.to_string());
        let _ = self.refresh_live_snapshot().await;
        Ok(())
    }

    async fn submit(&mut self, ref_id: Option<&str>) -> Result<DomSnapshot> {
        self.ensure_connected().await?;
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

        Self::wait_for_load_event(&mut events, 2_000).await;
        self.sync_cookies_from_cdp().await;
        self.refresh_live_snapshot().await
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
            if self.client.is_some() {
                let _ = self
                    .cdp_call("Network.setUserAgentOverride", json!({ "userAgent": ua }))
                    .await;
            }
        }
        if self.client.is_some() && !cookies.is_empty() {
            let cdp_cookies: Vec<Value> = cookies
                .into_iter()
                .map(|c| {
                    json!({
                        "name": c.name,
                        "value": c.value,
                        "domain": c.domain,
                        "path": c.path,
                        "secure": c.secure,
                        "httpOnly": c.http_only,
                    })
                })
                .collect();
            let _ = self
                .cdp_call("Network.setCookies", json!({ "cookies": cdp_cookies }))
                .await;
        }
        Ok(count)
    }

    async fn close(&mut self) -> Result<()> {
        if let Some(client) = self.client.take() {
            client.close().await;
            self.lp_manager.release_session().await;
        }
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
