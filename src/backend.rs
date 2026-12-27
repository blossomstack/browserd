use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::cookie::{CookieStore, Jar};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Proxy};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroize;

use crate::config::{Config, EffectiveDomainProfile};
use crate::distiller::{distill_html, DomSnapshot, ElementKind};
use crate::error::{BrowserError, Result};
use crate::secrets::{canonical_origin, SecretBroker};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieInfo {
    pub name: String,
    pub domain: String,
}

/// Pluggable browser engine abstraction.
/// - Tier 0: `Tier0HttpBackend` (native Rust reqwest + rustls + scraper/html5ever)
/// - Tier 1 (M2): Lightpanda CDP backend
/// - Future: any custom headless/hybrid engine
#[async_trait]
pub trait BrowserBackend: Send + Sync {
    async fn navigate(&mut self, url: &str) -> Result<DomSnapshot>;
    async fn snapshot(&self) -> Result<DomSnapshot>;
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
    async fn close(&mut self) -> Result<()>;
    fn current_url(&self) -> Option<&Url>;
    fn current_origin(&self) -> Option<String>;
}

/// Per-session cookie jar wrapping `reqwest::cookie::Jar` while tracking cookie names/domains.
struct SessionCookieJar {
    inner: Jar,
    names: RwLock<HashSet<(String, String)>>,
}

impl SessionCookieJar {
    fn new() -> Self {
        Self {
            inner: Jar::default(),
            names: RwLock::new(HashSet::new()),
        }
    }

    fn list_info(&self) -> Vec<CookieInfo> {
        let guard = self.names.read().unwrap();
        let mut list: Vec<CookieInfo> = guard
            .iter()
            .map(|(domain, name)| CookieInfo {
                name: name.clone(),
                domain: domain.clone(),
            })
            .collect();
        list.sort_by(|a, b| a.domain.cmp(&b.domain).then_with(|| a.name.cmp(&b.name)));
        list
    }
}

impl CookieStore for SessionCookieJar {
    fn set_cookies(&self, cookie_headers: &mut dyn Iterator<Item = &HeaderValue>, url: &Url) {
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let collected: Vec<HeaderValue> = cookie_headers.cloned().collect();
        {
            let mut guard = self.names.write().unwrap();
            for hv in &collected {
                if let Ok(s) = hv.to_str() {
                    if let Some(first_pair) = s.split(';').next() {
                        if let Some((name, _)) = first_pair.split_once('=') {
                            let name = name.trim();
                            if !name.is_empty() {
                                guard.insert((host.clone(), name.to_string()));
                            }
                        }
                    }
                }
            }
        }
        let mut iter = collected.iter();
        self.inner.set_cookies(&mut iter, url);
    }

    fn cookies(&self, url: &Url) -> Option<HeaderValue> {
        self.inner.cookies(url)
    }
}

/// Tier-0 Native Rust HTTP + DOM + Cookie Jar backend.
/// Zero Chromium, zero pixel rendering, ~5 MB RAM.
pub struct Tier0HttpBackend {
    config: Arc<Config>,
    cookie_jar: Arc<SessionCookieJar>,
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
        Self {
            config,
            cookie_jar: Arc::new(SessionCookieJar::new()),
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

        let mut builder = Client::builder()
            .user_agent(&profile.user_agent)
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
        let distilled = distill_html(&final_url, &html, &self.field_values, &self.secret_filled_refs);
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

    async fn snapshot(&self) -> Result<DomSnapshot> {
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
            Some(action) if !action.trim().is_empty() => current_url
                .join(action.trim())
                .map_err(|e| BrowserError::InvalidUrl(format!("invalid form action '{action}': {e}")))?,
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
}
