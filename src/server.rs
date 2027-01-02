use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::ConnectInfo;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Extension, Json, Router};
use chrono::{DateTime, Duration, Utc};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, RwLock};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

use crate::auth::{constant_time_eq, McpAuthorizer, McpClientIdentity};
use crate::backend::{
    BrowserBackend, HybridBackend, ScreenshotOptions, ScreenshotResult, SessionEnginePolicy,
};
use crate::cdp::LightpandaProcessManager;
use crate::chromium::ChromiumLauncherManager;
use crate::config::{Config, EngineMode, McpAuthMode, SecretBrokerMode};
use crate::downloads::validate_download_filename;
use crate::error::{BrowserError, Result};
use crate::grant::{
    GrantValidator, IntrospectOutcome, SessionGrant, MAX_CONSECUTIVE_RECHECK_FAILURES,
};
use crate::secrets::{canonical_origin_str, NewPasskey, PasskeyMetadata, SecretBroker, SecretKind};
use crate::session_jar::{
    delete_profile, list_profiles, parse_cookies_input, validate_profile_name, SessionJar,
};
use crate::takeover::{
    extract_claim_cookie, is_link_preview_request, takeover_ended_html, takeover_page_html,
    takeover_preview_html, TakeoverEndReason, TakeoverHandle, TakeoverLookupError, TakeoverManager,
    TAKEOVER_CLAIM_COOKIE,
};
use crate::ui;

pub type SharedBackend = Arc<Mutex<Box<dyn BrowserBackend>>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffRecord {
    pub id: String,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_client: Option<String>,
    pub url: String,
    pub origin: String,
    pub reason: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imported_count: Option<usize>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

struct SessionRecord {
    backend: SharedBackend,
    last_activity: Arc<Mutex<Instant>>,
    created_at: DateTime<Utc>,
    profile: Option<String>,
    owner_client: Option<String>,
    grant: Option<Arc<Mutex<SessionGrant>>>,
}

/// Non-sensitive metadata for an active session returned by `/admin/sessions`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminSessionSummary {
    pub id: String,
    pub engine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub created_at: DateTime<Utc>,
    pub takeover_active: bool,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub secrets: Arc<SecretBroker>,
    pub lp_manager: Arc<LightpandaProcessManager>,
    pub chromium_launcher: Arc<ChromiumLauncherManager>,
    pub mcp_auth: Arc<McpAuthorizer>,
    pub grant_validator: Arc<GrantValidator>,
    pub takeover: Arc<TakeoverManager>,
    sessions: Arc<RwLock<HashMap<String, SessionRecord>>>,
    handoffs: Arc<RwLock<HashMap<String, HandoffRecord>>>,
    pub admin_token: Option<String>,
    profile_passphrase: Option<String>,
}

impl AppState {
    pub fn new(
        config: Arc<Config>,
        secrets: Arc<SecretBroker>,
        admin_token: Option<String>,
    ) -> Self {
        let lp_manager = Arc::new(LightpandaProcessManager::new(config.lightpanda.clone()));
        let chromium_launcher = Arc::new(ChromiumLauncherManager::new(config.chromium.clone()));
        let mcp_auth = Arc::new(
            McpAuthorizer::from_config(&config.mcp)
                .expect("invalid [mcp] client token_sha256 configuration"),
        );
        let grant_validator = Arc::new(GrantValidator::from_config(&config.secret_broker));
        let takeover = Arc::new(TakeoverManager::new(
            StdDuration::from_secs(config.chromium.takeover_token_ttl_secs.clamp(10, 86_400)),
            StdDuration::from_secs(config.chromium.takeover_idle_timeout_secs.clamp(10, 86_400)),
            StdDuration::from_secs(config.chromium.takeover_max_ttl_secs.clamp(10, 86_400)),
        ));
        let profile_passphrase = secrets
            .encryption_passphrase()
            .map(str::to_string)
            .or_else(|| config.server.vault_passphrase.clone());
        let loaded_handoffs = load_handoffs_from_disk(&config.server.data_dir);
        Self {
            config,
            secrets,
            lp_manager,
            chromium_launcher,
            mcp_auth,
            grant_validator,
            takeover,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            handoffs: Arc::new(RwLock::new(loaded_handoffs)),
            admin_token,
            profile_passphrase,
        }
    }

    fn persist_handoffs(&self, map: &HashMap<String, HandoffRecord>) {
        if let Err(e) = save_handoffs_to_disk(&self.config.server.data_dir, map) {
            tracing::warn!("failed to persist handoffs.json: {e}");
        }
    }

    pub fn with_profile_passphrase(mut self, passphrase: Option<String>) -> Self {
        if passphrase.is_some() {
            self.profile_passphrase = passphrase;
        }
        self
    }

    pub async fn create_session(&self) -> String {
        self.create_session_with_profile(None)
            .await
            .expect("in-memory session creation cannot fail")
    }

    pub async fn create_session_with_profile(&self, profile: Option<String>) -> Result<String> {
        self.create_session_with_options(profile, None).await
    }

    pub async fn create_session_with_options(
        &self,
        profile: Option<String>,
        engine: Option<EngineMode>,
    ) -> Result<String> {
        self.create_session_for_client(profile, engine, None).await
    }

    pub async fn create_session_for_client(
        &self,
        profile: Option<String>,
        engine: Option<EngineMode>,
        owner_client: Option<String>,
    ) -> Result<String> {
        self.create_session_with_policy(
            profile,
            engine,
            owner_client,
            SessionEnginePolicy::unrestricted(),
        )
        .await
    }

    pub async fn create_session_with_policy(
        &self,
        profile: Option<String>,
        engine: Option<EngineMode>,
        owner_client: Option<String>,
        engine_policy: SessionEnginePolicy,
    ) -> Result<String> {
        self.create_session_with_grant(profile, engine, owner_client, engine_policy, None)
            .await
    }

    pub async fn create_session_with_grant(
        &self,
        profile: Option<String>,
        engine: Option<EngineMode>,
        owner_client: Option<String>,
        mut engine_policy: SessionEnginePolicy,
        grant: Option<SessionGrant>,
    ) -> Result<String> {
        engine_policy.profile = profile.clone();
        if engine == Some(EngineMode::Chromium) && !self.chromium_launcher.is_configured() {
            return Err(BrowserError::ServiceUnavailable(
                "chromium engine is not configured (set [chromium].launcher_url or BROWSERD_CHROMIUM_URL)".to_string(),
            ));
        }

        let (jar, persistence) = match &profile {
            Some(name) => {
                let pass = self.profile_passphrase.clone().ok_or_else(|| {
                    BrowserError::Config(
                        "named encrypted profiles require vault_passphrase (or BROWSERD_VAULT_PASSPHRASE)"
                            .to_string(),
                    )
                })?;
                let loaded = SessionJar::load_profile(&self.config.server.data_dir, name, &pass)?;
                (
                    Arc::new(loaded),
                    Some((self.config.server.data_dir.clone(), name.clone(), pass)),
                )
            }
            None => (Arc::new(SessionJar::new()), None),
        };

        let id = Uuid::new_v4().to_string();
        let backend: Box<dyn BrowserBackend> = Box::new(HybridBackend::with_policy_and_secrets(
            Arc::clone(&self.config),
            Arc::clone(&self.lp_manager),
            Arc::clone(&self.chromium_launcher),
            jar,
            Arc::clone(&self.secrets),
            persistence,
            engine,
            engine_policy,
        ));
        let mut sessions = self.sessions.write().await;
        sessions.insert(
            id.clone(),
            SessionRecord {
                backend: Arc::new(Mutex::new(backend)),
                last_activity: Arc::new(Mutex::new(Instant::now())),
                created_at: Utc::now(),
                profile,
                owner_client,
                grant: grant.map(|g| Arc::new(Mutex::new(g))),
            },
        );
        Ok(id)
    }

    /// Resolve the session engine for a client, honoring `allow_engines`:
    /// - Explicit `engine` is checked against `allow_engines` (403 in enforce, logged in log).
    /// - Omitted `engine` when default is `auto` and client only allows `http` (or only `lightpanda`)
    ///   automatically resolves to that allowed engine instead of rejecting.
    fn resolve_session_engine_for_client(
        &self,
        client: &McpClientIdentity,
        profile: Option<&str>,
        requested: Option<EngineMode>,
        action: &str,
    ) -> Result<(Option<EngineMode>, SessionEnginePolicy)> {
        let (allow_http, allow_lightpanda, allow_chromium) = client.concrete_engine_permissions();
        let policy = SessionEnginePolicy {
            client_name: client.name.clone(),
            profile: profile.map(str::to_string),
            allowed_profiles: client.allowed_profiles.clone(),
            mode: self.mcp_auth.mode(),
            allow_http,
            allow_lightpanda,
            allow_chromium,
        };

        let resolved = match requested {
            Some(req_engine) => {
                self.mcp_auth.enforce_or_log(
                    client,
                    profile,
                    action,
                    client.check_engine(req_engine),
                )?;
                Some(req_engine)
            }
            None => {
                let default_engine = self.config.defaults.engine;
                if client.allows_engine(default_engine) {
                    None
                } else if default_engine == EngineMode::Auto
                    && policy.allow_http
                    && !policy.allow_lightpanda
                    && !policy.allow_chromium
                {
                    Some(EngineMode::Http)
                } else if default_engine == EngineMode::Auto
                    && policy.allow_lightpanda
                    && !policy.allow_http
                    && !policy.allow_chromium
                {
                    Some(EngineMode::Lightpanda)
                } else if default_engine == EngineMode::Auto
                    && policy.allow_chromium
                    && !policy.allow_http
                    && !policy.allow_lightpanda
                {
                    Some(EngineMode::Chromium)
                } else {
                    self.mcp_auth.enforce_or_log(
                        client,
                        profile,
                        action,
                        client.check_engine(default_engine),
                    )?;
                    None
                }
            }
        };

        Ok((resolved, policy))
    }

    pub async fn get_session(&self, id: &str) -> Result<SharedBackend> {
        let (backend, last_activity, grant) = {
            let sessions = self.sessions.read().await;
            let rec = sessions
                .get(id)
                .ok_or_else(|| BrowserError::SessionNotFound(id.to_string()))?;
            (
                Arc::clone(&rec.backend),
                Arc::clone(&rec.last_activity),
                rec.grant.clone(),
            )
        };
        if let Some(grant_arc) = grant {
            let expired = grant_arc.lock().await.is_expired();
            if expired {
                let _ = self.close_session(id).await;
                return Err(BrowserError::SessionNotFound(id.to_string()));
            }
        }
        *last_activity.lock().await = Instant::now();
        Ok(backend)
    }

    pub async fn get_session_for_client(
        &self,
        id: &str,
        client: &McpClientIdentity,
    ) -> Result<SharedBackend> {
        let (backend, last_activity, profile, owner, grant) = {
            let sessions = self.sessions.read().await;
            let rec = sessions
                .get(id)
                .ok_or_else(|| BrowserError::SessionNotFound(id.to_string()))?;
            (
                Arc::clone(&rec.backend),
                Arc::clone(&rec.last_activity),
                rec.profile.clone(),
                rec.owner_client.clone(),
                rec.grant.clone(),
            )
        };
        self.mcp_auth.enforce_or_log(
            client,
            profile.as_deref(),
            "session_access",
            client
                .check_owner(owner.as_deref())
                .and_then(|_| client.check_profile(profile.as_deref())),
        )?;
        if let Some(grant_arc) = grant {
            self.verify_session_grant(id, client, &grant_arc).await?;
        }
        *last_activity.lock().await = Instant::now();
        Ok(backend)
    }

    async fn verify_session_grant(
        &self,
        session_id: &str,
        client: &McpClientIdentity,
        grant_arc: &Arc<Mutex<SessionGrant>>,
    ) -> Result<()> {
        let recheck_interval = self.grant_validator.recheck_interval();
        let mut g = grant_arc.lock().await;

        // Grant decisions are strictly session-scoped and bound to the caller's canonical space.
        if client.space_id.as_deref() != Some(g.space_id.as_str()) {
            return Err(BrowserError::Forbidden(format!(
                "client '{}' cannot access grant-backed session owned by another space",
                client.name
            )));
        }

        // Hard session lifetime cap at grant's expires_at (S14).
        if g.is_expired() {
            let token_id = g.token_id.clone();
            let profile = g.profile.clone();
            drop(g);
            let _ = self.close_session(session_id).await;
            tracing::info!(
                session_id = %session_id,
                profile = %profile,
                token_id = %token_id.as_deref().unwrap_or("-"),
                "closed session: sbt_ grant expired"
            );
            return Err(BrowserError::Forbidden("session grant expired".to_string()));
        }

        // S14: re-introspect inline if the recheck interval has elapsed or a prior recheck failed.
        if g.last_recheck.elapsed() >= recheck_interval || g.consecutive_failures > 0 {
            match self.grant_validator.recheck_grant(&g).await {
                IntrospectOutcome::Active {
                    token_id,
                    expires_at,
                } => {
                    g.consecutive_failures = 0;
                    g.last_recheck = Instant::now();
                    if expires_at < g.expires_at {
                        g.expires_at = expires_at;
                    }
                    if token_id.is_some() {
                        g.token_id = token_id;
                    }
                    if g.is_expired() {
                        drop(g);
                        let _ = self.close_session(session_id).await;
                        return Err(BrowserError::Forbidden("session grant expired".to_string()));
                    }
                }
                IntrospectOutcome::Inactive { reason } => {
                    let token_id = g.token_id.clone();
                    let profile = g.profile.clone();
                    drop(g);
                    let _ = self.close_session(session_id).await;
                    tracing::warn!(
                        session_id = %session_id,
                        profile = %profile,
                        token_id = %token_id.as_deref().unwrap_or("-"),
                        reason = %reason,
                        "closed session: sbt_ grant revoked or invalid on re-introspection"
                    );
                    return Err(BrowserError::Forbidden(format!(
                        "session grant revoked or invalid: {reason}"
                    )));
                }
                IntrospectOutcome::Unreachable { reason } => {
                    g.consecutive_failures = g.consecutive_failures.saturating_add(1);
                    let failures = g.consecutive_failures;
                    let token_id = g.token_id.clone();
                    let profile = g.profile.clone();
                    let should_close = failures >= MAX_CONSECUTIVE_RECHECK_FAILURES;
                    drop(g);
                    tracing::warn!(
                        session_id = %session_id,
                        profile = %profile,
                        token_id = %token_id.as_deref().unwrap_or("-"),
                        consecutive_failures = failures,
                        reason = %reason,
                        "sbt_ grant re-introspection failed (fail closed)"
                    );
                    if should_close {
                        let _ = self.close_session(session_id).await;
                    }
                    return Err(BrowserError::Forbidden(
                        "session grant re-introspection unavailable (fail closed)".to_string(),
                    ));
                }
            }
        }

        Ok(())
    }

    pub async fn close_session_for_client(
        &self,
        id: &str,
        client: &McpClientIdentity,
    ) -> Result<()> {
        {
            let sessions = self.sessions.read().await;
            let rec = sessions
                .get(id)
                .ok_or_else(|| BrowserError::SessionNotFound(id.to_string()))?;
            self.mcp_auth.enforce_or_log(
                client,
                rec.profile.as_deref(),
                "session_close",
                client
                    .check_owner(rec.owner_client.as_deref())
                    .and_then(|_| client.check_profile(rec.profile.as_deref())),
            )?;
        }
        self.close_session(id).await
    }

    pub async fn close_session(&self, id: &str) -> Result<()> {
        self.close_session_with_reason(id, TakeoverEndReason::SessionClosed)
            .await
    }

    /// Close a session; any pending/active takeover link is tombstoned with `reason` so the
    /// human sees why it stopped working.
    pub async fn close_session_with_reason(
        &self,
        id: &str,
        reason: TakeoverEndReason,
    ) -> Result<()> {
        if let Some(handle) = self.takeover.cancel_for_session(id, reason).await {
            self.chromium_launcher
                .stop_vnc(&handle.launcher_session_id)
                .await;
        }
        let removed = {
            let mut sessions = self.sessions.write().await;
            sessions.remove(id)
        };
        let Some(rec) = removed else {
            return Err(BrowserError::SessionNotFound(id.to_string()));
        };
        let mut guard = rec.backend.lock().await;
        guard.close().await?;
        Ok(())
    }

    /// Finish a takeover handle: stop `x11vnc` on the launcher and sync cookies back
    /// into the session jar (and encrypted profile if named).
    pub async fn finish_takeover_handle(&self, handle: &TakeoverHandle) {
        self.chromium_launcher
            .stop_vnc(&handle.launcher_session_id)
            .await;
        let backend = {
            let sessions = self.sessions.read().await;
            sessions
                .get(&handle.session_id)
                .map(|r| Arc::clone(&r.backend))
        };
        if let Some(b) = backend {
            let guard = b.lock().await;
            guard.sync_cookies_after_takeover().await;
        }
        // Give the agent a full idle window to resume after the human is done (or the link
        // expired), instead of reaping the session on the very next tick.
        self.touch_session(&handle.session_id).await;
        tracing::info!(
            session_id = %handle.session_id,
            "human takeover ended; control returned to agent"
        );
    }

    /// Start human takeover for `session_id`: ensure a live Chromium backend, start
    /// per-session loopback `x11vnc`, issue a single-use 256-bit token, and build a
    /// directly clickable URL (without ever logging the token!).
    pub async fn start_human_takeover(
        &self,
        session_id: &str,
        reason: Option<&str>,
        req_headers: Option<&HeaderMap>,
    ) -> Result<Value> {
        let backend = {
            let sessions = self.sessions.read().await;
            let rec = sessions
                .get(session_id)
                .ok_or_else(|| BrowserError::SessionNotFound(session_id.to_string()))?;
            *rec.last_activity.lock().await = Instant::now();
            Arc::clone(&rec.backend)
        };

        let launcher_session_id = {
            let mut guard = backend.lock().await;
            guard.ensure_chromium_for_takeover().await?
        };

        self.chromium_launcher
            .start_vnc(&launcher_session_id)
            .await?;

        let (issued, replaced) = self
            .takeover
            .issue(session_id.to_string(), launcher_session_id)
            .await;
        if let Some(old) = replaced {
            if old.launcher_session_id != issued.launcher_session_id {
                self.chromium_launcher
                    .stop_vnc(&old.launcher_session_id)
                    .await;
            }
        }

        let relative_url = format!("/takeover/{}/", issued.token);
        let takeover_url = build_takeover_url(&self.config, req_headers, &relative_url);
        let clean_reason = reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(200).collect::<String>());
        let expires_at = Utc::now() + Duration::seconds(issued.token_ttl_secs as i64);
        tracing::info!(
            session_id = %session_id,
            token_ttl_secs = issued.token_ttl_secs,
            idle_timeout_secs = issued.idle_timeout_secs,
            max_ttl_secs = issued.max_ttl_secs,
            has_reason = clean_reason.is_some(),
            "issued single-use human takeover token"
        );

        let mut resp = json!({
            "session_id": session_id,
            "takeover_url": takeover_url,
            "relative_url": relative_url,
            "token_ttl_secs": issued.token_ttl_secs,
            "expires_at": expires_at.to_rfc3339(),
            "idle_timeout_secs": issued.idle_timeout_secs,
            "max_ttl_secs": issued.max_ttl_secs,
            "message": format!(
                "Open takeover_url in a browser within {} minutes to take manual control. \
                 Agent actions on this session are paused until you click 'Done — Resume Agent' \
                 or the link expires.",
                issued.token_ttl_secs.div_ceil(60)
            )
        });
        if let Some(r) = clean_reason {
            resp["reason"] = json!(r);
        }
        Ok(resp)
    }

    pub async fn session_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    pub async fn has_active_session_for_profile(&self, profile: &str) -> bool {
        self.sessions
            .read()
            .await
            .values()
            .any(|rec| rec.profile.as_deref() == Some(profile))
    }

    pub async fn list_admin_sessions(&self) -> Vec<AdminSessionSummary> {
        let snapshot: Vec<(String, SharedBackend, Option<String>, DateTime<Utc>)> = {
            let sessions = self.sessions.read().await;
            sessions
                .iter()
                .map(|(id, rec)| {
                    (
                        id.clone(),
                        Arc::clone(&rec.backend),
                        rec.profile.clone(),
                        rec.created_at,
                    )
                })
                .collect()
        };

        let mut items = Vec::with_capacity(snapshot.len());
        for (id, backend, profile, created_at) in snapshot {
            let (engine, url, title) = {
                let guard = backend.lock().await;
                (
                    guard.engine_name().to_string(),
                    guard.current_url().map(|u| u.to_string()),
                    guard.current_title(),
                )
            };
            let takeover_active = self.takeover.is_active(&id).await;
            items.push(AdminSessionSummary {
                id,
                engine,
                profile,
                url,
                title,
                created_at,
                takeover_active,
            });
        }
        items.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        items
    }

    /// Reap sessions idle longer than `config.server.idle_timeout_secs`, enforce
    /// grant expiry caps and S14 periodic re-introspection, and reap any idle
    /// spawned Lightpanda process. Returns number of reaped sessions.
    ///
    /// A session with a pending or active human takeover is exempt from the idle reaper:
    /// waiting for the human is not agent inactivity. The exemption is bounded by the
    /// takeover's own expiry (unopened-token TTL, then idle timeout / max TTL once opened);
    /// when the takeover ends the session gets a fresh idle window and is reaped normally.
    pub async fn reap_idle(&self) -> usize {
        // End expired takeovers first so their sessions lose the exemption below.
        for handle in self.takeover.reap_expired().await {
            tracing::info!(
                session_id = %handle.session_id,
                "human takeover expired"
            );
            self.finish_takeover_handle(&handle).await;
        }
        let live_takeovers = self.takeover.live_takeovers().await;
        self.keep_takeover_launchers_alive(&live_takeovers).await;
        let exempt: std::collections::HashSet<&str> =
            live_takeovers.iter().map(|(sid, _)| sid.as_str()).collect();

        let timeout = StdDuration::from_secs(self.config.server.idle_timeout_secs);
        let mut expired_ids = Vec::new();
        {
            let sessions = self.sessions.read().await;
            for (id, rec) in sessions.iter() {
                if exempt.contains(id.as_str()) {
                    continue;
                }
                if rec.last_activity.lock().await.elapsed() >= timeout {
                    expired_ids.push(id.clone());
                }
            }
        }
        let mut reaped = 0;
        for id in expired_ids {
            if self
                .close_session_with_reason(&id, TakeoverEndReason::SessionReaped)
                .await
                .is_ok()
            {
                tracing::info!("reaped idle browserd session {id}");
                reaped += 1;
            }
        }
        reaped += self.recheck_grants().await;
        self.lp_manager.reap_if_idle().await;
        reaped
    }

    /// Refresh the launcher's x11vnc + Chromium idle timers for every live takeover. The
    /// launcher has its own (shorter) idle reapers, which would otherwise kill the browser
    /// behind a link that is still waiting to be opened. browserd's takeover TTLs stay the
    /// authority; the launcher limits remain a backstop if browserd goes away.
    async fn keep_takeover_launchers_alive(&self, live: &[(String, String)]) {
        if !self.config.chromium.is_configured() {
            return;
        }
        for (session_id, launcher_id) in live {
            if let Err(e) = self.chromium_launcher.start_vnc(launcher_id).await {
                tracing::warn!(
                    session_id = %session_id,
                    "failed to refresh launcher x11vnc for pending takeover: {e}"
                );
            }
        }
    }

    async fn touch_session(&self, id: &str) {
        let last_activity = {
            let sessions = self.sessions.read().await;
            sessions.get(id).map(|r| Arc::clone(&r.last_activity))
        };
        if let Some(la) = last_activity {
            *la.lock().await = Instant::now();
        }
    }

    /// Restart x11vnc when a link is first opened so the launcher's own VNC max-TTL clock
    /// starts at the claim (matching browserd's), not at issue time.
    async fn restart_vnc_for_claim(&self, handle: &TakeoverHandle) {
        self.chromium_launcher
            .stop_vnc(&handle.launcher_session_id)
            .await;
        if let Err(e) = self
            .chromium_launcher
            .start_vnc(&handle.launcher_session_id)
            .await
        {
            tracing::warn!(
                session_id = %handle.session_id,
                "failed to restart launcher x11vnc on takeover claim: {e}"
            );
        }
        // Session closed / Done raced with the restart: don't leave x11vnc running.
        if !self.takeover.is_live_hash(&handle.token_hash).await {
            self.chromium_launcher
                .stop_vnc(&handle.launcher_session_id)
                .await;
        }
    }

    /// Enforce S14 on all active grant-backed sessions:
    /// - Immediately close any session past its grant's `expires_at`.
    /// - Re-introspect any session whose last check is older than `grant_recheck_secs`.
    /// - Close immediately on `{active: false}` / invalid claims, or after 2 consecutive
    ///   broker-unreachable failures.
    pub async fn recheck_grants(&self) -> usize {
        let grant_sessions: Vec<(String, Arc<Mutex<SessionGrant>>)> = {
            let sessions = self.sessions.read().await;
            sessions
                .iter()
                .filter_map(|(id, rec)| rec.grant.as_ref().map(|g| (id.clone(), Arc::clone(g))))
                .collect()
        };

        let recheck_interval = self.grant_validator.recheck_interval();
        let mut closed = 0;

        for (id, grant_arc) in grant_sessions {
            let mut g = grant_arc.lock().await;
            if g.is_expired() {
                let token_id = g.token_id.clone();
                let profile = g.profile.clone();
                drop(g);
                if self
                    .close_session_with_reason(&id, TakeoverEndReason::SessionReaped)
                    .await
                    .is_ok()
                {
                    tracing::info!(
                        session_id = %id,
                        profile = %profile,
                        token_id = %token_id.as_deref().unwrap_or("-"),
                        "reaped session: sbt_ grant expired"
                    );
                    closed += 1;
                }
                continue;
            }

            if g.last_recheck.elapsed() < recheck_interval {
                continue;
            }

            match self.grant_validator.recheck_grant(&g).await {
                IntrospectOutcome::Active {
                    token_id,
                    expires_at,
                } => {
                    g.consecutive_failures = 0;
                    g.last_recheck = Instant::now();
                    if expires_at < g.expires_at {
                        g.expires_at = expires_at;
                    }
                    if token_id.is_some() {
                        g.token_id = token_id;
                    }
                    if g.is_expired() {
                        drop(g);
                        if self
                            .close_session_with_reason(&id, TakeoverEndReason::SessionReaped)
                            .await
                            .is_ok()
                        {
                            closed += 1;
                        }
                    }
                }
                IntrospectOutcome::Inactive { reason } => {
                    let token_id = g.token_id.clone();
                    let profile = g.profile.clone();
                    drop(g);
                    if self
                        .close_session_with_reason(&id, TakeoverEndReason::SessionReaped)
                        .await
                        .is_ok()
                    {
                        tracing::warn!(
                            session_id = %id,
                            profile = %profile,
                            token_id = %token_id.as_deref().unwrap_or("-"),
                            reason = %reason,
                            "reaped session: sbt_ grant revoked or invalid on periodic recheck"
                        );
                        closed += 1;
                    }
                }
                IntrospectOutcome::Unreachable { reason } => {
                    g.consecutive_failures = g.consecutive_failures.saturating_add(1);
                    g.last_recheck = Instant::now();
                    let failures = g.consecutive_failures;
                    let token_id = g.token_id.clone();
                    let profile = g.profile.clone();
                    let should_close = failures >= MAX_CONSECUTIVE_RECHECK_FAILURES;
                    drop(g);
                    tracing::warn!(
                        session_id = %id,
                        profile = %profile,
                        token_id = %token_id.as_deref().unwrap_or("-"),
                        consecutive_failures = failures,
                        reason = %reason,
                        "periodic sbt_ grant re-introspection failed"
                    );
                    if should_close
                        && self
                            .close_session_with_reason(&id, TakeoverEndReason::SessionReaped)
                            .await
                            .is_ok()
                    {
                        tracing::warn!(
                            session_id = %id,
                            profile = %profile,
                            token_id = %token_id.as_deref().unwrap_or("-"),
                            "reaped session: exceeded consecutive sbt_ grant recheck failures"
                        );
                        closed += 1;
                    }
                }
            }
        }

        closed
    }
}

/// Spawn a background task that periodically reaps idle sessions, enforces grant
/// expiry/re-introspection (S14), and reaps idle Lightpanda processes.
pub fn spawn_idle_reaper(state: AppState) -> tokio::task::JoinHandle<()> {
    let tick = if state.grant_validator.mode() == SecretBrokerMode::Off {
        StdDuration::from_secs(15)
    } else {
        StdDuration::from_secs(15).min(
            state
                .grant_validator
                .recheck_interval()
                .max(StdDuration::from_millis(50)),
        )
    };
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tick);
        loop {
            interval.tick().await;
            state.reap_idle().await;
        }
    })
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/ui", get(ui_handler))
        .route("/ui/browserd-extension.zip", get(ui_extension_zip_handler))
        .route("/health", get(health_handler))
        .route("/sessions", post(create_session_handler))
        .route("/sessions/{id}", delete(close_session_handler))
        .route("/sessions/{id}/navigate", post(navigate_handler))
        .route("/sessions/{id}/snapshot", get(snapshot_handler))
        .route("/sessions/{id}/click", post(click_handler))
        .route("/sessions/{id}/fill", post(fill_handler))
        .route("/sessions/{id}/fill_secret", post(fill_secret_handler))
        .route("/sessions/{id}/submit", post(submit_handler))
        .route("/sessions/{id}/screenshot", post(screenshot_handler))
        .route("/sessions/{id}/click_at", post(click_at_handler))
        .route("/sessions/{id}/cookies", get(cookies_handler))
        .route(
            "/v1/sessions/{id}/downloads/{filename}",
            get(admin_get_download_handler).delete(admin_delete_download_handler),
        )
        .route("/takeover/{token}", get(takeover_redirect_handler))
        .route("/takeover/{token}/", get(takeover_page_handler))
        .route("/takeover/{token}/ws", get(takeover_ws_handler))
        .route("/takeover/{token}/done", post(takeover_done_handler))
        .route(
            "/takeover/{token}/novnc/{*path}",
            get(takeover_novnc_asset_handler),
        )
        .route("/secrets", get(list_secrets_handler))
        .route("/admin/secrets", post(admin_secrets_handler))
        .route(
            "/admin/passkeys",
            get(admin_list_passkeys_handler).post(admin_passkeys_handler),
        )
        .route(
            "/admin/passkeys/{id}",
            patch(admin_update_passkey_handler).delete(admin_delete_passkey_handler),
        )
        .route("/admin/cookies", post(admin_cookies_handler))
        .route(
            "/admin/sessions",
            get(admin_sessions_list_handler).post(admin_sessions_create_handler),
        )
        .route(
            "/admin/sessions/{id}",
            delete(admin_sessions_delete_handler),
        )
        .route(
            "/admin/sessions/{id}/takeover",
            post(admin_start_takeover_handler),
        )
        .route("/admin/handoffs", get(admin_handoffs_list_handler))
        .route(
            "/admin/handoffs/{id}",
            delete(admin_handoffs_delete_handler),
        )
        .route("/admin/profiles", get(admin_profiles_list_handler))
        .route(
            "/admin/profiles/{name}",
            delete(admin_profiles_delete_handler),
        )
        .route("/admin/status", get(admin_status_handler))
        .route(
            "/mcp",
            post(mcp_http_handler)
                .get(mcp_get_handler)
                .delete(mcp_delete_handler),
        )
        .with_state(state)
}

async fn ui_handler() -> Html<&'static str> {
    Html(ui::INDEX_HTML)
}

async fn ui_extension_zip_handler() -> Response {
    let bytes = ui::extension_zip_bytes();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/zip"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"browserd-extension.zip\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response()
}

fn scrubbed_json<T: Serialize>(state: &AppState, status: StatusCode, payload: &T) -> Response {
    let mut val =
        serde_json::to_value(payload).unwrap_or_else(|_| json!({ "error": "serialization error" }));
    state.secrets.scrub_json(&mut val);
    (status, Json(val)).into_response()
}

fn scrubbed_error(state: &AppState, err: BrowserError) -> Response {
    let status = err.status_code();
    let msg = state.secrets.scrub_str(&err.to_string());
    (status, Json(json!({ "error": msg }))).into_response()
}

async fn health_handler(State(state): State<AppState>) -> Response {
    let count = state.sessions.read().await.len();
    let lp = state.lp_manager.status_summary().await;
    let chromium = state.chromium_launcher.status_summary();
    scrubbed_json(
        &state,
        StatusCode::OK,
        &json!({
            "status": "ok",
            "service": "browserd",
            "version": env!("CARGO_PKG_VERSION"),
            "sessions": count,
            "default_engine": state.config.defaults.engine,
            "lightpanda": lp,
            "chromium": chromium
        }),
    )
}

async fn admin_status_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error(&state, e);
    }
    let count = state.sessions.read().await.len();
    let lp = state.lp_manager.status_summary().await;
    let chromium = state.chromium_launcher.status_summary();
    let secret_count = state.secrets.list_metadata().len();
    scrubbed_json(
        &state,
        StatusCode::OK,
        &json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "sessions": count,
            "secrets": secret_count,
            "default_engine": state.config.defaults.engine,
            "lightpanda": lp,
            "chromium": chromium
        }),
    )
}

#[derive(Deserialize, Default)]
struct CreateSessionReq {
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    engine: Option<EngineMode>,
    #[serde(default)]
    grant: Option<String>,
}

async fn create_session_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    req: Option<Json<CreateSessionReq>>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let (profile, engine, grant) = match req {
        Some(Json(r)) => (r.profile, r.engine, r.grant),
        None => (None, None, None),
    };
    if let Err(e) = state.mcp_auth.enforce_or_log(
        &client,
        profile.as_deref(),
        "rest_session_create",
        client.check_profile(profile.as_deref()),
    ) {
        return scrubbed_error(&state, e);
    }
    let session_grant = match state
        .grant_validator
        .authorize_session_create(&client, profile.as_deref(), grant.as_deref())
        .await
    {
        Ok(g) => g,
        Err(e) => return scrubbed_error(&state, e),
    };
    let grant_expires_at = session_grant.as_ref().map(|g| g.expires_at.to_rfc3339());
    let (resolved_engine, engine_policy) = match state.resolve_session_engine_for_client(
        &client,
        profile.as_deref(),
        engine,
        "rest_session_create_engine",
    ) {
        Ok(v) => v,
        Err(e) => return scrubbed_error(&state, e),
    };
    let owner = (state.mcp_auth.mode() != McpAuthMode::Off).then(|| client.name.clone());
    match state
        .create_session_with_grant(
            profile,
            resolved_engine,
            owner,
            engine_policy,
            session_grant,
        )
        .await
    {
        Ok(session_id) => {
            let mut body = json!({ "session_id": session_id });
            if let Some(exp) = grant_expires_at {
                body["grant_expires_at"] = Value::String(exp);
            }
            scrubbed_json(&state, StatusCode::CREATED, &body)
        }
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn close_session_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    match state.close_session_for_client(&id, &client).await {
        Ok(()) => scrubbed_json(&state, StatusCode::OK, &json!({ "ok": true })),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct NavigateReq {
    url: String,
}

async fn navigate_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    Json(req): Json<NavigateReq>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let mut guard = sess.lock().await;
    match guard.navigate(&req.url).await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn snapshot_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let mut guard = sess.lock().await;
    match guard.snapshot().await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct ClickReq {
    #[serde(rename = "ref")]
    ref_id: String,
}

async fn click_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    Json(req): Json<ClickReq>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let mut guard = sess.lock().await;
    match guard.click(&req.ref_id).await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct FillReq {
    #[serde(rename = "ref")]
    ref_id: String,
    value: String,
}

async fn fill_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    Json(req): Json<FillReq>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let mut guard = sess.lock().await;
    match guard.fill(&req.ref_id, &req.value).await {
        Ok(()) => scrubbed_json(&state, StatusCode::OK, &json!({ "ok": true })),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct FillSecretReq {
    #[serde(rename = "ref")]
    ref_id: String,
    secret_handle: String,
}

async fn fill_secret_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    Json(req): Json<FillSecretReq>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    if let Some(meta) = state.secrets.get_metadata(&req.secret_handle) {
        if let Err(e) = state.mcp_auth.enforce_or_log(
            &client,
            meta.profile.as_deref(),
            "rest_fill_secret",
            client.check_secret(&meta),
        ) {
            return scrubbed_error(&state, e);
        }
    }
    let mut guard = sess.lock().await;
    match guard
        .fill_secret(&req.ref_id, &req.secret_handle, &state.secrets)
        .await
    {
        Ok(()) => scrubbed_json(&state, StatusCode::OK, &json!({ "ok": true })),
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize, Default)]
struct SubmitReq {
    #[serde(rename = "ref")]
    ref_id: Option<String>,
}

async fn submit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    req: Option<Json<SubmitReq>>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let ref_id = req.and_then(|Json(r)| r.ref_id);
    let mut guard = sess.lock().await;
    match guard.submit(ref_id.as_deref()).await {
        Ok(snap) => scrubbed_json(&state, StatusCode::OK, &snap),
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn screenshot_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    req: Option<Json<ScreenshotOptions>>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let opts = req.map(|Json(o)| o).unwrap_or_default();
    let mut guard = sess.lock().await;
    match guard.screenshot(opts).await {
        Ok(shot) => {
            let mut val = screenshot_json(&shot);
            scrub_preserving_images(&state, &mut val);
            (StatusCode::OK, Json(val)).into_response()
        }
        Err(e) => scrubbed_error(&state, e),
    }
}

#[derive(Deserialize)]
struct ClickAtReq {
    x: f64,
    y: f64,
}

async fn click_at_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
    Json(req): Json<ClickAtReq>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let mut guard = sess.lock().await;
    match guard.click_at(req.x, req.y).await {
        Ok(res) => scrubbed_json(&state, StatusCode::OK, &res),
        Err(e) => scrubbed_error(&state, e),
    }
}

/// JSON for a screenshot: metadata plus `data_base64`.
fn screenshot_json(shot: &ScreenshotResult) -> Value {
    serde_json::to_value(shot).unwrap_or_else(|_| json!({ "error": "serialization error" }))
}

/// Image fields that [`scrub_preserving_images`] leaves alone.
const IMAGE_DATA_KEYS: [&str; 2] = ["data_base64", "data"];

/// Scrub secrets from an outbound `screenshot` result (only), except base64 image data: a top-level
/// `data_base64` and the `data` of MCP `image` content blocks. Those are pixels, not
/// text; a screenshot's secret-safety comes from masking secret fields before capture,
/// and scrubbing base64 would corrupt the image (a short secret such as a TOTP code
/// occurs in it by chance).
fn scrub_preserving_images(state: &AppState, val: &mut Value) {
    let mut top = None;
    if let Some(obj) = val.as_object_mut() {
        top = obj.remove(IMAGE_DATA_KEYS[0]);
    }
    let mut images = Vec::new();
    if let Some(items) = val.get_mut("content").and_then(Value::as_array_mut) {
        for (i, item) in items.iter_mut().enumerate() {
            if item.get("type").and_then(Value::as_str) == Some("image") {
                if let Some(data) = item
                    .as_object_mut()
                    .and_then(|o| o.remove(IMAGE_DATA_KEYS[1]))
                {
                    images.push((i, data));
                }
            }
        }
    }
    state.secrets.scrub_json(val);
    if let Some(items) = val.get_mut("content").and_then(Value::as_array_mut) {
        for (i, data) in images {
            items[i][IMAGE_DATA_KEYS[1]] = data;
        }
    }
    if let (Some(data), Some(obj)) = (top, val.as_object_mut()) {
        obj.insert(IMAGE_DATA_KEYS[0].to_string(), data);
    }
}

async fn cookies_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(id): Path<String>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let sess = match state.get_session_for_client(&id, &client).await {
        Ok(s) => s,
        Err(e) => return scrubbed_error(&state, e),
    };
    // Raw cookie export is the most sensitive read: unrestricted clients only.
    let all_check = if client.allows_all() {
        Ok(())
    } else {
        Err(BrowserError::Forbidden(format!(
            "client '{}' may not export session cookies",
            client.name
        )))
    };
    if let Err(e) = state
        .mcp_auth
        .enforce_or_log(&client, None, "rest_cookies", all_check)
    {
        return scrubbed_error(&state, e);
    }
    if let Err(e) = state.takeover.ensure_not_active(&id).await {
        return scrubbed_error(&state, e);
    }
    let guard = sess.lock().await;
    match guard.cookies().await {
        Ok(cookies) => scrubbed_json(&state, StatusCode::OK, &json!({ "cookies": cookies })),
        Err(e) => scrubbed_error(&state, e),
    }
}

// ============================================================================
// Human Takeover (noVNC over :8420) & Admin-Only File Downloads
// ============================================================================

fn build_takeover_url(
    config: &Config,
    req_headers: Option<&HeaderMap>,
    relative_path: &str,
) -> String {
    if let Some(ref public_url) = config.server.public_url {
        let base = public_url.trim().trim_end_matches('/');
        if !base.is_empty() {
            return format!("{base}{relative_path}");
        }
    }
    if let Some(headers) = req_headers {
        let host = headers
            .get("x-forwarded-host")
            .or_else(|| headers.get(header::HOST))
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|h| {
                !h.is_empty()
                    && !h.contains('/')
                    && !h.contains('@')
                    && !h.chars().any(|c| c.is_whitespace() || c.is_control())
            });
        if let Some(host) = host {
            let proto = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| p == "https" || p == "http")
                .unwrap_or_else(|| "http".to_string());
            return format!("{proto}://{host}{relative_path}");
        }
    }
    relative_path.to_string()
}

fn is_https_request(config: &Config, headers: &HeaderMap) -> bool {
    if headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|p| p.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
    {
        return true;
    }
    config
        .server
        .public_url
        .as_deref()
        .map(|u| u.trim().to_ascii_lowercase().starts_with("https://"))
        .unwrap_or(false)
}

fn takeover_err_status(err: &TakeoverLookupError) -> StatusCode {
    match err {
        TakeoverLookupError::NotFound => StatusCode::NOT_FOUND,
        TakeoverLookupError::Gone(_) => StatusCode::GONE,
    }
}

/// JSON error for the ws / asset / done endpoints.
fn takeover_err_response(err: TakeoverLookupError) -> Response {
    (
        takeover_err_status(&err),
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Json(json!({
            "error": err.message(),
            "category": err.category(),
            "reason": err.reason(),
        })),
    )
        .into_response()
}

/// Human-readable HTML error for the takeover page itself (opened in a browser).
fn takeover_err_page(err: TakeoverLookupError) -> Response {
    (
        takeover_err_status(&err),
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            ),
        ],
        takeover_ended_html(&err),
    )
        .into_response()
}

/// Sanitize an untrusted header value for logging: printable ASCII only, bounded length.
fn log_safe_header(headers: &HeaderMap, name: impl header::AsHeaderName) -> String {
    let Some(v) = headers.get(name) else {
        return "-".to_string();
    };
    let s: String = String::from_utf8_lossy(v.as_bytes())
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(256)
        .collect();
    if s.is_empty() {
        "-".to_string()
    } else {
        s
    }
}

/// Audit log for every takeover redemption attempt. Never logs the token or URL path.
fn log_takeover_attempt(
    endpoint: &'static str,
    method: &axum::http::Method,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    session_id: Option<&str>,
    result: &str,
) {
    tracing::info!(
        target: "browserd::takeover_audit",
        at = %Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        endpoint,
        method = %method,
        remote_ip = %peer.map(|p| p.ip().to_string()).unwrap_or_else(|| "-".to_string()),
        forwarded_for = %log_safe_header(headers, "x-forwarded-for"),
        user_agent = %log_safe_header(headers, header::USER_AGENT),
        session_id = session_id.unwrap_or("-"),
        result,
        "takeover redemption attempt"
    );
}

fn takeover_result_code(r: &std::result::Result<(), TakeoverLookupError>) -> String {
    match r {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("rejected:{}", e.reason()),
    }
}

async fn admin_start_takeover_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error(&state, e);
    }
    match state.start_human_takeover(&id, None, Some(&headers)).await {
        Ok(val) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(val),
        )
            .into_response(),
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn takeover_redirect_handler(Path(token): Path<String>) -> Response {
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, format!("/takeover/{token}/")),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::REFERRER_POLICY, "no-referrer".to_string()),
        ],
    )
        .into_response()
}

fn verify_ws_origin(config: &Config, headers: &HeaderMap) -> bool {
    let Some(origin_raw) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(origin_url) = url::Url::parse(origin_raw.trim()) else {
        return false;
    };
    if !matches!(origin_url.scheme(), "http" | "https") {
        return false;
    }
    if !origin_url.username().is_empty()
        || origin_url.password().is_some()
        || origin_url.query().is_some()
        || origin_url.fragment().is_some()
    {
        return false;
    }
    let Some(origin_host) = origin_url.host_str() else {
        return false;
    };
    let Some(origin_port) = origin_url.port_or_known_default() else {
        return false;
    };

    // Prefer explicitly configured public_url (scheme + host + normalized port).
    if let Some(ref public_url) = config.server.public_url {
        let trimmed = public_url.trim();
        if !trimmed.is_empty() {
            let Ok(expected_url) = url::Url::parse(trimmed) else {
                return false;
            };
            if !matches!(expected_url.scheme(), "http" | "https") {
                return false;
            }
            let Some(expected_host) = expected_url.host_str() else {
                return false;
            };
            let Some(expected_port) = expected_url.port_or_known_default() else {
                return false;
            };
            return origin_url
                .scheme()
                .eq_ignore_ascii_case(expected_url.scheme())
                && origin_host.eq_ignore_ascii_case(expected_host)
                && origin_port == expected_port;
        }
    }

    // Fallback when public_url is unset: compare against the Host header only
    // (never unvalidated X-Forwarded-Host / X-Forwarded-Proto).
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if req_host.is_empty()
        || req_host.contains('/')
        || req_host.contains('@')
        || req_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Ok(expected_url) = url::Url::parse(&format!("http://{req_host}")) else {
        return false;
    };
    let Some(expected_host) = expected_url.host_str() else {
        return false;
    };
    let Some(expected_port) = expected_url.port_or_known_default() else {
        return false;
    };
    origin_url.scheme().eq_ignore_ascii_case("http")
        && origin_host.eq_ignore_ascii_case(expected_host)
        && origin_port == expected_port
}

async fn takeover_page_handler(
    State(state): State<AppState>,
    method: axum::http::Method,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(token): Path<String>,
) -> Response {
    let peer = peer.map(|Extension(ConnectInfo(a))| a);

    // HEAD, prefetch and link-preview bots must never redeem the single-use token. They get
    // a static page with no secrets and no token state. A spoofed UA only skips redemption.
    if is_link_preview_request(&method, &headers) {
        log_takeover_attempt("page", &method, &headers, peer, None, "preview_skipped");
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (
                    header::HeaderName::from_static("x-robots-tag"),
                    "noindex, nofollow",
                ),
            ],
            takeover_preview_html(),
        )
            .into_response();
    }

    let claim = extract_claim_cookie(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()));
    let page_claim = match state.takeover.claim_page(&token, claim.as_deref()).await {
        Ok(c) => c,
        Err(e) => {
            log_takeover_attempt(
                "page",
                &method,
                &headers,
                peer,
                None,
                &takeover_result_code(&Err(e)),
            );
            return takeover_err_page(e);
        }
    };
    log_takeover_attempt(
        "page",
        &method,
        &headers,
        peer,
        Some(&page_claim.handle.session_id),
        if page_claim.new_nonce.is_some() {
            "redeemed"
        } else {
            "reload_with_claim_cookie"
        },
    );
    if page_claim.new_nonce.is_some() {
        state.restart_vnc_for_claim(&page_claim.handle).await;
    }
    let maybe_new_nonce = page_claim.new_nonce;

    const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; \
                       style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; \
                       img-src 'self' data: blob:; frame-ancestors 'none'";

    let mut resp = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::REFERRER_POLICY, "no-referrer".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CONTENT_SECURITY_POLICY, CSP.to_string()),
        ],
        takeover_page_html(),
    )
        .into_response();

    if let Some(nonce) = maybe_new_nonce {
        let secure_attr = if is_https_request(&state.config, &headers) {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!(
            "{TAKEOVER_CLAIM_COOKIE}={nonce}; Path=/takeover/{token}/; HttpOnly; SameSite=Strict{secure_attr}"
        );
        if let Ok(val) = axum::http::HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
    }

    resp
}

async fn takeover_novnc_asset_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((token, rel_path)): Path<(String, String)>,
) -> Response {
    let claim = extract_claim_cookie(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()));
    if let Err(e) = state
        .takeover
        .verify_asset_access(&token, claim.as_deref())
        .await
    {
        return takeover_err_response(e);
    }
    match state.chromium_launcher.fetch_novnc_asset(&rel_path).await {
        Ok((content_type, bytes)) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, "no-store".to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => scrubbed_error(&state, e),
    }
}

async fn takeover_ws_handler(
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Response {
    use axum::extract::FromRequestParts;
    if !verify_ws_origin(&state.config, req.headers()) {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(a)| *a);
        log_takeover_attempt(
            "ws",
            req.method(),
            req.headers(),
            peer,
            None,
            "rejected:cross_origin",
        );
        return (
            StatusCode::FORBIDDEN,
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            Json(json!({ "error": "cross-origin WebSocket upgrade rejected" })),
        )
            .into_response();
    }
    let (mut parts, _body) = req.into_parts();
    let Path(token) = match Path::<String>::from_request_parts(&mut parts, &state).await {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(w) => w,
        Err(e) => return e.into_response(),
    };
    let headers = &parts.headers;
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| *a);
    let claim = extract_claim_cookie(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()));
    let lease = match state.takeover.claim_ws(&token, claim.as_deref()).await {
        Ok(l) => l,
        Err(e) => {
            log_takeover_attempt(
                "ws",
                &parts.method,
                headers,
                peer,
                None,
                &takeover_result_code(&Err(e)),
            );
            return takeover_err_response(e);
        }
    };
    log_takeover_attempt(
        "ws",
        &parts.method,
        headers,
        peer,
        Some(&lease.handle.session_id),
        "ok",
    );
    // Idempotent on the launcher: refreshes a running x11vnc, or restarts one the launcher
    // reaped (e.g. the human reconnects after a long pause).
    if let Err(e) = state
        .chromium_launcher
        .start_vnc(&lease.handle.launcher_session_id)
        .await
    {
        tracing::warn!(
            session_id = %lease.handle.session_id,
            "failed to ensure launcher x11vnc before takeover WS: {e}"
        );
    }

    let (upstream_url, launcher_token) = match state
        .chromium_launcher
        .vnc_ws_url(&lease.handle.launcher_session_id)
    {
        Ok(v) => v,
        Err(e) => {
            state
                .takeover
                .release_ws(&lease.handle.token_hash, lease.conn_id)
                .await;
            return scrubbed_error(&state, e);
        }
    };

    ws.protocols(["binary"]).on_upgrade(move |client_ws| {
        proxy_takeover_ws(state, lease, client_ws, upstream_url, launcher_token)
    })
}

async fn proxy_takeover_ws(
    state: AppState,
    mut lease: crate::takeover::TakeoverWsLease,
    client_ws: WebSocket,
    upstream_url: String,
    launcher_token: Option<String>,
) {
    let handle = lease.handle;
    let conn_id = lease.conn_id;
    let mut req = match upstream_url.as_str().into_client_request() {
        Ok(r) => r,
        Err(_) => {
            state.takeover.release_ws(&handle.token_hash, conn_id).await;
            return;
        }
    };
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        axum::http::HeaderValue::from_static("binary"),
    );
    if let Some(tok) = launcher_token {
        if let Ok(val) = axum::http::HeaderValue::from_str(&format!("Bearer {tok}")) {
            req.headers_mut()
                .insert(axum::http::header::AUTHORIZATION, val);
        }
    }

    let upstream = match tokio_tungstenite::connect_async(req).await {
        Ok((s, _)) => s,
        Err(e) => {
            tracing::warn!(session_id = %handle.session_id, "failed to connect launcher VNC WS: {e}");
            state.takeover.release_ws(&handle.token_hash, conn_id).await;
            return;
        }
    };

    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut up_tx, mut up_rx) = upstream.split();

    let takeover = Arc::clone(&state.takeover);
    let token_hash = handle.token_hash;
    let c2u = async move {
        while let Some(Ok(msg)) = client_rx.next().await {
            takeover.touch(&token_hash).await;
            let converted = match msg {
                AxumWsMsg::Binary(b) => TungMsg::Binary(b),
                AxumWsMsg::Text(t) => TungMsg::Text(t.as_str().into()),
                AxumWsMsg::Ping(p) => TungMsg::Ping(p),
                AxumWsMsg::Pong(p) => TungMsg::Pong(p),
                AxumWsMsg::Close(_) => {
                    let _ = up_tx.close().await;
                    break;
                }
            };
            if up_tx.send(converted).await.is_err() {
                break;
            }
        }
    };

    let u2c = async move {
        while let Some(Ok(msg)) = up_rx.next().await {
            let converted = match msg {
                TungMsg::Binary(b) => AxumWsMsg::Binary(b),
                TungMsg::Text(t) => AxumWsMsg::Text(t.as_str().into()),
                TungMsg::Ping(p) => AxumWsMsg::Ping(p),
                TungMsg::Pong(p) => AxumWsMsg::Pong(p),
                TungMsg::Close(_) => {
                    let _ = client_tx.close().await;
                    break;
                }
                TungMsg::Frame(_) => continue,
            };
            if client_tx.send(converted).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = c2u => {},
        _ = u2c => {},
        _ = &mut lease.cancel_rx => {},
    }

    state.takeover.release_ws(&handle.token_hash, conn_id).await;
}

async fn takeover_done_handler(
    State(state): State<AppState>,
    method: axum::http::Method,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(token): Path<String>,
) -> Response {
    let peer = peer.map(|Extension(ConnectInfo(a))| a);
    let claim = extract_claim_cookie(headers.get(header::COOKIE).and_then(|v| v.to_str().ok()));
    let is_admin = state.admin_token.is_some() && verify_admin_auth(&state, &headers).is_ok();
    if !is_admin && !verify_ws_origin(&state.config, &headers) {
        log_takeover_attempt(
            "done",
            &method,
            &headers,
            peer,
            None,
            "rejected:cross_origin",
        );
        return (
            StatusCode::FORBIDDEN,
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            Json(json!({ "error": "cross-origin takeover done request rejected" })),
        )
            .into_response();
    }
    let result = state
        .takeover
        .finish_by_token(&token, claim.as_deref(), is_admin)
        .await;
    log_takeover_attempt(
        "done",
        &method,
        &headers,
        peer,
        result.as_ref().ok().map(|h| h.session_id.as_str()),
        &takeover_result_code(&result.as_ref().map(|_| ()).map_err(|e| *e)),
    );
    match result {
        Ok(handle) => {
            state.finish_takeover_handle(&handle).await;
            (
                StatusCode::OK,
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::REFERRER_POLICY, "no-referrer"),
                ],
                Json(json!({ "ok": true })),
            )
                .into_response()
        }
        Err(e) => takeover_err_response(e),
    }
}

async fn session_launcher_id(state: &AppState, session_id: &str) -> Result<String> {
    let backend = {
        let sessions = state.sessions.read().await;
        let rec = sessions
            .get(session_id)
            .ok_or_else(|| BrowserError::SessionNotFound(session_id.to_string()))?;
        Arc::clone(&rec.backend)
    };
    let guard = backend.lock().await;
    guard
        .launcher_session_id()
        .map(str::to_string)
        .ok_or_else(|| {
            BrowserError::Unsupported(
                "downloads are only supported on active chromium sessions".to_string(),
            )
        })
}

fn scrubbed_error_no_store(state: &AppState, err: BrowserError) -> Response {
    let mut resp = scrubbed_error(state, err);
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

async fn admin_get_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, filename)): Path<(String, String)>,
) -> Response {
    // SECURITY: Admin-only (never accepts ordinary MCP client bearer tokens).
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error_no_store(&state, e);
    }
    if let Err(e) = validate_download_filename(&filename) {
        return (
            e.status_code(),
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let launcher_id = match session_launcher_id(&state, &id).await {
        Ok(l) => l,
        Err(e) => return scrubbed_error_no_store(&state, e),
    };
    match state
        .chromium_launcher
        .get_download(&launcher_id, &filename)
        .await
    {
        Ok(bytes) => {
            let disposition = format!("attachment; filename=\"{filename}\"");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::CONTENT_DISPOSITION, disposition),
                    (header::CACHE_CONTROL, "no-store".to_string()),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => (
            e.status_code(),
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": state.secrets.scrub_str(&e.to_string()) })),
        )
            .into_response(),
    }
}

async fn admin_delete_download_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, filename)): Path<(String, String)>,
) -> Response {
    // SECURITY: Admin-only (never accepts ordinary MCP client bearer tokens).
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error_no_store(&state, e);
    }
    if let Err(e) = validate_download_filename(&filename) {
        return (
            e.status_code(),
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    let launcher_id = match session_launcher_id(&state, &id).await {
        Ok(l) => l,
        Err(e) => return scrubbed_error_no_store(&state, e),
    };
    match state
        .chromium_launcher
        .delete_download(&launcher_id, &filename)
        .await
    {
        Ok(deleted) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "deleted": deleted })),
        )
            .into_response(),
        Err(e) => (
            e.status_code(),
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({ "error": state.secrets.scrub_str(&e.to_string()) })),
        )
            .into_response(),
    }
}

async fn list_secrets_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let client = match rest_client(&state, &headers, peer) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let secrets = visible_secrets(&state, &client);
    scrubbed_json(&state, StatusCode::OK, &json!({ "secrets": secrets }))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
enum AdminSecretReq {
    Put {
        handle: String,
        kind: SecretKind,
        value: String,
        allowed_origins: Vec<String>,
        #[serde(default)]
        ttl_secs: Option<i64>,
        #[serde(default)]
        ephemeral: bool,
        #[serde(default)]
        profile: Option<String>,
    },
    Delete {
        handle: String,
    },
}

/// Secret metadata visible to `client`: filtered in enforce mode, full list
/// (with a violation log) in log mode.
fn visible_secrets(
    state: &AppState,
    client: &McpClientIdentity,
) -> Vec<crate::secrets::SecretMetadata> {
    let all = state.secrets.list_metadata();
    match state.mcp_auth.mode() {
        McpAuthMode::Enforce => all
            .into_iter()
            .filter(|m| client.allows_secret(m))
            .collect(),
        McpAuthMode::Log => {
            let disallowed = all.iter().filter(|m| !client.allows_secret(m)).count();
            if disallowed > 0 {
                tracing::warn!(
                    client = %client.name,
                    profile = "<secret_list>",
                    disallowed_count = disallowed,
                    mode = "log",
                    "mcp authz violation: secret_list exposed secrets outside allowlist (allowed in log mode)"
                );
            }
            all
        }
        McpAuthMode::Off => all,
    }
}

/// Identity for the REST API: the admin token is an unrestricted identity;
/// otherwise the same per-client bearer auth (and mode) as `/mcp`.
fn rest_client(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<McpClientIdentity> {
    if state.admin_token.is_some() && verify_admin_auth(state, headers).is_ok() {
        return Ok(McpClientIdentity::admin());
    }
    state
        .mcp_auth
        .authenticate_from(headers, peer.map(|Extension(ConnectInfo(a))| a))
}

fn verify_admin_auth(state: &AppState, headers: &HeaderMap) -> Result<()> {
    let Some(ref expected) = state.admin_token else {
        return Err(BrowserError::Unauthorized(
            "admin endpoint disabled (no admin_token configured)".to_string(),
        ));
    };
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| BrowserError::Unauthorized("missing Authorization header".to_string()))?;

    let token = auth
        .strip_prefix("Bearer ")
        .ok_or_else(|| BrowserError::Unauthorized("expected Bearer token".to_string()))?;

    if !constant_time_eq(token.as_bytes(), expected.as_bytes()) {
        return Err(BrowserError::Unauthorized(
            "invalid admin token".to_string(),
        ));
    }
    Ok(())
}

async fn admin_secrets_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminSecretReq>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error(&state, e);
    }

    match req {
        AdminSecretReq::Put {
            handle,
            kind,
            value,
            allowed_origins,
            ttl_secs,
            ephemeral,
            profile,
        } => {
            let expires_at = ttl_secs.map(|s| Utc::now() + Duration::seconds(s));
            match state.secrets.put_secret_for_profile(
                handle,
                kind,
                value,
                allowed_origins,
                expires_at,
                ephemeral,
                profile,
            ) {
                Ok(meta) => scrubbed_json(&state, StatusCode::OK, &json!({ "secret": meta })),
                Err(e) => scrubbed_error(&state, e),
            }
        }
        AdminSecretReq::Delete { handle } => match state.secrets.delete_secret(&handle) {
            Ok(deleted) => scrubbed_json(&state, StatusCode::OK, &json!({ "deleted": deleted })),
            Err(e) => scrubbed_error(&state, e),
        },
    }
}

/// Passkey metadata visible to `client`: filtered by `allowed_profiles` in enforce mode.
fn visible_passkeys(state: &AppState, client: &McpClientIdentity) -> Vec<PasskeyMetadata> {
    let all = state.secrets.list_passkeys();
    match state.mcp_auth.mode() {
        McpAuthMode::Enforce => all
            .into_iter()
            .filter(|m| {
                if client.allows_all() {
                    return true;
                }
                m.profile
                    .as_deref()
                    .map(|p| client.allows_profile(p))
                    .unwrap_or(false)
            })
            .collect(),
        McpAuthMode::Log | McpAuthMode::Off => all,
    }
}

fn deserialize_zeroizing_string<'de, D>(
    deserializer: D,
) -> std::result::Result<zeroize::Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    Ok(zeroize::Zeroizing::new(s))
}

fn no_store_response(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
enum AdminPasskeyReq {
    Put {
        rp_id: String,
        credential_id: String,
        #[serde(deserialize_with = "deserialize_zeroizing_string")]
        private_key_pkcs8: zeroize::Zeroizing<String>,
        #[serde(default)]
        user_handle: Option<String>,
        #[serde(default)]
        user_name: Option<String>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        sign_count: u32,
        #[serde(default)]
        backup_eligibility: Option<bool>,
        #[serde(default)]
        backup_state: Option<bool>,
        #[serde(default)]
        profile: Option<String>,
    },
    #[serde(rename = "set_profile")]
    SetProfile {
        id: String,
        #[serde(default)]
        profile: Option<String>,
    },
    Delete {
        id: String,
    },
}

#[derive(Deserialize)]
struct UpdatePasskeyReq {
    #[serde(default)]
    profile: Option<String>,
}

async fn admin_list_passkeys_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let passkeys = state.secrets.list_passkeys();
    no_store_response(scrubbed_json(
        &state,
        StatusCode::OK,
        &json!({ "passkeys": passkeys }),
    ))
}

async fn admin_passkeys_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminPasskeyReq>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let resp = match req {
        AdminPasskeyReq::Put {
            rp_id,
            credential_id,
            private_key_pkcs8,
            user_handle,
            user_name,
            label,
            sign_count,
            backup_eligibility,
            backup_state,
            profile,
        } => {
            let input = NewPasskey {
                rp_id,
                credential_id,
                private_key_pkcs8,
                user_handle,
                user_name,
                label,
                sign_count,
                backup_eligibility,
                backup_state,
                profile,
            };
            match state.secrets.put_passkey(input) {
                Ok(meta) => scrubbed_json(&state, StatusCode::OK, &json!({ "passkey": meta })),
                Err(e) => scrubbed_error(&state, e),
            }
        }
        AdminPasskeyReq::SetProfile { id, profile } => {
            match state.secrets.set_passkey_profile(&id, profile) {
                Ok(Some(meta)) => {
                    scrubbed_json(&state, StatusCode::OK, &json!({ "passkey": meta }))
                }
                Ok(None) => scrubbed_json(
                    &state,
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("passkey '{id}' not found") }),
                ),
                Err(e) => scrubbed_error(&state, e),
            }
        }
        AdminPasskeyReq::Delete { id } => match state.secrets.delete_passkey(&id) {
            Ok(deleted) => scrubbed_json(&state, StatusCode::OK, &json!({ "deleted": deleted })),
            Err(e) => scrubbed_error(&state, e),
        },
    };
    no_store_response(resp)
}

async fn admin_update_passkey_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdatePasskeyReq>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let resp = match state.secrets.set_passkey_profile(&id, req.profile) {
        Ok(Some(meta)) => scrubbed_json(&state, StatusCode::OK, &json!({ "passkey": meta })),
        Ok(None) => scrubbed_json(
            &state,
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("passkey '{id}' not found") }),
        ),
        Err(e) => scrubbed_error(&state, e),
    };
    no_store_response(resp)
}

async fn admin_delete_passkey_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let resp = match state.secrets.delete_passkey(&id) {
        Ok(deleted) => scrubbed_json(&state, StatusCode::OK, &json!({ "deleted": deleted })),
        Err(e) => scrubbed_error(&state, e),
    };
    no_store_response(resp)
}

#[derive(Deserialize)]
struct AdminCookiesReq {
    origin: String,
    /// Accepts either a raw string (`Cookie:` header, Netscape `cookies.txt`, or JSON string)
    /// OR a direct JSON array of cookie objects.
    cookies: Value,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    user_agent: Option<String>,
    #[serde(default)]
    handoff_id: Option<String>,
}

async fn admin_cookies_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AdminCookiesReq>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error(&state, e);
    }

    let raw_cookies = match req.cookies {
        Value::String(s) => s,
        Value::Array(_) => req.cookies.to_string(),
        _ => {
            return scrubbed_error(
                &state,
                BrowserError::InvalidAction {
                    ref_id: "cookies".to_string(),
                    reason: "cookies must be a string or JSON array".to_string(),
                },
            );
        }
    };

    let canonical_origin = match canonical_origin_str(&req.origin) {
        Ok(o) => o,
        Err(e) => return scrubbed_error(&state, e),
    };

    let parsed = match parse_cookies_input(&raw_cookies, &canonical_origin) {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };
    let imported_count = parsed.len();

    // If handoff_id is given, inherit its session_id/profile if caller didn't override them
    let mut target_session_id = req.session_id.filter(|s| !s.trim().is_empty());
    let explicit_session_id = target_session_id.is_some();
    let mut target_profile = req.profile.filter(|s| !s.trim().is_empty());
    if let Some(ref hid) = req.handoff_id {
        if let Some(rec) = state.handoffs.read().await.get(hid).cloned() {
            if target_session_id.is_none() {
                target_session_id = Some(rec.session_id);
            }
            if target_profile.is_none() {
                target_profile = rec.profile;
            }
        }
    }

    let ua = req
        .user_agent
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // 1. Inject into live session if specified (gracefully skip if inherited from a persisted
    //    handoff whose in-memory session expired across a restart, provided a profile is set).
    if let Some(ref sid) = target_session_id {
        match state.get_session(sid).await {
            Ok(sess) => {
                let mut guard = sess.lock().await;
                if let Err(e) = guard.import_cookies(parsed.clone(), ua.clone()).await {
                    return scrubbed_error(&state, e);
                }
            }
            Err(BrowserError::SessionNotFound(_))
                if !explicit_session_id && target_profile.is_some() =>
            {
                tracing::info!(
                    session_id = %sid,
                    "persisted handoff session no longer in memory after restart; persisting to profile only"
                );
            }
            Err(e) => return scrubbed_error(&state, e),
        }
    }

    // 2. Persist into encrypted named profile if specified
    if let Some(ref prof_name) = target_profile {
        let Some(ref pass) = state.profile_passphrase else {
            return scrubbed_error(
                &state,
                BrowserError::Config(
                    "named encrypted profiles require vault_passphrase (or BROWSERD_VAULT_PASSPHRASE)"
                        .to_string(),
                ),
            );
        };
        let jar = match SessionJar::load_profile(&state.config.server.data_dir, prof_name, pass) {
            Ok(j) => j,
            Err(e) => return scrubbed_error(&state, e),
        };
        jar.import_cookies(parsed);
        if ua.is_some() {
            jar.set_user_agent(ua);
        }
        if let Err(e) = jar.save_profile(&state.config.server.data_dir, prof_name, pass) {
            return scrubbed_error(&state, e);
        }
    }

    // 3. Mark pending handoff as completed if specified
    if let Some(ref hid) = req.handoff_id {
        let mut guard = state.handoffs.write().await;
        if let Some(rec) = guard.get_mut(hid) {
            rec.status = "completed".to_string();
            rec.imported_count = Some(imported_count);
            rec.updated_at = Utc::now();
        }
        state.persist_handoffs(&guard);
    }

    // SECURITY: Never echo cookie values back!
    let mut resp = json!({
        "ok": true,
        "imported_count": imported_count,
    });
    if let Some(p) = target_profile {
        resp["profile"] = Value::String(p);
    }
    if let Some(s) = target_session_id {
        resp["session_id"] = Value::String(s);
    }
    if let Some(h) = req.handoff_id {
        resp["handoff_id"] = Value::String(h);
    }
    scrubbed_json(&state, StatusCode::OK, &resp)
}

async fn admin_handoffs_list_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error(&state, e);
    }
    let guard = state.handoffs.read().await;
    let mut items: Vec<HandoffRecord> = guard.values().cloned().collect();
    items.sort_by_key(|h| std::cmp::Reverse(h.created_at));
    scrubbed_json(&state, StatusCode::OK, &json!({ "handoffs": items }))
}

async fn admin_handoffs_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return scrubbed_error(&state, e);
    }
    let deleted = {
        let mut guard = state.handoffs.write().await;
        let removed = guard.remove(&id).is_some();
        if removed {
            state.persist_handoffs(&guard);
        }
        removed
    };
    scrubbed_json(&state, StatusCode::OK, &json!({ "deleted": deleted }))
}

async fn admin_profiles_list_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let profiles = list_profiles(&state.config.server.data_dir);
    no_store_response(scrubbed_json(
        &state,
        StatusCode::OK,
        &json!({ "profiles": profiles }),
    ))
}

async fn admin_profiles_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    if let Err(e) = validate_profile_name(&name) {
        return no_store_response(scrubbed_error(&state, e));
    }
    if state.has_active_session_for_profile(&name).await {
        return no_store_response(scrubbed_error(
            &state,
            BrowserError::Conflict(format!(
                "profile '{name}' is currently in use by an active session"
            )),
        ));
    }
    let resp = match delete_profile(&state.config.server.data_dir, &name) {
        Ok(deleted) => scrubbed_json(
            &state,
            StatusCode::OK,
            &json!({ "deleted": deleted, "profile": name }),
        ),
        Err(e) => scrubbed_error(&state, e),
    };
    no_store_response(resp)
}

async fn admin_sessions_list_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let sessions = state.list_admin_sessions().await;
    no_store_response(scrubbed_json(
        &state,
        StatusCode::OK,
        &json!({ "sessions": sessions }),
    ))
}

#[derive(Deserialize, Default)]
struct AdminCreateSessionReq {
    #[serde(default)]
    engine: Option<EngineMode>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

async fn admin_sessions_create_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Option<Json<AdminCreateSessionReq>>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let req = req.map(|Json(r)| r).unwrap_or_default();
    let profile = req
        .profile
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let target_url = req
        .url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(ref u) = target_url {
        let parsed = match url::Url::parse(u) {
            Ok(p) => p,
            Err(e) => {
                return no_store_response(scrubbed_error(
                    &state,
                    BrowserError::InvalidUrl(format!("invalid url '{u}': {e}")),
                ));
            }
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return no_store_response(scrubbed_error(
                &state,
                BrowserError::InvalidUrl(format!(
                    "unsupported url scheme '{}': only http and https are allowed",
                    parsed.scheme()
                )),
            ));
        }
    }

    let session_id = match state
        .create_session_with_grant(
            profile.clone(),
            req.engine,
            None,
            SessionEnginePolicy::unrestricted(),
            None,
        )
        .await
    {
        Ok(id) => id,
        Err(e) => return no_store_response(scrubbed_error(&state, e)),
    };

    let (engine, url, title) = {
        let sess = match state.get_session(&session_id).await {
            Ok(s) => s,
            Err(e) => return no_store_response(scrubbed_error(&state, e)),
        };
        let mut guard = sess.lock().await;
        if let Some(ref u) = target_url {
            if let Err(e) = guard.navigate(u).await {
                drop(guard);
                let _ = state.close_session(&session_id).await;
                return no_store_response(scrubbed_error(&state, e));
            }
        }
        (
            guard.engine_name().to_string(),
            guard.current_url().map(|u| u.to_string()),
            guard.current_title(),
        )
    };

    let created_at = state
        .sessions
        .read()
        .await
        .get(&session_id)
        .map(|r| r.created_at)
        .unwrap_or_else(Utc::now);

    let mut body = json!({
        "session_id": session_id,
        "engine": engine,
        "created_at": created_at,
        "takeover_active": false,
    });
    if let Some(p) = profile {
        body["profile"] = Value::String(p);
    }
    if let Some(u) = url {
        body["url"] = Value::String(u);
    }
    if let Some(t) = title {
        body["title"] = Value::String(t);
    }
    no_store_response(scrubbed_json(&state, StatusCode::CREATED, &body))
}

async fn admin_sessions_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = verify_admin_auth(&state, &headers) {
        return no_store_response(scrubbed_error(&state, e));
    }
    let resp = match state.close_session(&id).await {
        Ok(()) => scrubbed_json(
            &state,
            StatusCode::OK,
            &json!({ "deleted": true, "session_id": id }),
        ),
        Err(e) => scrubbed_error(&state, e),
    };
    no_store_response(resp)
}

fn handoffs_file_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("handoffs.json")
}

fn load_handoffs_from_disk(data_dir: &std::path::Path) -> HashMap<String, HandoffRecord> {
    let path = handoffs_file_path(data_dir);
    if !path.exists() {
        return HashMap::new();
    }
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("failed to read {}: {e}", path.display());
            return HashMap::new();
        }
    };
    match serde_json::from_str::<Vec<HandoffRecord>>(&raw) {
        Ok(list) => list.into_iter().map(|r| (r.id.clone(), r)).collect(),
        Err(e) => {
            tracing::warn!("failed to parse {}: {e}", path.display());
            HashMap::new()
        }
    }
}

/// Atomically persist handoff metadata (NEVER cookie values) to `<data_dir>/handoffs.json`.
fn save_handoffs_to_disk(
    data_dir: &std::path::Path,
    map: &HashMap<String, HandoffRecord>,
) -> Result<()> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| BrowserError::Internal(format!("create data_dir failed: {e}")))?;

    let mut list: Vec<&HandoffRecord> = map.values().collect();
    list.sort_by_key(|h| std::cmp::Reverse(h.created_at));
    let encoded = serde_json::to_vec_pretty(&list)
        .map_err(|e| BrowserError::Internal(format!("serialize handoffs failed: {e}")))?;

    let path = handoffs_file_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, encoded)
        .map_err(|e| BrowserError::Internal(format!("write handoffs temp file failed: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }

    std::fs::rename(&tmp, &path)
        .map_err(|e| BrowserError::Internal(format!("atomic rename handoffs.json failed: {e}")))?;
    Ok(())
}

// ============================================================================
// MCP JSON-RPC 2.0 Server (HTTP `/mcp` + `--mcp-stdio`)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

async fn mcp_get_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(e) = state.mcp_auth.authenticate(&headers) {
        return scrubbed_error(&state, e);
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(axum::http::header::ALLOW, "POST, DELETE")],
    )
        .into_response()
}

async fn mcp_delete_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(e) = state.mcp_auth.authenticate(&headers) {
        return scrubbed_error(&state, e);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn mcp_http_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(payload): Json<Value>,
) -> Response {
    let client = match state
        .mcp_auth
        .authenticate_from(&headers, peer.map(|Extension(ConnectInfo(a))| a))
    {
        Ok(c) => c,
        Err(e) => return scrubbed_error(&state, e),
    };

    match payload {
        Value::Array(items) => {
            if items.is_empty() {
                return scrubbed_json(
                    &state,
                    StatusCode::BAD_REQUEST,
                    &JsonRpcResponse {
                        jsonrpc: "2.0",
                        id: Value::Null,
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32600,
                            message: "empty JSON-RPC batch".to_string(),
                        }),
                    },
                );
            }
            let mut responses = Vec::new();
            let mut any_forbidden = false;
            for item in items {
                match serde_json::from_value::<JsonRpcRequest>(item) {
                    Ok(req) => {
                        tracing::info!(method = %req.method, client = %client.name, "mcp request");
                        if let Some(resp) = handle_mcp_request_for_client_with_headers(
                            &state,
                            &client,
                            Some(&headers),
                            req,
                        )
                        .await
                        {
                            if resp
                                .error
                                .as_ref()
                                .map(|e| e.code == -32003)
                                .unwrap_or(false)
                            {
                                any_forbidden = true;
                            }
                            responses.push(resp);
                        }
                    }
                    Err(e) => {
                        responses.push(JsonRpcResponse {
                            jsonrpc: "2.0",
                            id: Value::Null,
                            result: None,
                            error: Some(JsonRpcError {
                                code: -32600,
                                message: format!("invalid request: {e}"),
                            }),
                        });
                    }
                }
            }
            if responses.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else if any_forbidden && responses.len() == 1 {
                scrubbed_json(&state, StatusCode::FORBIDDEN, &responses)
            } else {
                scrubbed_json(&state, StatusCode::OK, &responses)
            }
        }
        other => match serde_json::from_value::<JsonRpcRequest>(other) {
            Ok(req) => {
                tracing::info!(method = %req.method, client = %client.name, "mcp request");
                match handle_mcp_request_for_client_with_headers(
                    &state,
                    &client,
                    Some(&headers),
                    req,
                )
                .await
                {
                    Some(resp) => {
                        let status = if resp
                            .error
                            .as_ref()
                            .map(|e| e.code == -32003)
                            .unwrap_or(false)
                        {
                            StatusCode::FORBIDDEN
                        } else {
                            StatusCode::OK
                        };
                        scrubbed_json(&state, status, &resp)
                    }
                    None => StatusCode::ACCEPTED.into_response(),
                }
            }
            Err(e) => scrubbed_json(
                &state,
                StatusCode::BAD_REQUEST,
                &JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32600,
                        message: format!("invalid request: {e}"),
                    }),
                },
            ),
        },
    }
}

pub async fn run_mcp_stdio(state: AppState) -> anyhow::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) => handle_mcp_request(&state, req).await,
            Err(e) => Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32700,
                    message: format!("parse error: {e}"),
                }),
            }),
        };

        if let Some(r) = resp {
            let mut val = serde_json::to_value(&r)?;
            state.secrets.scrub_json(&mut val);
            let encoded = serde_json::to_string(&val)?;
            stdout.write_all(encoded.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }

    Ok(())
}

pub async fn handle_mcp_request(state: &AppState, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
    let client = McpClientIdentity::unrestricted();
    handle_mcp_request_for_client(state, &client, req).await
}

pub async fn handle_mcp_request_for_client(
    state: &AppState,
    client: &McpClientIdentity,
    req: JsonRpcRequest,
) -> Option<JsonRpcResponse> {
    handle_mcp_request_for_client_with_headers(state, client, None, req).await
}

pub async fn handle_mcp_request_for_client_with_headers(
    state: &AppState,
    client: &McpClientIdentity,
    req_headers: Option<&HeaderMap>,
    req: JsonRpcRequest,
) -> Option<JsonRpcResponse> {
    // All JSON-RPC notifications have no id and MUST NOT receive a response body
    req.id.as_ref()?;
    let id = req.id.clone().unwrap_or(Value::Null);

    if req.jsonrpc != "2.0" {
        return Some(JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32600,
                message: "invalid jsonrpc version; expected '2.0'".to_string(),
            }),
        });
    }

    let outcome: std::result::Result<Value, JsonRpcError> = match req.method.as_str() {
        "initialize" => {
            let negotiated = req
                .params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .filter(|v| matches!(*v, "2025-06-18" | "2025-03-26" | "2024-11-05"))
                .unwrap_or("2025-03-26");
            Ok(json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "browserd",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => handle_mcp_tool_call(state, client, req_headers, &req.params).await,
        other => Err(JsonRpcError {
            code: -32601,
            message: format!("method not found: {other}"),
        }),
    };

    // Only a screenshot result may carry image data exempt from scrubbing.
    let is_screenshot = req.method == "tools/call"
        && req.params.get("name").and_then(Value::as_str) == Some("screenshot");
    match outcome {
        Ok(mut val) => {
            if is_screenshot {
                scrub_preserving_images(state, &mut val);
            } else {
                state.secrets.scrub_json(&mut val);
            }
            Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(val),
                error: None,
            })
        }
        Err(mut err) => {
            err.message = state.secrets.scrub_str(&err.message);
            Some(JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(err),
            })
        }
    }
}

async fn handle_mcp_tool_call(
    state: &AppState,
    client: &McpClientIdentity,
    req_headers: Option<&HeaderMap>,
    params: &Value,
) -> std::result::Result<Value, JsonRpcError> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing tool 'name'".to_string(),
        })?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if !matches!(
        name,
        "session_create"
            | "session_close"
            | "navigate"
            | "snapshot"
            | "click"
            | "fill"
            | "fill_secret"
            | "submit"
            | "screenshot"
            | "click_at"
            | "secret_list"
            | "list_passkeys"
            | "request_cookie_handoff"
            | "handoff_status"
            | "request_human_takeover"
            | "list_downloads"
    ) {
        return Err(JsonRpcError {
            code: -32602,
            message: format!("unknown tool: {name}"),
        });
    }

    match dispatch_mcp_tool(state, client, req_headers, name, &args).await {
        Ok(mut val) => {
            // A screenshot goes out as an MCP image block; the text / structured part
            // carries only its metadata.
            let image = match val.as_object_mut() {
                Some(o) if name == "screenshot" => o.remove("data_base64"),
                _ => None,
            };
            state.secrets.scrub_json(&mut val);
            let text = serde_json::to_string_pretty(&val).unwrap_or_default();
            let mut content = Vec::new();
            if let Some(data) = image {
                content.push(json!({
                    "type": "image",
                    "data": data,
                    "mimeType": val.get("mime_type").cloned().unwrap_or(Value::Null),
                }));
            }
            content.push(json!({ "type": "text", "text": text }));
            Ok(json!({
                "content": content,
                "structuredContent": val,
                "isError": false
            }))
        }
        Err(BrowserError::Forbidden(msg)) => Err(JsonRpcError {
            code: -32003,
            message: format!("forbidden: {msg}"),
        }),
        Err(e) => {
            let msg = state.secrets.scrub_str(&e.to_string());
            Ok(json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true
            }))
        }
    }
}

async fn dispatch_mcp_tool(
    state: &AppState,
    client: &McpClientIdentity,
    req_headers: Option<&HeaderMap>,
    name: &str,
    args: &Value,
) -> Result<Value> {
    match name {
        "session_create" => {
            let profile = args
                .get("profile")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let grant = args
                .get("grant")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            state.mcp_auth.enforce_or_log(
                client,
                profile.as_deref(),
                "session_create",
                client.check_profile(profile.as_deref()),
            )?;
            let session_grant = state
                .grant_validator
                .authorize_session_create(client, profile.as_deref(), grant.as_deref())
                .await?;
            let grant_expires_at = session_grant.as_ref().map(|g| g.expires_at.to_rfc3339());
            let engine: Option<EngineMode> = args
                .get("engine")
                .and_then(|v| serde_json::from_value(v.clone()).ok());
            let (resolved_engine, engine_policy) = state.resolve_session_engine_for_client(
                client,
                profile.as_deref(),
                engine,
                "session_create_engine",
            )?;
            let owner = if state.mcp_auth.mode() == McpAuthMode::Off {
                None
            } else {
                Some(client.name.clone())
            };
            let sid = state
                .create_session_with_grant(
                    profile,
                    resolved_engine,
                    owner,
                    engine_policy,
                    session_grant,
                )
                .await?;
            let mut body = json!({ "session_id": sid });
            if let Some(exp) = grant_expires_at {
                body["grant_expires_at"] = Value::String(exp);
            }
            Ok(body)
        }
        "session_close" => {
            let sid = req_str(args, "session_id")?;
            state.close_session_for_client(sid, client).await?;
            Ok(json!({ "ok": true }))
        }
        "navigate" => {
            let sid = req_str(args, "session_id")?;
            let url = req_str(args, "url")?;
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            let mut guard = sess.lock().await;
            let snap = guard.navigate(url).await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "snapshot" => {
            let sid = req_str(args, "session_id")?;
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            let mut guard = sess.lock().await;
            let snap = guard.snapshot().await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "click" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = req_str(args, "ref")?;
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            let mut guard = sess.lock().await;
            let snap = guard.click(ref_id).await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "fill" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = req_str(args, "ref")?;
            let value = req_str(args, "value")?;
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            let mut guard = sess.lock().await;
            guard.fill(ref_id, value).await?;
            Ok(json!({ "ok": true }))
        }
        "fill_secret" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = req_str(args, "ref")?;
            let secret_handle = req_str(args, "secret_handle")?;
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            if let Some(meta) = state.secrets.get_metadata(secret_handle) {
                state.mcp_auth.enforce_or_log(
                    client,
                    meta.profile.as_deref(),
                    "fill_secret",
                    client.check_secret(&meta),
                )?;
            }
            let mut guard = sess.lock().await;
            guard
                .fill_secret(ref_id, secret_handle, &state.secrets)
                .await?;
            Ok(json!({ "ok": true }))
        }
        "submit" => {
            let sid = req_str(args, "session_id")?;
            let ref_id = args.get("ref").and_then(|v| v.as_str());
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            let mut guard = sess.lock().await;
            let snap = guard.submit(ref_id).await?;
            Ok(serde_json::to_value(snap).unwrap())
        }
        "screenshot" => {
            let sid = req_str(args, "session_id")?;
            let mut opts_args = args.clone();
            if let Some(o) = opts_args.as_object_mut() {
                o.remove("session_id");
            }
            let opts: ScreenshotOptions = serde_json::from_value(opts_args).map_err(|_| {
                BrowserError::InvalidArgument(
                    "screenshot options: format must be \"jpeg\" or \"png\", quality an integer, full_page a boolean".to_string(),
                )
            })?;
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            let mut guard = sess.lock().await;
            let shot = guard.screenshot(opts).await?;
            Ok(screenshot_json(&shot))
        }
        "click_at" => {
            let sid = req_str(args, "session_id")?;
            let coord = |key: &str| {
                args.get(key).and_then(Value::as_f64).ok_or_else(|| {
                    BrowserError::InvalidArgument(format!(
                        "missing required number argument '{key}'"
                    ))
                })
            };
            let (x, y) = (coord("x")?, coord("y")?);
            let sess = state.get_session_for_client(sid, client).await?;
            state.takeover.ensure_not_active(sid).await?;
            let mut guard = sess.lock().await;
            let res = guard.click_at(x, y).await?;
            Ok(serde_json::to_value(res).unwrap())
        }
        "secret_list" => {
            let list = visible_secrets(state, client);
            Ok(json!({ "secrets": list }))
        }
        "list_passkeys" => {
            let list = visible_passkeys(state, client);
            Ok(json!({ "passkeys": list }))
        }
        "request_cookie_handoff" => {
            let sid = req_str(args, "session_id")?;
            let reason = req_str(args, "reason")?;
            let sess = state.get_session_for_client(sid, client).await?;
            let guard = sess.lock().await;
            let url = guard
                .current_url()
                .map(|u| u.to_string())
                .ok_or(BrowserError::NoActivePage)?;
            let origin = guard.current_origin().ok_or(BrowserError::NoActivePage)?;
            let profile = guard.profile_name().map(str::to_string);
            drop(guard);

            state.mcp_auth.enforce_or_log(
                client,
                profile.as_deref(),
                "request_cookie_handoff",
                client.check_profile(profile.as_deref()),
            )?;

            let owner_client = if state.mcp_auth.mode() == McpAuthMode::Off {
                None
            } else {
                Some(client.name.clone())
            };
            let now = Utc::now();
            let id = Uuid::new_v4().to_string();
            let record = HandoffRecord {
                id: id.clone(),
                session_id: sid.to_string(),
                profile: profile.clone(),
                owner_client,
                url: url.clone(),
                origin: origin.clone(),
                reason: reason.to_string(),
                status: "pending".to_string(),
                imported_count: None,
                created_at: now,
                updated_at: now,
            };
            {
                let mut guard = state.handoffs.write().await;
                guard.insert(id.clone(), record);
                state.persist_handoffs(&guard);
            }

            Ok(json!({
                "handoff_id": id,
                "ui_url": "/ui#handoff",
                "origin": origin,
                "url": url,
                "profile": profile,
                "message": "Human verification required. Ask the user to open /ui#handoff, complete verification in their own browser, and paste their cookies."
            }))
        }
        "handoff_status" => {
            let hid = req_str(args, "handoff_id")?;
            let guard = state.handoffs.read().await;
            let rec = guard
                .get(hid)
                .ok_or_else(|| BrowserError::ElementNotFound(format!("handoff '{hid}'")))?;
            state.mcp_auth.enforce_or_log(
                client,
                rec.profile.as_deref(),
                "handoff_status",
                client
                    .check_owner(rec.owner_client.as_deref())
                    .and_then(|_| client.check_profile(rec.profile.as_deref())),
            )?;
            Ok(json!({
                "id": rec.id,
                "status": rec.status,
                "origin": rec.origin,
                "imported_count": rec.imported_count,
                "updated_at": rec.updated_at,
            }))
        }
        "request_human_takeover" => {
            let sid = req_str(args, "session_id")?;
            let reason = args.get("reason").and_then(|v| v.as_str());
            let _ = state.get_session_for_client(sid, client).await?;
            state.start_human_takeover(sid, reason, req_headers).await
        }
        "list_downloads" => {
            let sid = req_str(args, "session_id")?;
            let sess = state.get_session_for_client(sid, client).await?;
            let launcher_id = {
                let guard = sess.lock().await;
                guard.launcher_session_id().map(str::to_string)
            };
            let Some(launcher_id) = launcher_id else {
                return Err(BrowserError::Unsupported(
                    "downloads are only supported on active chromium sessions".to_string(),
                ));
            };
            let downloads = state.chromium_launcher.list_downloads(&launcher_id).await?;
            Ok(json!({
                "session_id": sid,
                "downloads": downloads,
            }))
        }
        _ => unreachable!(),
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| BrowserError::InvalidAction {
            ref_id: key.to_string(),
            reason: format!("missing required string argument '{key}'"),
        })
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "session_create",
            "description": "Create a new isolated browserd session with its own cookie jar (and optional encrypted persistent profile).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "profile": {
                        "type": "string",
                        "description": "Optional named encrypted profile (persisted to <data_dir>/profiles/<name>.enc)"
                    },
                    "engine": {
                        "type": "string",
                        "enum": ["auto", "http", "lightpanda", "chromium"],
                        "description": "Browser engine tier: 'auto' (default: fast Tier-0 HTTP/DOM, auto-escalates to Lightpanda on SPA shells), 'http' (Tier-0 native HTTP+DOM only, fastest for static HTML/forms), 'lightpanda' (Tier-1 Zig+V8 CDP for JS-heavy SPAs), or 'chromium' (opt-in Tier-2 on-demand headed Chromium via Xvfb sidecar for anti-bot resilience)."
                    },
                    "grant": {
                        "type": "string",
                        "description": "Optional secret-broker sbt_ grant token authorizing access to the requested profile (required when secret_broker.mode = 'required')."
                    }
                },
                "required": []
            }
        },
        {
            "name": "session_close",
            "description": "Close an existing browserd session and clear its state.",
            "inputSchema": {
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }
        },
        {
            "name": "navigate",
            "description": "Navigate to a URL and return the compact semantic DOM snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "url": { "type": "string" }
                },
                "required": ["session_id", "url"]
            }
        },
        {
            "name": "snapshot",
            "description": "Return the current page's compact semantic DOM snapshot (never exposes password or secret values).",
            "inputSchema": {
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }
        },
        {
            "name": "click",
            "description": "Click an interactive element by ref (follows links or submits form buttons). For a [combobox] (e.g. an Angular Material mat-select), click it to open it, take a snapshot, then click the wanted [option].",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" }
                },
                "required": ["session_id", "ref"]
            }
        },
        {
            "name": "fill",
            "description": "Fill a non-secret input/textarea/select field by ref.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" },
                    "value": { "type": "string" }
                },
                "required": ["session_id", "ref", "value"]
            }
        },
        {
            "name": "fill_secret",
            "description": "Inject an origin-bound password or live TOTP code by handle directly into an input without exposing the value to the LLM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" },
                    "secret_handle": { "type": "string" }
                },
                "required": ["session_id", "ref", "secret_handle"]
            }
        },
        {
            "name": "submit",
            "description": "Submit the form associated with ref (or the first form on the page if ref is omitted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "ref": { "type": "string" }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "screenshot",
            "description": "Chromium engine only. Capture the page (e.g. a CAPTCHA to show the user) as an image. Password fields, every fill_secret field and on-page copies of filled secrets are masked out before capture; the screenshot is refused if masking fails or the page changes masked content during the capture. Codes split across per-digit boxes may not be recognised: avoid screenshots right after a TOTP fill into a custom code widget. Returns the image plus mime_type, byte_len, url, image_scale (image px per CSS px) and the viewport (CSS pixels) that click_at coordinates refer to. Max 2 MiB: use jpeg with a lower quality if a capture is too large.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "format": { "type": "string", "enum": ["jpeg", "png"], "description": "Default jpeg" },
                    "quality": { "type": "integer", "minimum": 1, "maximum": 100, "description": "JPEG quality (default 80)" },
                    "full_page": { "type": "boolean", "description": "Capture the whole scrollable page instead of the viewport (default false)" }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "click_at",
            "description": "Chromium engine only. Left-click at viewport CSS pixel coordinates (x, y) from the latest screenshot, e.g. a CAPTCHA image tile or checkbox widget. Refused with a request to take a new screenshot if the session was respawned or the page's URL, viewport size or scroll position changed since the last screenshot. Clicks that would submit a filled secret to an unapproved origin are refused.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "x": { "type": "number", "minimum": 0, "maximum": 16384 },
                    "y": { "type": "number", "minimum": 0, "maximum": 16384 }
                },
                "required": ["session_id", "x", "y"]
            }
        },
        {
            "name": "secret_list",
            "description": "List available secret handles, kinds, allowed_origins, and expiries (never returns plaintext values).",
            "inputSchema": { "type": "object", "properties": {}, "required": [] }
        },
        {
            "name": "list_passkeys",
            "description": "List configured WebAuthn passkey metadata (id, rp_id, user_name, label, sign_count, backup_eligibility, backup_state, created_at, last_used_at, profile). Passkeys are strictly isolated by (profile, rp_id): only passkeys matching the active session's profile are injected; unscoped passkeys (no profile) are never injected. Never returns private keys or raw credential IDs.",
            "inputSchema": { "type": "object", "properties": {}, "required": [] }
        },
        {
            "name": "request_cookie_handoff",
            "description": "Pause for human verification (e.g. CAPTCHA/Turnstile) by recording a pending cookie handoff request in /ui#handoff for the user.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "reason": { "type": "string", "description": "Short explanation of why human verification is needed" }
                },
                "required": ["session_id", "reason"]
            }
        },
        {
            "name": "handoff_status",
            "description": "Check whether a pending cookie handoff has been completed by the user (never returns cookie values).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handoff_id": { "type": "string" }
                },
                "required": ["handoff_id"]
            }
        },
        {
            "name": "request_human_takeover",
            "description": "Chromium engine only. Start an on-demand loopback noVNC takeover session and return a short-lived single-use URL so a human can solve a CAPTCHA or 2FA challenge directly in the session. All agent browser actions on this session are rejected with TAKEOVER_ACTIVE until the human clicks Done or the link expires (unopened links last 15 minutes by default; previews from chat apps do not use up the link).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "reason": { "type": "string", "description": "Optional short explanation for the human." }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "list_downloads",
            "description": "Chromium engine only. List metadata (filename, size_bytes, modified_at, in_progress) for files downloaded in the session. Never returns file contents. Admin callers fetch/delete files via GET/DELETE /v1/sessions/{id}/downloads/{filename}.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" }
                },
                "required": ["session_id"]
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_public_url(url: Option<&str>) -> Config {
        let mut cfg = Config::default();
        cfg.server.public_url = url.map(str::to_string);
        cfg
    }

    fn hdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.insert(
                axum::http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_str(v).unwrap(),
            );
        }
        map
    }

    #[test]
    fn verify_ws_origin_valid_public_url_and_default_port_normalization() {
        let cfg = cfg_with_public_url(Some("https://browserd.lan.tthh.ca"));
        assert!(verify_ws_origin(
            &cfg,
            &hdrs(&[("origin", "https://browserd.lan.tthh.ca")])
        ));
        assert!(verify_ws_origin(
            &cfg,
            &hdrs(&[("origin", "https://browserd.lan.tthh.ca:443")])
        ));

        let cfg_port = cfg_with_public_url(Some("https://browserd.lan.tthh.ca:443"));
        assert!(verify_ws_origin(
            &cfg_port,
            &hdrs(&[("origin", "https://browserd.lan.tthh.ca")])
        ));

        let cfg_http = cfg_with_public_url(Some("http://localhost"));
        assert!(verify_ws_origin(
            &cfg_http,
            &hdrs(&[("origin", "http://localhost:80")])
        ));
    }

    #[test]
    fn verify_ws_origin_rejects_scheme_and_port_mismatch() {
        let cfg = cfg_with_public_url(Some("https://browserd.lan.tthh.ca"));
        // Scheme mismatch: http origin against https public_url
        assert!(!verify_ws_origin(
            &cfg,
            &hdrs(&[("origin", "http://browserd.lan.tthh.ca")])
        ));
        // Port mismatch
        assert!(!verify_ws_origin(
            &cfg,
            &hdrs(&[("origin", "https://browserd.lan.tthh.ca:8443")])
        ));
        // Missing Origin
        assert!(!verify_ws_origin(&cfg, &hdrs(&[])));

        // Unset public_url: scheme mismatch (https origin against plain http Host)
        let cfg_unset = cfg_with_public_url(None);
        assert!(verify_ws_origin(
            &cfg_unset,
            &hdrs(&[
                ("host", "127.0.0.1:8420"),
                ("origin", "http://127.0.0.1:8420")
            ])
        ));
        assert!(!verify_ws_origin(
            &cfg_unset,
            &hdrs(&[
                ("host", "127.0.0.1:8420"),
                ("origin", "https://127.0.0.1:8420")
            ])
        ));
        // Unset public_url: port mismatch
        assert!(!verify_ws_origin(
            &cfg_unset,
            &hdrs(&[
                ("host", "127.0.0.1:8420"),
                ("origin", "http://127.0.0.1:9999")
            ])
        ));
    }

    #[test]
    fn verify_ws_origin_ignores_spoofed_x_forwarded_host() {
        // When public_url is unset, X-Forwarded-Host must NOT override Host.
        let cfg_unset = cfg_with_public_url(None);
        assert!(!verify_ws_origin(
            &cfg_unset,
            &hdrs(&[
                ("host", "127.0.0.1:8420"),
                ("x-forwarded-host", "evil.example"),
                ("origin", "http://evil.example"),
            ])
        ));
        assert!(!verify_ws_origin(
            &cfg_unset,
            &hdrs(&[
                ("host", "127.0.0.1:8420"),
                ("x-forwarded-host", "browserd.lan.tthh.ca"),
                ("x-forwarded-proto", "https"),
                ("origin", "https://browserd.lan.tthh.ca"),
            ])
        ));

        // When public_url is configured, spoofed X-Forwarded-Host / Host cannot bypass it.
        let cfg = cfg_with_public_url(Some("https://browserd.lan.tthh.ca"));
        assert!(!verify_ws_origin(
            &cfg,
            &hdrs(&[
                ("host", "evil.example"),
                ("x-forwarded-host", "evil.example"),
                ("origin", "https://evil.example"),
            ])
        ));
    }
}
