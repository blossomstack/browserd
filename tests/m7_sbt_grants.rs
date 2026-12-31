use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use browserd::auth::generate_bearer_token;
use browserd::config::{
    Config, EngineMode, McpAuthMode, McpClientConfig, SecretBrokerConfig, SecretBrokerMode,
};
use browserd::secrets::SecretBroker;
use browserd::server::{build_router, spawn_idle_reaper, AppState};

#[derive(Clone)]
struct MockGrantRecord {
    active: bool,
    token_id: String,
    alias: String,
    space: String,
    space_name: String,
    audience: String,
    expires_at: chrono::DateTime<Utc>,
    profile: Option<String>,
}

#[derive(Clone)]
struct MockBrokerState {
    expected_credential: String,
    grants: Arc<RwLock<HashMap<String, MockGrantRecord>>>,
    force_status: Arc<RwLock<Option<StatusCode>>>,
    calls: Arc<AtomicUsize>,
}

impl MockBrokerState {
    fn new(expected_credential: &str) -> Self {
        Self {
            expected_credential: expected_credential.to_string(),
            grants: Arc::new(RwLock::new(HashMap::new())),
            force_status: Arc::new(RwLock::new(None)),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn insert(&self, token: &str, rec: MockGrantRecord) {
        self.grants.write().unwrap().insert(token.to_string(), rec);
    }

    fn revoke(&self, token: &str) {
        if let Some(rec) = self.grants.write().unwrap().get_mut(token) {
            rec.active = false;
        }
    }

    fn set_force_status(&self, status: Option<StatusCode>) {
        *self.force_status.write().unwrap() = status;
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[derive(Deserialize)]
struct MockIntrospectReq {
    token: String,
    audience: String,
}

async fn mock_introspect_handler(
    State(state): State<MockBrokerState>,
    headers: HeaderMap,
    Json(req): Json<MockIntrospectReq>,
) -> impl IntoResponse {
    state.calls.fetch_add(1, Ordering::SeqCst);

    if let Some(status) = *state.force_status.read().unwrap() {
        return (status, Json(json!({ "error": "forced_failure" }))).into_response();
    }

    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let expected = format!("Bearer {}", state.expected_credential);
    if auth != expected {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    let grants = state.grants.read().unwrap();
    let Some(rec) = grants.get(&req.token) else {
        return (StatusCode::OK, Json(json!({ "active": false }))).into_response();
    };
    if !rec.active || rec.expires_at <= Utc::now() {
        return (StatusCode::OK, Json(json!({ "active": false }))).into_response();
    }

    if req.audience != "svc:browserd" {
        return (StatusCode::OK, Json(json!({ "active": false }))).into_response();
    }

    // Echo the record's audience (so tests can simulate wrong-audience broker responses too)
    let mut body = json!({
        "active": true,
        "token_id": rec.token_id,
        "alias": rec.alias,
        "space": rec.space,
        "space_name": rec.space_name,
        "audience": rec.audience,
        "expires_at": rec.expires_at.to_rfc3339(),
    });
    if let Some(ref prof) = rec.profile {
        body["claims"] = json!({ "profile": prof });
    }
    (StatusCode::OK, Json(body)).into_response()
}

async fn spawn_mock_broker(state: MockBrokerState) -> String {
    let app = Router::new()
        .route("/v1/introspect", post(mock_introspect_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn spawn_target_site() -> String {
    let app = Router::new().route(
        "/ok",
        get(|| async { Html("<html><body><h1>Grant OK</h1></body></html>") }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn spawn_daemon(cfg: Config) -> (String, AppState) {
    let broker = Arc::new(SecretBroker::new_in_memory());
    let state = AppState::new(Arc::new(cfg), broker, Some("admin-tok".to_string()))
        .with_profile_passphrase(Some("test-vault-pass".to_string()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app_state = state.clone();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    (format!("http://{addr}"), app_state)
}

#[tokio::test]
async fn valid_grant_works_for_mcp_and_rest_and_rejects_invalid_claims() {
    let site = spawn_target_site().await;
    let mock = MockBrokerState::new("sb_tool_browserd_cred");
    let broker_url = spawn_mock_broker(mock.clone()).await;

    let (tok_a, hash_a) = generate_bearer_token();
    let (tok_no_space, hash_no_space) = generate_bearer_token();
    let (tok_b, hash_b) = generate_bearer_token();

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![
        McpClientConfig {
            name: "space-a".to_string(),
            token_sha256: hash_a,
            allowed_profiles: vec!["work".to_string(), "staging".to_string()],
            allow_ephemeral: true,
            allow_engines: vec!["*".to_string()],
            space_id: Some("sp_alpha".to_string()),
        },
        McpClientConfig {
            name: "no-space".to_string(),
            token_sha256: hash_no_space,
            allowed_profiles: vec!["work".to_string()],
            allow_ephemeral: false,
            allow_engines: vec!["*".to_string()],
            space_id: None,
        },
        McpClientConfig {
            name: "space-b".to_string(),
            token_sha256: hash_b,
            allowed_profiles: vec!["*".to_string()],
            allow_ephemeral: false,
            allow_engines: vec!["*".to_string()],
            space_id: Some("sp_beta".to_string()),
        },
    ];
    cfg.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Required,
        url: Some(broker_url),
        credential: Some("sb_tool_browserd_cred".to_string()),
        audience: "svc:browserd".to_string(),
        grant_recheck_secs: 300,
        timeout_ms: 2_000,
    };

    let (daemon, _state) = spawn_daemon(cfg).await;
    let client = reqwest::Client::new();
    let mcp = format!("{daemon}/mcp");

    // Seed valid, expired, wrong-profile, wrong-audience, wrong-space grants
    let valid_tok = "sbt_valid_work_alpha_111111";
    mock.insert(
        valid_tok,
        MockGrantRecord {
            active: true,
            token_id: "tok_valid1".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("work".to_string()),
        },
    );
    mock.insert(
        "sbt_expired_222222",
        MockGrantRecord {
            active: true,
            token_id: "tok_exp".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() - Duration::seconds(5),
            profile: Some("work".to_string()),
        },
    );
    mock.insert(
        "sbt_wrong_profile_333333",
        MockGrantRecord {
            active: true,
            token_id: "tok_wp".to_string(),
            alias: "browserd.profile.staging".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("staging".to_string()),
        },
    );
    mock.insert(
        "sbt_wrong_aud_444444",
        MockGrantRecord {
            active: true,
            token_id: "tok_wa".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "tool:sbx".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("work".to_string()),
        },
    );
    mock.insert(
        "sbt_wrong_space_555555",
        MockGrantRecord {
            active: true,
            token_id: "tok_ws".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_beta".to_string(),
            space_name: "Beta".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("work".to_string()),
        },
    );
    mock.insert(
        "sbt_outside_allowlist_666666",
        MockGrantRecord {
            active: true,
            token_id: "tok_oa".to_string(),
            alias: "browserd.profile.personal".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("personal".to_string()),
        },
    );

    // 1. MCP session_create with valid grant succeeds and returns grant_expires_at
    let resp = client
        .post(&mcp)
        .bearer_auth(&tok_a)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "session_create",
                "arguments": { "profile": "work", "grant": valid_tok }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let mcp_sid = body["result"]["structuredContent"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(body["result"]["structuredContent"]["grant_expires_at"]
        .as_str()
        .is_some());

    // Navigate using that grant-backed session works
    let nav_resp = client
        .post(&mcp)
        .bearer_auth(&tok_a)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "navigate",
                "arguments": { "session_id": mcp_sid, "url": format!("{site}/ok") }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_resp.status(), StatusCode::OK);
    let nav_body: Value = nav_resp.json().await.unwrap();
    assert_eq!(nav_body["result"]["isError"], false);

    // Another space (even with allowed_profiles=["*"]) cannot access space-a's grant-backed session
    let hijack_resp = client
        .post(&mcp)
        .bearer_auth(&tok_b)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "snapshot",
                "arguments": { "session_id": mcp_sid }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(hijack_resp.status(), StatusCode::FORBIDDEN);

    // 2. REST POST /sessions with valid grant succeeds
    let rest_resp = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": valid_tok }))
        .send()
        .await
        .unwrap();
    assert_eq!(rest_resp.status(), StatusCode::CREATED);
    let rest_body: Value = rest_resp.json().await.unwrap();
    assert!(rest_body["session_id"].as_str().is_some());
    assert!(rest_body["grant_expires_at"].as_str().is_some());

    // Each session_create introspected fresh (2 calls so far)
    assert_eq!(mock.call_count(), 2);

    // 3. Required mode: named profile without grant -> 403
    assert_eq!(
        client
            .post(format!("{daemon}/sessions"))
            .bearer_auth(&tok_a)
            .json(&json!({ "profile": "work" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Required mode: ephemeral session (no profile, no grant) still honors allow_ephemeral
    assert_eq!(
        client
            .post(format!("{daemon}/sessions"))
            .bearer_auth(&tok_a)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // 4. Reject invalid/inactive/expired/wrong-profile/wrong-audience/wrong-space/missing-space_id/outside-allowlist
    let bad_cases = [
        (&tok_a, "work", "sbt_unknown_999999"),
        (&tok_a, "work", "not_an_sbt_token_secret"),
        (&tok_a, "work", "sbt_expired_222222"),
        (&tok_a, "work", "sbt_wrong_profile_333333"),
        (&tok_a, "work", "sbt_wrong_aud_444444"),
        (&tok_a, "work", "sbt_wrong_space_555555"),
        (&tok_a, "personal", "sbt_outside_allowlist_666666"),
        (&tok_no_space, "work", valid_tok),
    ];

    for (bearer, profile, grant) in bad_cases {
        let resp = client
            .post(format!("{daemon}/sessions"))
            .bearer_auth(bearer)
            .json(&json!({ "profile": profile, "grant": grant }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for profile={profile}"
        );
        let err_text = resp.text().await.unwrap();
        // Never leak raw grant token in error response
        assert!(!err_text.contains(grant));
    }
}

#[tokio::test]
async fn broker_unreachable_and_non_200_fail_closed() {
    let mock = MockBrokerState::new("sb_cred_ok");
    let broker_url = spawn_mock_broker(mock.clone()).await;

    let (tok_a, hash_a) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();

    // Case 1: Broker returns 503 -> fail closed
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a.clone(),
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: Some("sp_alpha".to_string()),
    }];
    cfg.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Required,
        url: Some(broker_url),
        credential: Some("sb_cred_ok".to_string()),
        audience: "svc:browserd".to_string(),
        grant_recheck_secs: 300,
        timeout_ms: 1_000,
    };

    mock.set_force_status(Some(StatusCode::SERVICE_UNAVAILABLE));
    let (daemon, _state) = spawn_daemon(cfg).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": "sbt_some_grant_123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let text = resp.text().await.unwrap();
    assert!(!text.contains("sbt_some_grant_123"));
    assert!(!text.contains("sb_cred_ok"));

    // Case 2: Broker unreachable (closed local port) -> fail closed
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let mut cfg2 = Config::default();
    cfg2.server.data_dir = dir.path().to_path_buf();
    cfg2.defaults.engine = EngineMode::Http;
    cfg2.mcp.mode = McpAuthMode::Enforce;
    cfg2.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a,
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: Some("sp_alpha".to_string()),
    }];
    cfg2.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Required,
        url: Some(format!("http://{dead_addr}")),
        credential: Some("sb_cred_ok".to_string()),
        audience: "svc:browserd".to_string(),
        grant_recheck_secs: 300,
        timeout_ms: 1_000,
    };

    let (daemon2, _state2) = spawn_daemon(cfg2).await;
    let resp2 = client
        .post(format!("{daemon2}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": "sbt_some_grant_456" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn session_lifetime_is_capped_at_grant_expires_at() {
    let site = spawn_target_site().await;
    let mock = MockBrokerState::new("sb_cred");
    let broker_url = spawn_mock_broker(mock.clone()).await;

    let (tok_a, hash_a) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a,
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: Some("sp_alpha".to_string()),
    }];
    cfg.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Required,
        url: Some(broker_url),
        credential: Some("sb_cred".to_string()),
        audience: "svc:browserd".to_string(),
        // Long recheck interval so expiry cap (not re-introspection) is what fires
        grant_recheck_secs: 300,
        timeout_ms: 2_000,
    };

    let grant_tok = "sbt_short_lived_cap_test";
    mock.insert(
        grant_tok,
        MockGrantRecord {
            active: true,
            token_id: "tok_short".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::milliseconds(700),
            profile: Some("work".to_string()),
        },
    );

    let (daemon, state) = spawn_daemon(cfg).await;
    let client = reqwest::Client::new();

    let created: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": grant_tok }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();

    // Immediately works before expiry
    assert_eq!(
        client
            .post(format!("{daemon}/sessions/{sid}/navigate"))
            .bearer_auth(&tok_a)
            .json(&json!({ "url": format!("{site}/ok") }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Wait past expires_at
    tokio::time::sleep(StdDuration::from_millis(850)).await;

    // Access after expires_at is rejected (403) and closes the session
    assert_eq!(
        client
            .get(format!("{daemon}/sessions/{sid}/snapshot"))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(state.session_count().await, 0);
}

#[tokio::test]
async fn periodic_reintrospection_revokes_active_session_and_handles_unreachable() {
    let site = spawn_target_site().await;
    let mock = MockBrokerState::new("sb_cred");
    let broker_url = spawn_mock_broker(mock.clone()).await;

    let (tok_a, hash_a) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a,
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: Some("sp_alpha".to_string()),
    }];
    cfg.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Required,
        url: Some(broker_url),
        credential: Some("sb_cred".to_string()),
        audience: "svc:browserd".to_string(),
        grant_recheck_secs: 1,
        timeout_ms: 2_000,
    };

    let (daemon, state) = spawn_daemon(cfg).await;
    let reaper = spawn_idle_reaper(state.clone());
    let client = reqwest::Client::new();

    // Part 1: Active grant revoked -> background re-introspection closes the session
    let revoke_tok = "sbt_revokable_grant_111";
    mock.insert(
        revoke_tok,
        MockGrantRecord {
            active: true,
            token_id: "tok_rev1".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("work".to_string()),
        },
    );

    let created: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": revoke_tok }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();

    assert_eq!(
        client
            .post(format!("{daemon}/sessions/{sid}/navigate"))
            .bearer_auth(&tok_a)
            .json(&json!({ "url": format!("{site}/ok") }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(state.session_count().await, 1);

    // Revoke grant on mock broker
    mock.revoke(revoke_tok);

    // Wait for background re-introspection (recheck_secs = 1) to close the session
    let mut closed = false;
    for _ in 0..30 {
        if state.session_count().await == 0 {
            closed = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    assert!(
        closed,
        "expected background re-introspection to close revoked session"
    );

    // Subsequent call on the terminated session fails (404 Not Found since reaped)
    let after = client
        .get(format!("{daemon}/sessions/{sid}/snapshot"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::NOT_FOUND);

    // Part 2: Broker unreachable during recheck -> 2 consecutive failures close the session
    let unreach_tok = "sbt_unreachable_recheck_222";
    mock.insert(
        unreach_tok,
        MockGrantRecord {
            active: true,
            token_id: "tok_unreach".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("work".to_string()),
        },
    );

    let created2: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": unreach_tok }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _sid2 = created2["session_id"].as_str().unwrap().to_string();
    assert_eq!(state.session_count().await, 1);

    // Force broker 503
    mock.set_force_status(Some(StatusCode::SERVICE_UNAVAILABLE));

    // After 2 consecutive recheck failures (~2-3s), background reaper closes the session
    let mut closed2 = false;
    for _ in 0..40 {
        if state.session_count().await == 0 {
            closed2 = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    assert!(
        closed2,
        "expected 2 consecutive broker-unreachable rechecks to close session"
    );

    reaper.abort();
}

#[tokio::test]
async fn static_token_backward_compatibility_in_off_and_optional_modes() {
    let mock = MockBrokerState::new("sb_cred");
    let broker_url = spawn_mock_broker(mock.clone()).await;

    let (tok_a, hash_a) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();
    let client = reqwest::Client::new();

    // 1. Mode = Off (default): static token works without grant, presenting a grant is rejected
    let mut cfg_off = Config::default();
    cfg_off.server.data_dir = dir.path().to_path_buf();
    cfg_off.defaults.engine = EngineMode::Http;
    cfg_off.mcp.mode = McpAuthMode::Enforce;
    cfg_off.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a.clone(),
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: None,
    }];
    let (daemon_off, _) = spawn_daemon(cfg_off).await;

    assert_eq!(
        client
            .post(format!("{daemon_off}/sessions"))
            .bearer_auth(&tok_a)
            .json(&json!({ "profile": "work" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        client
            .post(format!("{daemon_off}/sessions"))
            .bearer_auth(&tok_a)
            .json(&json!({ "profile": "work", "grant": "sbt_ignored_not_allowed" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. Mode = Optional: static token without grant still works, but presenting an invalid grant fails closed
    let mut cfg_opt = Config::default();
    cfg_opt.server.data_dir = dir.path().to_path_buf();
    cfg_opt.defaults.engine = EngineMode::Http;
    cfg_opt.mcp.mode = McpAuthMode::Enforce;
    cfg_opt.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a,
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: Some("sp_alpha".to_string()),
    }];
    cfg_opt.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Optional,
        url: Some(broker_url),
        credential: Some("sb_cred".to_string()),
        audience: "svc:browserd".to_string(),
        grant_recheck_secs: 300,
        timeout_ms: 2_000,
    };
    let (daemon_opt, _) = spawn_daemon(cfg_opt).await;

    // Without grant -> 201 Created (backward compat)
    assert_eq!(
        client
            .post(format!("{daemon_opt}/sessions"))
            .bearer_auth(&tok_a)
            .json(&json!({ "profile": "work" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    // With invalid grant -> 403 Forbidden (fail closed)
    assert_eq!(
        client
            .post(format!("{daemon_opt}/sessions"))
            .bearer_auth(&tok_a)
            .json(&json!({ "profile": "work", "grant": "sbt_invalid_opt" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn inline_reintrospection_fails_closed_on_revocation_without_background_reaper() {
    let site = spawn_target_site().await;
    let mock = MockBrokerState::new("sb_cred");
    let broker_url = spawn_mock_broker(mock.clone()).await;

    let (tok_a, hash_a) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a,
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: Some("sp_alpha".to_string()),
    }];
    cfg.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Required,
        url: Some(broker_url),
        credential: Some("sb_cred".to_string()),
        audience: "svc:browserd".to_string(),
        grant_recheck_secs: 1,
        timeout_ms: 2_000,
    };

    let grant_tok = "sbt_inline_recheck_333";
    mock.insert(
        grant_tok,
        MockGrantRecord {
            active: true,
            token_id: "tok_inline".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("work".to_string()),
        },
    );

    // Intentionally do NOT spawn background reaper: inline access must enforce S14 too
    let (daemon, state) = spawn_daemon(cfg).await;
    let client = reqwest::Client::new();

    let created: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": grant_tok }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();

    assert_eq!(
        client
            .post(format!("{daemon}/sessions/{sid}/navigate"))
            .bearer_auth(&tok_a)
            .json(&json!({ "url": format!("{site}/ok") }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Revoke and wait past grant_recheck_secs
    mock.revoke(grant_tok);
    tokio::time::sleep(StdDuration::from_millis(1100)).await;

    // Inline access triggers re-introspection, returns 403, and closes the session
    let resp = client
        .get(format!("{daemon}/sessions/{sid}/snapshot"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(state.session_count().await, 0);
}

#[tokio::test]
async fn inline_retry_after_broker_unreachable_fails_closed_and_closes_on_second_failure() {
    let site = spawn_target_site().await;
    let mock = MockBrokerState::new("sb_cred");
    let broker_url = spawn_mock_broker(mock.clone()).await;

    let (tok_a, hash_a) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "space-a".to_string(),
        token_sha256: hash_a,
        allowed_profiles: vec!["work".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: Some("sp_alpha".to_string()),
    }];
    cfg.secret_broker = SecretBrokerConfig {
        mode: SecretBrokerMode::Required,
        url: Some(broker_url),
        credential: Some("sb_cred".to_string()),
        audience: "svc:browserd".to_string(),
        grant_recheck_secs: 1,
        timeout_ms: 2_000,
    };

    let grant_tok = "sbt_inline_unreach_retry_444";
    mock.insert(
        grant_tok,
        MockGrantRecord {
            active: true,
            token_id: "tok_inline_unreach".to_string(),
            alias: "browserd.profile.work".to_string(),
            space: "sp_alpha".to_string(),
            space_name: "Alpha".to_string(),
            audience: "svc:browserd".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            profile: Some("work".to_string()),
        },
    );

    // No background reaper: test purely inline re-introspection behavior.
    let (daemon, state) = spawn_daemon(cfg).await;
    let client = reqwest::Client::new();

    // Case 1: Broker stays down -> immediate retry MUST NOT fail open and MUST close session on 2nd failure.
    let created: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": grant_tok }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = created["session_id"].as_str().unwrap().to_string();

    assert_eq!(
        client
            .post(format!("{daemon}/sessions/{sid}/navigate"))
            .bearer_auth(&tok_a)
            .json(&json!({ "url": format!("{site}/ok") }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    mock.set_force_status(Some(StatusCode::SERVICE_UNAVAILABLE));
    tokio::time::sleep(StdDuration::from_millis(1100)).await;

    // 1st overdue inline request -> 403 (fail closed), session still open (1/2 failures)
    let r1 = client
        .get(format!("{daemon}/sessions/{sid}/snapshot"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);
    assert_eq!(state.session_count().await, 1);

    // Immediate retry (no sleep) while broker is still down -> MUST still recheck, return 403, and close session (2/2 failures)
    let r2 = client
        .get(format!("{daemon}/sessions/{sid}/snapshot"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);
    assert_eq!(state.session_count().await, 0);

    // 3rd request sees session is gone (404)
    let r3 = client
        .get(format!("{daemon}/sessions/{sid}/snapshot"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::NOT_FOUND);

    // Case 2: Broker recovers before 2nd failure -> immediate retry rechecks and succeeds.
    mock.set_force_status(None);
    let created2: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&tok_a)
        .json(&json!({ "profile": "work", "grant": grant_tok }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid2 = created2["session_id"].as_str().unwrap().to_string();

    assert_eq!(
        client
            .post(format!("{daemon}/sessions/{sid2}/navigate"))
            .bearer_auth(&tok_a)
            .json(&json!({ "url": format!("{site}/ok") }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    mock.set_force_status(Some(StatusCode::SERVICE_UNAVAILABLE));
    tokio::time::sleep(StdDuration::from_millis(1100)).await;

    // 1st overdue request fails closed while broker is down
    let rec1 = client
        .get(format!("{daemon}/sessions/{sid2}/snapshot"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(rec1.status(), StatusCode::FORBIDDEN);
    assert_eq!(state.session_count().await, 1);

    // Broker recovers -> immediate retry rechecks, resets failures, and succeeds (200 OK)
    mock.set_force_status(None);
    let rec2 = client
        .get(format!("{daemon}/sessions/{sid2}/snapshot"))
        .bearer_auth(&tok_a)
        .send()
        .await
        .unwrap();
    assert_eq!(rec2.status(), StatusCode::OK);
    assert_eq!(state.session_count().await, 1);
}
