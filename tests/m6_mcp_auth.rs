use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use browserd::auth::{decode_sha256_hex, generate_bearer_token, sha256_prefixed_hex};
use browserd::config::{Config, EngineMode, McpAuthMode, McpClientConfig};
use browserd::secrets::{SecretBroker, SecretKind};
use browserd::server::{build_router, AppState};

async fn spawn_daemon(cfg: Config, broker: Arc<SecretBroker>) -> String {
    let state = AppState::new(Arc::new(cfg), broker, Some("admin-secret-tok".to_string()))
        .with_profile_passphrase(Some("test-vault-pass".to_string()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    format!("http://{addr}")
}

#[test]
fn token_gen_produces_valid_sha256_hash() {
    let (token, hash) = generate_bearer_token();
    assert!(token.starts_with("bwd_"));
    assert_eq!(token.len(), 4 + 64);
    assert_eq!(hash, sha256_prefixed_hex(&token));
    assert!(decode_sha256_hex(&hash).is_ok());
}

#[tokio::test]
async fn mcp_auth_enforce_mode_blocks_unauth_and_enforces_profile_allowlist() {
    // Simple local target site with a login form
    let site_app = Router::new().route(
        "/login",
        get(|| async {
            Html(r#"<html><body><form action="/login" method="POST"><input type="password" name="pw" /><button type="submit">Go</button></form></body></html>"#)
        }),
    );
    let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site_origin = format!("http://{}", site_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(site_listener, site_app).await.unwrap();
    });

    let (mkt_token, mkt_hash) = generate_bearer_token();
    let (adm_token, adm_hash) = generate_bearer_token();

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![
        McpClientConfig {
            name: "marketing".to_string(),
            token_sha256: mkt_hash,
            allowed_profiles: vec!["blossomstack-marketing".to_string()],
            allow_ephemeral: false,
            allow_engines: vec!["*".to_string()],
            space_id: None,
        },
        McpClientConfig {
            name: "admin".to_string(),
            token_sha256: adm_hash,
            allowed_profiles: vec!["*".to_string()],
            allow_ephemeral: false,
            allow_engines: vec!["*".to_string()],
            space_id: None,
        },
    ];

    let broker = Arc::new(SecretBroker::new_in_memory());
    broker
        .put_secret_for_profile(
            "mkt_pass".into(),
            SecretKind::Password,
            "mkt-pw-12345".into(),
            vec![site_origin.clone()],
            None,
            true,
            Some("blossomstack-marketing".into()),
        )
        .unwrap();
    broker
        .put_secret_for_profile(
            "other_pass".into(),
            SecretKind::Password,
            "other-pw-67890".into(),
            vec![site_origin.clone()],
            None,
            true,
            Some("personal".into()),
        )
        .unwrap();

    let daemon = spawn_daemon(cfg, broker).await;
    let client = reqwest::Client::new();
    let mcp = format!("{daemon}/mcp");

    // 1. Unauthenticated /mcp -> 401 on POST, GET, DELETE
    assert_eq!(
        client
            .post(&mcp)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client.get(&mcp).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client.delete(&mcp).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Wrong bearer token -> 401
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth("bwd_wrong_token")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Marketing client: profile outside allowlist -> 403
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&mkt_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "session_create", "arguments": { "profile": "personal" } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Marketing client: omitted profile -> 403
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&mkt_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "session_create", "arguments": {} }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4. Marketing client: allowed profile `blossomstack-marketing` -> 200 OK
    let create_resp: Value = client
        .post(&mcp)
        .bearer_auth(&mkt_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "session_create", "arguments": { "profile": "blossomstack-marketing" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mkt_sid = create_resp["result"]["structuredContent"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Navigate marketing session to /login
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&mkt_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "navigate", "arguments": { "session_id": mkt_sid, "url": format!("{site_origin}/login") } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 5. Marketing secret_list only sees `mkt_pass`, never `other_pass`
    let list_resp: Value = client
        .post(&mcp)
        .bearer_auth(&mkt_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "secret_list", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secrets = list_resp["result"]["structuredContent"]["secrets"]
        .as_array()
        .unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0]["handle"], "mkt_pass");

    // 6. Marketing fill_secret with `other_pass` -> 403; with `mkt_pass` -> 200
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&mkt_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "fill_secret", "arguments": { "session_id": mkt_sid, "ref": "@1", "secret_handle": "other_pass" } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&mkt_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "fill_secret", "arguments": { "session_id": mkt_sid, "ref": "@1", "secret_handle": "mkt_pass" } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 7. Admin creates a `personal` session & handoff; marketing cannot touch admin's session or handoff -> 403
    let adm_sess: Value = client
        .post(&mcp)
        .bearer_auth(&adm_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "session_create", "arguments": { "profile": "personal" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let adm_sid = adm_sess["result"]["structuredContent"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = client
        .post(&mcp)
        .bearer_auth(&adm_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "navigate", "arguments": { "session_id": adm_sid, "url": format!("{site_origin}/login") } }
        }))
        .send()
        .await
        .unwrap();

    let adm_ho: Value = client
        .post(&mcp)
        .bearer_auth(&adm_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "request_cookie_handoff", "arguments": { "session_id": adm_sid, "reason": "captcha" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let adm_hid = adm_ho["result"]["structuredContent"]["handoff_id"]
        .as_str()
        .unwrap();

    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&mkt_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": { "name": "snapshot", "arguments": { "session_id": adm_sid } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&mkt_token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": { "name": "handoff_status", "arguments": { "handoff_id": adm_hid } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn mcp_auth_log_mode_allows_through_without_blocking() {
    let (mkt_token, mkt_hash) = generate_bearer_token();

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.mcp.mode = McpAuthMode::Log;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "marketing".to_string(),
        token_sha256: mkt_hash,
        allowed_profiles: vec!["blossomstack-marketing".to_string()],
        allow_ephemeral: false,
        allow_engines: vec!["*".to_string()],
        space_id: None,
    }];

    let daemon = spawn_daemon(cfg, Arc::new(SecretBroker::new_in_memory())).await;
    let client = reqwest::Client::new();
    let mcp = format!("{daemon}/mcp");

    // Unauthenticated call is allowed in log mode (200 OK)
    assert_eq!(
        client
            .post(&mcp)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Disallowed profile is allowed in log mode (200 OK)
    let resp = client
        .post(&mcp)
        .bearer_auth(&mkt_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "session_create", "arguments": { "profile": "personal" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[test]
fn glob_allowlists_and_ephemeral_sessions() {
    use browserd::auth::{glob_match, McpClientIdentity};
    assert!(glob_match("cnmedia-*", "cnmedia-wechat"));
    assert!(glob_match("*", "anything"));
    assert!(glob_match("a*c*e", "abcde"));
    assert!(!glob_match("cnmedia-*", "blossomstack-marketing"));
    assert!(!glob_match("cnmedia-*", "cnmedia"));
    assert!(!glob_match("exact", "exact2"));

    let c = McpClientIdentity {
        name: "cnmedia".into(),
        allowed_profiles: vec!["cnmedia-*".into()],
        allow_ephemeral: false,
        allow_engines: vec!["*".into()],
        space_id: None,
    };
    assert!(c.check_profile(Some("cnmedia-x")).is_ok());
    assert!(c.check_profile(Some("google-ai-ultra")).is_err());
    assert!(c.check_profile(None).is_err());
    let e = McpClientIdentity {
        allow_ephemeral: true,
        ..c.clone()
    };
    assert!(e.check_profile(None).is_ok());
    // Restricted clients never touch ownerless or foreign resources.
    assert!(c.check_owner(None).is_err());
    assert!(c.check_owner(Some("random")).is_err());
    assert!(c.check_owner(Some("cnmedia")).is_ok());
}

#[tokio::test]
async fn rest_api_is_behind_the_same_auth_as_mcp() {
    let (mkt_token, mkt_hash) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![McpClientConfig {
        name: "marketing".to_string(),
        token_sha256: mkt_hash,
        allowed_profiles: vec!["blossomstack-marketing".to_string()],
        allow_ephemeral: true,
        allow_engines: vec!["*".to_string()],
        space_id: None,
    }];
    let daemon = spawn_daemon(cfg, Arc::new(SecretBroker::new_in_memory())).await;
    let http = reqwest::Client::new();

    // No token: every REST route that touches sessions/secrets is 401.
    let st = |r: reqwest::Response| r.status();
    assert_eq!(
        st(http
            .post(format!("{daemon}/sessions"))
            .json(&json!({"profile":"google-ai-ultra"}))
            .send()
            .await
            .unwrap()),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        st(http.get(format!("{daemon}/secrets")).send().await.unwrap()),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        st(http
            .get(format!("{daemon}/sessions/x/cookies"))
            .send()
            .await
            .unwrap()),
        StatusCode::UNAUTHORIZED
    );
    // /health stays open.
    assert_eq!(
        st(http.get(format!("{daemon}/health")).send().await.unwrap()),
        StatusCode::OK
    );

    // Marketing: foreign profile 403, ephemeral session OK, but no cookie export.
    let bearer = format!("Bearer {mkt_token}");
    assert_eq!(
        st(http
            .post(format!("{daemon}/sessions"))
            .header("Authorization", &bearer)
            .json(&json!({"profile":"google-ai-ultra"}))
            .send()
            .await
            .unwrap()),
        StatusCode::FORBIDDEN
    );
    let created: Value = http
        .post(format!("{daemon}/sessions"))
        .header("Authorization", &bearer)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = created["session_id"]
        .as_str()
        .expect("ephemeral session")
        .to_string();
    assert_eq!(
        st(http
            .get(format!("{daemon}/sessions/{sid}/cookies"))
            .header("Authorization", &bearer)
            .send()
            .await
            .unwrap()),
        StatusCode::FORBIDDEN
    );

    // Admin token: unrestricted on REST (UI/CLI), can export and close it.
    let admin = "Bearer admin-secret-tok";
    assert_eq!(
        st(http
            .get(format!("{daemon}/sessions/{sid}/cookies"))
            .header("Authorization", admin)
            .send()
            .await
            .unwrap()),
        StatusCode::OK
    );
    assert_eq!(
        st(http
            .delete(format!("{daemon}/sessions/{sid}"))
            .header("Authorization", admin)
            .send()
            .await
            .unwrap()),
        StatusCode::OK
    );
}

#[tokio::test]
async fn per_client_allow_engines_enforce_and_log_modes() {
    use browserd::auth::McpAuthorizer;
    use browserd::config::McpConfig;

    // Invalid engine name in config is rejected cleanly at startup.
    let (_, bad_hash) = generate_bearer_token();
    let bad_cfg = McpConfig {
        mode: McpAuthMode::Enforce,
        clients: vec![McpClientConfig {
            name: "bad".into(),
            token_sha256: bad_hash,
            allowed_profiles: vec!["*".into()],
            allow_ephemeral: true,
            allow_engines: vec!["chrome".into()],
            space_id: None,
        }],
    };
    assert!(McpAuthorizer::from_config(&bad_cfg).is_err());

    let (http_only_tok, http_only_hash) = generate_bearer_token();
    let (any_tok, any_hash) = generate_bearer_token();

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Auto;
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![
        McpClientConfig {
            name: "http-only".into(),
            token_sha256: http_only_hash.clone(),
            allowed_profiles: vec!["*".into()],
            allow_ephemeral: true,
            allow_engines: vec!["http".into()],
            space_id: None,
        },
        McpClientConfig {
            name: "full".into(),
            token_sha256: any_hash,
            allowed_profiles: vec!["*".into()],
            allow_ephemeral: true,
            allow_engines: vec!["*".into()],
            space_id: None,
        },
    ];

    let daemon = spawn_daemon(cfg.clone(), Arc::new(SecretBroker::new_in_memory())).await;
    let client = reqwest::Client::new();
    let mcp = format!("{daemon}/mcp");

    // http-only client: explicit engine="http" AND omitted engine (default auto -> resolved to http) succeed!
    for args in [json!({ "engine": "http" }), json!({})] {
        assert_eq!(
            client
                .post(&mcp)
                .bearer_auth(&http_only_tok)
                .json(&json!({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": "session_create", "arguments": args }
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            client
                .post(format!("{daemon}/sessions"))
                .bearer_auth(&http_only_tok)
                .json(&args)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
    }

    // http-only client: explicit lightpanda or auto -> 403 Forbidden
    for args in [
        json!({ "engine": "lightpanda" }),
        json!({ "engine": "auto" }),
    ] {
        assert_eq!(
            client
                .post(&mcp)
                .bearer_auth(&http_only_tok)
                .json(&json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": "session_create", "arguments": args }
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(format!("{daemon}/sessions"))
                .bearer_auth(&http_only_tok)
                .json(&args)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    // full ("*") client: lightpanda & auto -> 200 OK
    assert_eq!(
        client
            .post(&mcp)
            .bearer_auth(&any_tok)
            .json(&json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "session_create", "arguments": { "engine": "lightpanda" } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // In log mode, disallowed engine is logged and allowed through (200 OK / 201 Created).
    let mut log_cfg = cfg;
    log_cfg.mcp.mode = McpAuthMode::Log;
    let log_daemon = spawn_daemon(log_cfg, Arc::new(SecretBroker::new_in_memory())).await;
    assert_eq!(
        client
            .post(format!("{log_daemon}/mcp"))
            .bearer_auth(&http_only_tok)
            .json(&json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "session_create", "arguments": { "engine": "lightpanda" } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("{log_daemon}/sessions"))
            .bearer_auth(&http_only_tok)
            .json(&json!({ "engine": "lightpanda" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn allow_engines_blocks_domain_lightpanda_and_skips_spa_escalation() {
    use browserd::config::DomainProfile;

    // Mock HTTP server returning an unhydrated SPA shell
    let spa_app = Router::new().route(
        "/spa",
        get(|| async {
            Html(r#"<html><head><title>SPA Shell</title></head><body><div id="root"></div><noscript>Please enable JavaScript</noscript><script src="/app.js"></script></body></html>"#)
        }),
    );
    let spa_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spa_addr = spa_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(spa_listener, spa_app).await.unwrap();
    });

    let (auto_http_tok, auto_http_hash) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();

    // Case 1: SPA auto-escalation under `allow_engines = ["auto", "http"]` stays on Tier-0 http
    // (Lightpanda endpoint is intentionally invalid; if escalation were attempted it would fail!)
    let mut cfg_spa = Config::default();
    cfg_spa.server.data_dir = dir.path().to_path_buf();
    cfg_spa.defaults.engine = EngineMode::Auto;
    cfg_spa.lightpanda.cdp_endpoint = Some("ws://127.0.0.1:1".to_string());
    cfg_spa.mcp.mode = McpAuthMode::Enforce;
    cfg_spa.mcp.clients = vec![McpClientConfig {
        name: "auto-http".into(),
        token_sha256: auto_http_hash.clone(),
        allowed_profiles: vec!["*".into()],
        allow_ephemeral: true,
        allow_engines: vec!["auto".into(), "http".into()],
        space_id: None,
    }];

    let daemon_spa = spawn_daemon(cfg_spa, Arc::new(SecretBroker::new_in_memory())).await;
    let client = reqwest::Client::new();

    let s1: Value = client
        .post(format!("{daemon_spa}/sessions"))
        .bearer_auth(&auto_http_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid1 = s1["session_id"].as_str().unwrap();

    // Navigating to SPA shell stays on Tier-0 http cleanly (200 OK, title "SPA Shell")
    let nav_spa = client
        .post(format!("{daemon_spa}/sessions/{sid1}/navigate"))
        .bearer_auth(&auto_http_tok)
        .json(&json!({ "url": format!("http://{spa_addr}/spa") }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_spa.status(), StatusCode::OK);
    let snap: Value = nav_spa.json().await.unwrap();
    assert_eq!(snap["title"], "SPA Shell");

    // Case 2: Per-domain `engine = "lightpanda"` route (like glama.ai -> lightpanda)
    // is denied with 403 Forbidden in enforce mode for a client without `lightpanda`!
    let mut cfg_domain = Config::default();
    cfg_domain.server.data_dir = dir.path().to_path_buf();
    cfg_domain.defaults.engine = EngineMode::Auto;
    cfg_domain.lightpanda.cdp_endpoint = Some("ws://127.0.0.1:1".to_string());
    cfg_domain.domains.insert(
        "127.0.0.1".to_string(),
        DomainProfile {
            engine: Some(EngineMode::Lightpanda),
            ..Default::default()
        },
    );
    cfg_domain.mcp.mode = McpAuthMode::Enforce;
    cfg_domain.mcp.clients = vec![McpClientConfig {
        name: "auto-http".into(),
        token_sha256: auto_http_hash,
        allowed_profiles: vec!["*".into()],
        allow_ephemeral: true,
        allow_engines: vec!["auto".into(), "http".into()],
        space_id: None,
    }];

    let daemon_dom = spawn_daemon(cfg_domain, Arc::new(SecretBroker::new_in_memory())).await;
    let s2: Value = client
        .post(format!("{daemon_dom}/sessions"))
        .bearer_auth(&auto_http_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid2 = s2["session_id"].as_str().unwrap();

    // REST navigate -> 403 Forbidden
    assert_eq!(
        client
            .post(format!("{daemon_dom}/sessions/{sid2}/navigate"))
            .bearer_auth(&auto_http_tok)
            .json(&json!({ "url": format!("http://{spa_addr}/spa") }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // MCP navigate -> 403 Forbidden
    assert_eq!(
        client
            .post(format!("{daemon_dom}/mcp"))
            .bearer_auth(&auto_http_tok)
            .json(&json!({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": { "name": "navigate", "arguments": { "session_id": sid2, "url": format!("http://{spa_addr}/spa") } }
            }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn allow_engines_auto_respects_http_allowlist_and_auto_alone_allows_both() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let page_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&page_hits);
    let mock_app = Router::new()
        .route(
            "/plain",
            get(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Html("<html><head><title>Plain Page</title></head><body><p>Hello world</p></body></html>")
                }
            }),
        )
        .route(
            "/spa",
            get(|| async {
                Html(r#"<html><head><title>SPA Shell</title></head><body><div id="root"></div><noscript>Please enable JavaScript</noscript><script src="/app.js"></script></body></html>"#)
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let (auto_lp_tok, auto_lp_hash) = generate_bearer_token();
    let (auto_only_tok, auto_only_hash) = generate_bearer_token();
    let dir = tempfile::tempdir().unwrap();

    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Auto;
    // Unreachable CDP endpoint so any Tier-1 attempt fails deterministically without spawning a binary.
    cfg.lightpanda.cdp_endpoint = Some("ws://127.0.0.1:1".to_string());
    cfg.mcp.mode = McpAuthMode::Enforce;
    cfg.mcp.clients = vec![
        McpClientConfig {
            name: "auto-lp".into(),
            token_sha256: auto_lp_hash,
            allowed_profiles: vec!["*".into()],
            allow_ephemeral: true,
            allow_engines: vec!["auto".into(), "lightpanda".into()],
            space_id: None,
        },
        McpClientConfig {
            name: "auto-only".into(),
            token_sha256: auto_only_hash,
            allowed_profiles: vec!["*".into()],
            allow_ephemeral: true,
            allow_engines: vec!["auto".into()],
            space_id: None,
        },
    ];

    let daemon = spawn_daemon(cfg.clone(), Arc::new(SecretBroker::new_in_memory())).await;
    let client = reqwest::Client::new();

    // Case 1: `allow_engines = ["auto", "lightpanda"]` in enforce mode MUST NOT run Tier-0 http.
    let s_lp: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&auto_lp_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid_lp = s_lp["session_id"].as_str().unwrap();

    let nav_lp = client
        .post(format!("{daemon}/sessions/{sid_lp}/navigate"))
        .bearer_auth(&auto_lp_tok)
        .json(&json!({ "url": format!("http://{mock_addr}/plain") }))
        .send()
        .await
        .unwrap();
    // Routed directly to Lightpanda (which fails on ws://127.0.0.1:1), never touching Tier-0 http.
    assert_eq!(nav_lp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        page_hits.load(Ordering::SeqCst),
        0,
        "Tier-0 http must not be called for allow_engines = [\"auto\", \"lightpanda\"]"
    );

    // Case 2: `allow_engines = ["auto"]` alone allows both http and lightpanda.
    let s_auto: Value = client
        .post(format!("{daemon}/sessions"))
        .bearer_auth(&auto_only_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid_auto = s_auto["session_id"].as_str().unwrap();

    // Plain page runs on Tier-0 http cleanly.
    let nav_plain = client
        .post(format!("{daemon}/sessions/{sid_auto}/navigate"))
        .bearer_auth(&auto_only_tok)
        .json(&json!({ "url": format!("http://{mock_addr}/plain") }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_plain.status(), StatusCode::OK);
    let snap: Value = nav_plain.json().await.unwrap();
    assert_eq!(snap["title"], "Plain Page");
    assert_eq!(page_hits.load(Ordering::SeqCst), 1);

    // SPA shell attempts Tier-1 Lightpanda escalation (500 against unreachable CDP endpoint).
    let nav_spa = client
        .post(format!("{daemon}/sessions/{sid_auto}/navigate"))
        .bearer_auth(&auto_only_tok)
        .json(&json!({ "url": format!("http://{mock_addr}/spa") }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_spa.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Case 3: `allow_engines = ["auto", "lightpanda"]` in log mode logs and allows Tier-0 http through.
    let mut log_cfg = cfg;
    log_cfg.mcp.mode = McpAuthMode::Log;
    let log_daemon = spawn_daemon(log_cfg, Arc::new(SecretBroker::new_in_memory())).await;
    let s_log: Value = client
        .post(format!("{log_daemon}/sessions"))
        .bearer_auth(&auto_lp_tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid_log = s_log["session_id"].as_str().unwrap();
    let nav_log = client
        .post(format!("{log_daemon}/sessions/{sid_log}/navigate"))
        .bearer_auth(&auto_lp_tok)
        .json(&json!({ "url": format!("http://{mock_addr}/plain") }))
        .send()
        .await
        .unwrap();
    assert_eq!(nav_log.status(), StatusCode::OK);
    assert_eq!(page_hits.load(Ordering::SeqCst), 2);
}
