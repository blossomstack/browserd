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
        },
        McpClientConfig {
            name: "admin".to_string(),
            token_sha256: adm_hash,
            allowed_profiles: vec!["*".to_string()],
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
