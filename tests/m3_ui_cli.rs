use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use browserd::config::Config;
use browserd::secrets::{extract_totp_seed, generate_totp_now, SecretBroker, SecretKind};
use browserd::server::{build_router, AppState};

const TEST_ADMIN_TOKEN: &str = "m3-test-admin-token-42";
const TEST_TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";

async fn spawn_daemon(state: AppState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn ui_endpoint_admin_status_and_otpauth_totp() {
    let cfg = Arc::new(Config::default());
    let broker = Arc::new(SecretBroker::new_in_memory());
    let state = AppState::new(cfg, Arc::clone(&broker), Some(TEST_ADMIN_TOKEN.to_string()));
    let daemon = spawn_daemon(state).await;
    let client = reqwest::Client::new();

    // 1. Embedded /ui serves HTML console
    let ui_resp = client.get(format!("{daemon}/ui")).send().await.unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_html = ui_resp.text().await.unwrap();
    assert!(ui_html.contains("browserd"));
    assert!(ui_html.contains("sessionStorage"));
    assert!(ui_html.contains("/admin/secrets"));

    // 2. /admin/status requires valid bearer token
    let unauth = client
        .get(format!("{daemon}/admin/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let auth_status: Value = client
        .get(format!("{daemon}/admin/status"))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(auth_status["status"], "ok");
    assert_eq!(auth_status["lightpanda"]["mode"], "local");
    assert_eq!(auth_status["lightpanda"]["running"], false);

    // 3. otpauth:// URI extraction & live TOTP resolution
    let uri = format!(
        "otpauth://totp/Example:alice@example.com?secret={TEST_TOTP_SEED}&issuer=Example"
    );
    assert_eq!(extract_totp_seed(&uri).unwrap(), TEST_TOTP_SEED);

    let put_resp = client
        .post(format!("{daemon}/admin/secrets"))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&json!({
            "action": "put",
            "handle": "otp_uri_2fa",
            "kind": "totp",
            "value": uri,
            "allowed_origins": ["https://example.com"],
            "ttl_secs": 3600,
            "ephemeral": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    let resolved = broker
        .resolve_for_fill("otp_uri_2fa", "https://example.com", Some("https://example.com"))
        .unwrap();
    assert_eq!(resolved.expose(), generate_totp_now(TEST_TOTP_SEED).unwrap());

    // 4. Verify secret list exposes metadata only (never the seed/URI)
    let list_raw = client
        .get(format!("{daemon}/secrets"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(list_raw.contains("otp_uri_2fa"));
    assert!(!list_raw.contains(TEST_TOTP_SEED));

    // 5. Verify delete via /admin/secrets
    let del_resp = client
        .post(format!("{daemon}/admin/secrets"))
        .bearer_auth(TEST_ADMIN_TOKEN)
        .json(&json!({
            "action": "delete",
            "handle": "otp_uri_2fa"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    assert!(broker.list_metadata().is_empty());

    // 6. Verify SecretKind serialization roundtrip
    assert_eq!(serde_json::to_string(&SecretKind::Totp).unwrap(), "\"totp\"");
}
