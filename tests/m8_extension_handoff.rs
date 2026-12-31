use std::collections::HashMap;
use std::sync::Arc;

use axum::http::{header, StatusCode};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use browserd::config::{Config, EngineMode};
use browserd::secrets::SecretBroker;
use browserd::server::{build_router, AppState};

const ADMIN_TOKEN: &str = "m8-ext-admin-token-secret";

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Minimal strict PKZIP (method 0) parser to validate local headers, CRC-32,
/// central directory, and end-of-central-directory record.
fn parse_and_verify_zip(bytes: &[u8]) -> HashMap<String, Vec<u8>> {
    assert!(bytes.len() >= 22, "zip too short");

    // Locate EOCD at the end (no archive comment)
    let eocd_pos = bytes.len() - 22;
    assert_eq!(
        u32::from_le_bytes(bytes[eocd_pos..eocd_pos + 4].try_into().unwrap()),
        0x0605_4b50,
        "missing EOCD signature"
    );
    let total_entries =
        u16::from_le_bytes(bytes[eocd_pos + 10..eocd_pos + 12].try_into().unwrap()) as usize;
    let cd_size =
        u32::from_le_bytes(bytes[eocd_pos + 12..eocd_pos + 16].try_into().unwrap()) as usize;
    let cd_offset =
        u32::from_le_bytes(bytes[eocd_pos + 16..eocd_pos + 20].try_into().unwrap()) as usize;
    assert_eq!(cd_offset + cd_size, eocd_pos, "central directory bounds");

    let mut entries = HashMap::new();
    let mut cursor = cd_offset;
    for _ in 0..total_entries {
        assert_eq!(
            u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()),
            0x0201_4b50,
            "missing CD header signature"
        );
        let method = u16::from_le_bytes(bytes[cursor + 10..cursor + 12].try_into().unwrap());
        assert_eq!(method, 0, "expected stored method 0");
        let expected_crc = u32::from_le_bytes(bytes[cursor + 16..cursor + 20].try_into().unwrap());
        let comp_size =
            u32::from_le_bytes(bytes[cursor + 20..cursor + 24].try_into().unwrap()) as usize;
        let uncomp_size =
            u32::from_le_bytes(bytes[cursor + 24..cursor + 28].try_into().unwrap()) as usize;
        assert_eq!(comp_size, uncomp_size);
        let name_len =
            u16::from_le_bytes(bytes[cursor + 28..cursor + 30].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(bytes[cursor + 30..cursor + 32].try_into().unwrap()) as usize;
        let comment_len =
            u16::from_le_bytes(bytes[cursor + 32..cursor + 34].try_into().unwrap()) as usize;
        let local_offset =
            u32::from_le_bytes(bytes[cursor + 42..cursor + 46].try_into().unwrap()) as usize;

        let name = std::str::from_utf8(&bytes[cursor + 46..cursor + 46 + name_len])
            .unwrap()
            .to_string();
        cursor += 46 + name_len + extra_len + comment_len;

        // Verify matching local file header
        assert_eq!(
            u32::from_le_bytes(bytes[local_offset..local_offset + 4].try_into().unwrap()),
            0x0403_4b50,
            "missing local header signature for {name}"
        );
        let lh_name_len = u16::from_le_bytes(
            bytes[local_offset + 26..local_offset + 28]
                .try_into()
                .unwrap(),
        ) as usize;
        let lh_extra_len = u16::from_le_bytes(
            bytes[local_offset + 28..local_offset + 30]
                .try_into()
                .unwrap(),
        ) as usize;
        let data_start = local_offset + 30 + lh_name_len + lh_extra_len;
        let data = &bytes[data_start..data_start + comp_size];

        assert_eq!(crc32_ieee(data), expected_crc, "CRC mismatch for {name}");
        entries.insert(name, data.to_vec());
    }
    assert_eq!(cursor, cd_offset + cd_size);
    entries
}

#[tokio::test]
async fn extension_zip_download_and_ui_instructions() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;

    let state = AppState::new(
        Arc::new(cfg),
        Arc::new(SecretBroker::new_in_memory()),
        Some(ADMIN_TOKEN.to_string()),
    )
    .with_profile_passphrase(Some("ext-test-pass".to_string()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. /ui includes extension download button and chrome://extensions instructions
    let ui_html = client
        .get(format!("{daemon}/ui"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ui_html.contains("/ui/browserd-extension.zip"));
    assert!(ui_html.contains("chrome://extensions"));
    assert!(ui_html.contains("Load unpacked"));

    // 2. GET /ui/browserd-extension.zip returns valid ZIP containing clean MV3 extension files
    let resp = client
        .get(format!("{daemon}/ui/browserd-extension.zip"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/zip")
    );
    assert!(resp
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("browserd-extension.zip"));

    let zip_bytes = resp.bytes().await.unwrap();
    // Never leaks admin token or secrets
    assert!(!String::from_utf8_lossy(&zip_bytes).contains(ADMIN_TOKEN));

    let entries = parse_and_verify_zip(&zip_bytes);
    for required in [
        "browserd-extension/manifest.json",
        "browserd-extension/popup.html",
        "browserd-extension/popup.js",
        "browserd-extension/options.html",
        "browserd-extension/options.js",
        "browserd-extension/styles.css",
        "browserd-extension/README.md",
        "browserd-extension/icons/icon16.png",
        "browserd-extension/icons/icon32.png",
        "browserd-extension/icons/icon48.png",
        "browserd-extension/icons/icon128.png",
    ] {
        assert!(entries.contains_key(required), "missing {required} in zip");
    }

    // Verify manifest.json is valid MV3 with required permissions
    let manifest: Value =
        serde_json::from_slice(&entries["browserd-extension/manifest.json"]).unwrap();
    assert_eq!(manifest["manifest_version"], 3);
    let perms: Vec<&str> = manifest["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(perms.contains(&"cookies"));
    assert!(perms.contains(&"activeTab"));
    assert!(perms.contains(&"storage"));
    let host_perms: Vec<&str> = manifest["host_permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(host_perms.contains(&"http://*/*"));
    assert!(host_perms.contains(&"https://*/*"));
    assert_eq!(manifest["action"]["default_popup"], "popup.html");
    assert_eq!(manifest["options_page"], "options.html");

    // Verify PNG magic bytes on icons
    for icon in [
        "browserd-extension/icons/icon16.png",
        "browserd-extension/icons/icon32.png",
        "browserd-extension/icons/icon48.png",
        "browserd-extension/icons/icon128.png",
    ] {
        assert!(
            entries[icon].starts_with(b"\x89PNG\r\n\x1a\n"),
            "{icon} is not a valid PNG"
        );
    }
}

#[tokio::test]
async fn admin_profiles_endpoint_and_extension_cookie_array_import() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.server.data_dir = dir.path().to_path_buf();
    cfg.defaults.engine = EngineMode::Http;

    let state = AppState::new(
        Arc::new(cfg),
        Arc::new(SecretBroker::new_in_memory()),
        Some(ADMIN_TOKEN.to_string()),
    )
    .with_profile_passphrase(Some("ext-profile-pass".to_string()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. GET /admin/profiles requires Bearer admin token
    assert_eq!(
        client
            .get(format!("{daemon}/admin/profiles"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let initial: Value = client
        .get(format!("{daemon}/admin/profiles"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(initial["profiles"], json!([]));

    // 2. Extension-style JSON array payload with httpOnly, secure, sameSite, expirationDate
    let secret_cookie = "ext-httponly-cookie-value-987654";
    let import_resp = client
        .post(format!("{daemon}/admin/cookies"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "origin": "https://app.example.com",
            "profile": "marketing",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/133.0.0.0",
            "cookies": [
                {
                    "name": "session_tok",
                    "value": secret_cookie,
                    "domain": ".example.com",
                    "path": "/",
                    "secure": true,
                    "httpOnly": true,
                    "sameSite": "lax",
                    "expirationDate": 1893456000.5
                },
                {
                    "name": "cf_clearance",
                    "value": "clearance-abc",
                    "domain": "app.example.com",
                    "path": "/",
                    "secure": true,
                    "httpOnly": true,
                    "sameSite": "no_restriction"
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::OK);
    let import_text = import_resp.text().await.unwrap();
    assert!(!import_text.contains(secret_cookie));
    let import_json: Value = serde_json::from_str(&import_text).unwrap();
    assert_eq!(import_json["ok"], true);
    assert_eq!(import_json["imported_count"], 2);
    assert_eq!(import_json["profile"], "marketing");

    // 3. GET /admin/profiles now lists "marketing" (metadata only, no cookie values)
    let after_raw = client
        .get(format!("{daemon}/admin/profiles"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!after_raw.contains(secret_cookie));
    let after: Value = serde_json::from_str(&after_raw).unwrap();
    assert_eq!(after["profiles"], json!(["marketing"]));
}
