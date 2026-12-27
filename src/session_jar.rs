use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use reqwest::cookie::{CookieStore, Jar};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::backend::CookieInfo;
use crate::error::{BrowserError, Result};
use crate::secrets::{decrypt_bytes, encrypt_bytes};

/// Portable cookie representation shared between Tier-0 (`reqwest`),
/// Tier-1 (Lightpanda CDP), and encrypted on-disk session profiles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub expires: Option<i64>,
}

fn default_path() -> String {
    "/".to_string()
}

#[derive(Serialize, Deserialize)]
struct ProfilePayload {
    version: u32,
    cookies: Vec<StoredCookie>,
}

/// Shared session cookie jar implementing `reqwest::cookie::CookieStore`
/// with bidirectional CDP import/export and Argon2id + AES-256-GCM profile persistence.
pub struct SessionJar {
    inner: Jar,
    cookies: RwLock<HashMap<(String, String, String), StoredCookie>>,
}

impl Default for SessionJar {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionJar {
    pub fn new() -> Self {
        Self {
            inner: Jar::default(),
            cookies: RwLock::new(HashMap::new()),
        }
    }

    /// Return non-sensitive cookie metadata (name + domain only).
    pub fn list_info(&self) -> Vec<CookieInfo> {
        let guard = self.cookies.read().unwrap();
        let mut list: Vec<CookieInfo> = guard
            .values()
            .map(|c| CookieInfo {
                name: c.name.clone(),
                domain: c.domain.clone(),
            })
            .collect();
        list.sort_by(|a, b| a.domain.cmp(&b.domain).then_with(|| a.name.cmp(&b.name)));
        list.dedup_by(|a, b| a.domain == b.domain && a.name == b.name);
        list
    }

    /// Export all cookies for CDP `Network.setCookies` or encrypted disk persistence.
    pub fn export_cookies(&self) -> Vec<StoredCookie> {
        let guard = self.cookies.read().unwrap();
        let mut out: Vec<StoredCookie> = guard.values().cloned().collect();
        out.sort_by(|a, b| {
            a.domain
                .cmp(&b.domain)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }

    /// Import cookies (from CDP `Network.getAllCookies` or encrypted disk profile)
    /// into both the structured store and the `reqwest::cookie::Jar`.
    pub fn import_cookies(&self, incoming: Vec<StoredCookie>) {
        let mut guard = self.cookies.write().unwrap();
        for cookie in incoming {
            if cookie.name.is_empty() || cookie.domain.is_empty() {
                continue;
            }
            let domain = cookie.domain.trim_start_matches('.').to_ascii_lowercase();
            let path = if cookie.path.is_empty() {
                "/".to_string()
            } else {
                cookie.path.clone()
            };

            let mut header = format!("{}={}; Path={}", cookie.name, cookie.value, path);
            if cookie.secure {
                header.push_str("; Secure");
            }
            if cookie.http_only {
                header.push_str("; HttpOnly");
            }

            let scheme = if cookie.secure { "https" } else { "http" };
            if let Ok(url) = Url::parse(&format!("{scheme}://{domain}{path}")) {
                self.inner.add_cookie_str(&header, &url);
            }

            let key = (domain.clone(), path.clone(), cookie.name.clone());
            guard.insert(
                key,
                StoredCookie {
                    domain,
                    path,
                    ..cookie
                },
            );
        }
    }

    /// Persist this session jar to `<data_dir>/profiles/<profile_name>.enc`
    /// encrypted with Argon2id + AES-256-GCM.
    pub fn save_profile(
        &self,
        data_dir: &Path,
        profile_name: &str,
        passphrase: &str,
    ) -> Result<PathBuf> {
        let path = profile_file_path(data_dir, profile_name)?;
        let payload = ProfilePayload {
            version: 1,
            cookies: self.export_cookies(),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| BrowserError::Vault(format!("serialize profile failed: {e}")))?,
        );
        let encoded = encrypt_bytes(plaintext.as_slice(), passphrase)?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| BrowserError::Vault(format!("create profiles dir failed: {e}")))?;
        }

        let tmp = path.with_extension("enc.tmp");
        std::fs::write(&tmp, encoded)
            .map_err(|e| BrowserError::Vault(format!("write profile temp file failed: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }

        std::fs::rename(&tmp, &path)
            .map_err(|e| BrowserError::Vault(format!("atomic profile rename failed: {e}")))?;

        Ok(path)
    }

    /// Load an encrypted named profile from `<data_dir>/profiles/<profile_name>.enc`.
    /// If the profile does not exist yet, returns a fresh empty `SessionJar`.
    pub fn load_profile(
        data_dir: &Path,
        profile_name: &str,
        passphrase: &str,
    ) -> Result<Self> {
        let path = profile_file_path(data_dir, profile_name)?;
        let jar = Self::new();
        if !path.exists() {
            return Ok(jar);
        }

        let raw = std::fs::read(&path)
            .map_err(|e| BrowserError::Vault(format!("read profile failed: {e}")))?;
        let plaintext = decrypt_bytes(&raw, passphrase)?;
        let payload: ProfilePayload = serde_json::from_slice(&plaintext)
            .map_err(|e| BrowserError::Vault(format!("corrupted profile payload: {e}")))?;
        if payload.version != 1 {
            return Err(BrowserError::Vault(format!(
                "unsupported profile version: {}",
                payload.version
            )));
        }

        jar.import_cookies(payload.cookies);
        Ok(jar)
    }
}

impl CookieStore for SessionJar {
    fn set_cookies(&self, cookie_headers: &mut dyn Iterator<Item = &HeaderValue>, url: &Url) {
        let default_host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let collected: Vec<HeaderValue> = cookie_headers.cloned().collect();

        {
            let mut guard = self.cookies.write().unwrap();
            for hv in &collected {
                if let Ok(raw) = hv.to_str() {
                    if let Some(parsed) = parse_set_cookie(raw, &default_host) {
                        let key = (
                            parsed.domain.clone(),
                            parsed.path.clone(),
                            parsed.name.clone(),
                        );
                        guard.insert(key, parsed);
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

pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(BrowserError::SecurityViolation(
            "profile name must be 1..=64 characters".to_string(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(BrowserError::SecurityViolation(format!(
            "invalid profile name '{name}': only ASCII alphanumeric, '-' and '_' allowed"
        )));
    }
    Ok(())
}

pub fn profile_file_path(data_dir: &Path, profile_name: &str) -> Result<PathBuf> {
    validate_profile_name(profile_name)?;
    Ok(data_dir.join("profiles").join(format!("{profile_name}.enc")))
}

fn parse_set_cookie(raw: &str, default_host: &str) -> Option<StoredCookie> {
    let mut parts = raw.split(';');
    let first = parts.next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim().to_string();
    let value = value.trim().to_string();
    if name.is_empty() {
        return None;
    }

    let mut domain = default_host.to_string();
    let mut path = "/".to_string();
    let mut secure = false;
    let mut http_only = false;

    for attr in parts {
        let attr = attr.trim();
        if attr.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if attr.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if let Some((k, v)) = attr.split_once('=') {
            if k.trim().eq_ignore_ascii_case("domain") {
                let d = v.trim().trim_start_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    domain = d;
                }
            } else if k.trim().eq_ignore_ascii_case("path") {
                let p = v.trim();
                if !p.is_empty() {
                    path = p.to_string();
                }
            }
        }
    }

    Some(StoredCookie {
        name,
        value,
        domain,
        path,
        secure,
        http_only,
        expires: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_profile_roundtrip_and_no_plaintext_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let jar = SessionJar::new();
        jar.import_cookies(vec![StoredCookie {
            name: "session_id".into(),
            value: "super-secret-cookie-val-999".into(),
            domain: "app.example.com".into(),
            path: "/".into(),
            secure: false,
            http_only: true,
            expires: None,
        }]);

        let saved_path = jar
            .save_profile(dir.path(), "work_profile", "master-passphrase")
            .unwrap();
        assert!(saved_path.exists());

        // Verify disk file is encrypted ciphertext, NOT plaintext cookies
        let disk_raw = std::fs::read_to_string(&saved_path).unwrap();
        assert!(!disk_raw.contains("super-secret-cookie-val-999"));
        assert!(!disk_raw.contains("app.example.com"));
        assert!(!disk_raw.contains("session_id"));

        // Reload with correct passphrase
        let loaded = SessionJar::load_profile(dir.path(), "work_profile", "master-passphrase")
            .unwrap();
        let exported = loaded.export_cookies();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].name, "session_id");
        assert_eq!(exported[0].value, "super-secret-cookie-val-999");

        // Verify reqwest CookieStore immediately sends the loaded cookie
        let url = Url::parse("http://app.example.com/dashboard").unwrap();
        let hdr = loaded.cookies(&url).unwrap();
        assert!(hdr.to_str().unwrap().contains("session_id=super-secret-cookie-val-999"));

        // Wrong passphrase must fail
        assert!(SessionJar::load_profile(dir.path(), "work_profile", "wrong-pass").is_err());

        // Path traversal profile name must be rejected
        assert!(jar.save_profile(dir.path(), "../escape", "master-passphrase").is_err());
    }
}
