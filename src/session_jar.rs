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
    /// `SameSite` attribute as reported by CDP (`Strict` / `Lax` / `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
    /// Host-only cookie (no `Domain` attribute). Defaults to `false` for legacy
    /// profiles / handoffs, which were always treated as domain cookies.
    #[serde(default)]
    pub host_only: bool,
}

fn default_path() -> String {
    "/".to_string()
}

#[derive(Serialize, Deserialize)]
struct ProfilePayload {
    version: u32,
    cookies: Vec<StoredCookie>,
    #[serde(default)]
    user_agent: Option<String>,
}

/// Shared session cookie jar implementing `reqwest::cookie::CookieStore`
/// with bidirectional CDP import/export and Argon2id + AES-256-GCM profile persistence.
pub struct SessionJar {
    inner: Jar,
    cookies: RwLock<HashMap<(String, String, String), StoredCookie>>,
    user_agent: RwLock<Option<String>>,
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
            user_agent: RwLock::new(None),
        }
    }

    pub fn user_agent(&self) -> Option<String> {
        self.user_agent.read().unwrap().clone()
    }

    pub fn set_user_agent(&self, ua: Option<String>) {
        let cleaned = ua.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        *self.user_agent.write().unwrap() = cleaned;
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
            user_agent: self.user_agent(),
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
    pub fn load_profile(data_dir: &Path, profile_name: &str, passphrase: &str) -> Result<Self> {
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
        jar.set_user_agent(payload.user_agent);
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
    Ok(data_dir
        .join("profiles")
        .join(format!("{profile_name}.enc")))
}

/// List existing encrypted profile names (metadata only — never reads or decrypts files).
pub fn list_profiles(data_dir: &Path) -> Vec<String> {
    let dir = data_dir.join("profiles");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("enc") {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            if validate_profile_name(stem).is_ok() {
                names.push(stem.to_string());
            }
        }
    }
    names.sort();
    names
}

/// Delete an encrypted named profile file (`<data_dir>/profiles/<name>.enc`).
/// Strictly validates the profile name and rejects symlinks on both the profiles
/// directory and target file. Returns `Ok(true)` if deleted, `Ok(false)` if absent.
pub fn delete_profile(data_dir: &Path, profile_name: &str) -> Result<bool> {
    validate_profile_name(profile_name)?;
    let dir = data_dir.join("profiles");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(BrowserError::SecurityViolation(
                    "profiles directory must be a regular directory (not a symlink)".to_string(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(BrowserError::Vault(format!(
                "inspect profiles dir failed: {e}"
            )));
        }
    }

    let path = dir.join(format!("{profile_name}.enc"));
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(BrowserError::Vault(format!("inspect profile failed: {e}")));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(BrowserError::SecurityViolation(format!(
            "refusing to delete symlink profile '{profile_name}'"
        )));
    }
    if !meta.is_file() {
        return Err(BrowserError::SecurityViolation(format!(
            "refusing to delete non-regular profile entry '{profile_name}'"
        )));
    }
    std::fs::remove_file(&path)
        .map_err(|e| BrowserError::Vault(format!("delete profile failed: {e}")))?;
    Ok(true)
}

#[derive(Deserialize)]
struct JsonCookieInput {
    name: String,
    value: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    secure: Option<bool>,
    #[serde(default, alias = "httpOnly")]
    http_only: Option<bool>,
    #[serde(default, alias = "expirationDate")]
    expires: Option<f64>,
    #[serde(default, alias = "sameSite")]
    same_site: Option<String>,
    #[serde(default, alias = "hostOnly")]
    host_only: Option<bool>,
}

/// Normalize Chrome extension / CDP / Cookie-Editor `sameSite` spellings to CDP's.
pub fn normalize_same_site(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "strict" => Some("Strict".to_string()),
        "lax" => Some("Lax".to_string()),
        "none" | "no_restriction" => Some("None".to_string()),
        _ => None,
    }
}

/// Parse cookies from any of 3 formats:
/// 1. JSON array of cookie objects (Cookie-Editor / EditThisCookie / CDP)
/// 2. Netscape `cookies.txt` tab-separated lines
/// 3. Raw `Cookie:` header string (e.g. `cf_clearance=abc; sid=123`)
pub fn parse_cookies_input(raw: &str, origin: &str) -> Result<Vec<StoredCookie>> {
    let parsed_origin = Url::parse(origin.trim())
        .map_err(|e| BrowserError::InvalidUrl(format!("invalid origin '{origin}': {e}")))?;
    let default_domain = parsed_origin
        .host_str()
        .ok_or_else(|| BrowserError::InvalidUrl(format!("origin '{origin}' has no host")))?
        .to_ascii_lowercase();
    let default_secure = parsed_origin.scheme().eq_ignore_ascii_case("https");

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BrowserError::InvalidAction {
            ref_id: "cookies".to_string(),
            reason: "cookie input is empty".to_string(),
        });
    }

    // Format 1: JSON array
    if trimmed.starts_with('[') {
        let items: Vec<JsonCookieInput> =
            serde_json::from_str(trimmed).map_err(|e| BrowserError::InvalidAction {
                ref_id: "cookies".to_string(),
                reason: format!("invalid JSON cookie array: {e}"),
            })?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let name = item.name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            // Chrome/CDP encode host-only cookies as a domain without a leading dot.
            let host_only = item.host_only.unwrap_or_else(|| {
                item.domain
                    .as_deref()
                    .map(|d| !d.trim().is_empty() && !d.trim().starts_with('.'))
                    .unwrap_or(true)
            });
            let domain = item
                .domain
                .as_deref()
                .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| default_domain.clone());
            let path = item
                .path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .unwrap_or("/")
                .to_string();
            out.push(StoredCookie {
                name,
                value: item.value,
                domain,
                path,
                secure: item.secure.unwrap_or(default_secure),
                http_only: item.http_only.unwrap_or(false),
                expires: item.expires.filter(|&e| e > 0.0).map(|e| e as i64),
                same_site: item.same_site.as_deref().and_then(normalize_same_site),
                host_only,
            });
        }
        if out.is_empty() {
            return Err(BrowserError::InvalidAction {
                ref_id: "cookies".to_string(),
                reason: "JSON cookie array contained no valid cookies".to_string(),
            });
        }
        return Ok(out);
    }

    // Format 2: Netscape cookies.txt (7 tab-separated columns)
    let looks_netscape = trimmed.lines().any(|line| {
        let l = line.trim();
        !l.is_empty()
            && (!l.starts_with('#') || l.starts_with("#HttpOnly_"))
            && l.split('\t').count() >= 7
    });
    if looks_netscape {
        let mut out = Vec::new();
        for line in trimmed.lines() {
            let mut l = line.trim();
            if l.is_empty() {
                continue;
            }
            let mut http_only = false;
            if let Some(rest) = l.strip_prefix("#HttpOnly_") {
                http_only = true;
                l = rest;
            } else if l.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = l.split('\t').collect();
            if cols.len() < 7 {
                continue;
            }
            let domain = cols[0].trim().trim_start_matches('.').to_ascii_lowercase();
            let path = cols[2].trim();
            let secure = cols[3].trim().eq_ignore_ascii_case("true");
            let expires = cols[4].trim().parse::<i64>().ok().filter(|&e| e > 0);
            let name = cols[5].trim();
            let value = cols[6].trim();
            if name.is_empty() {
                continue;
            }
            out.push(StoredCookie {
                name: name.to_string(),
                value: value.to_string(),
                domain: if domain.is_empty() {
                    default_domain.clone()
                } else {
                    domain
                },
                path: if path.is_empty() {
                    "/".to_string()
                } else {
                    path.to_string()
                },
                secure,
                http_only,
                expires,
                same_site: None,
                host_only: false,
            });
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    // Format 3: Raw `Cookie:` header string (optional leading `Cookie:` prefix)
    let stripped = trimmed
        .strip_prefix("Cookie:")
        .or_else(|| trimmed.strip_prefix("cookie:"))
        .unwrap_or(trimmed)
        .trim();

    let mut out = Vec::new();
    for pair in stripped.split(';') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            let name = k.trim();
            let value = v.trim();
            if !name.is_empty() {
                out.push(StoredCookie {
                    name: name.to_string(),
                    value: value.to_string(),
                    domain: default_domain.clone(),
                    path: "/".to_string(),
                    secure: default_secure,
                    http_only: false,
                    expires: None,
                    same_site: None,
                    host_only: false,
                });
            }
        }
    }

    if out.is_empty() {
        return Err(BrowserError::InvalidAction {
            ref_id: "cookies".to_string(),
            reason:
                "could not parse any cookies (expected Cookie header, JSON array, or cookies.txt)"
                    .to_string(),
        });
    }

    Ok(out)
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
        same_site: None,
        host_only: false,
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
            same_site: None,
            host_only: false,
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
        let loaded =
            SessionJar::load_profile(dir.path(), "work_profile", "master-passphrase").unwrap();
        let exported = loaded.export_cookies();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].name, "session_id");
        assert_eq!(exported[0].value, "super-secret-cookie-val-999");

        // Verify reqwest CookieStore immediately sends the loaded cookie
        let url = Url::parse("http://app.example.com/dashboard").unwrap();
        let hdr = loaded.cookies(&url).unwrap();
        assert!(hdr
            .to_str()
            .unwrap()
            .contains("session_id=super-secret-cookie-val-999"));

        // Wrong passphrase must fail
        assert!(SessionJar::load_profile(dir.path(), "work_profile", "wrong-pass").is_err());

        // Path traversal profile name must be rejected
        assert!(jar
            .save_profile(dir.path(), "../escape", "master-passphrase")
            .is_err());
    }
}
