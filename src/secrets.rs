use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use chrono::{DateTime, Utc};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{BrowserError, Result};

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretKind {
    Password,
    Totp,
}

/// Public, non-sensitive metadata safe to expose to LLMs and API clients.
/// NEVER includes the secret plaintext or TOTP seed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretMetadata {
    pub handle: String,
    pub kind: SecretKind,
    pub allowed_origins: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub ephemeral: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// Wrapper for resolved secret plaintext that zeroizes on drop and never logs its value.
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct SecretEntry {
    handle: String,
    kind: SecretKind,
    value: String,
    allowed_origins: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    ephemeral: bool,
    #[serde(default)]
    profile: Option<String>,
}

impl Drop for SecretEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl SecretEntry {
    fn metadata(&self) -> SecretMetadata {
        SecretMetadata {
            handle: self.handle.clone(),
            kind: self.kind,
            allowed_origins: self.allowed_origins.clone(),
            expires_at: self.expires_at,
            ephemeral: self.ephemeral,
            profile: self.profile.clone(),
        }
    }

    fn is_expired(&self) -> bool {
        self.expires_at
            .map(|exp| Utc::now() >= exp)
            .unwrap_or(false)
    }
}

#[derive(Serialize, Deserialize)]
struct VaultEnvelope {
    version: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize)]
struct VaultPayload {
    entries: Vec<SecretEntry>,
}

struct VaultPersistence {
    path: PathBuf,
    passphrase: Zeroizing<String>,
}

/// Origin-bound zero-leak secret and TOTP broker.
pub struct SecretBroker {
    entries: RwLock<HashMap<String, SecretEntry>>,
    vault: Option<VaultPersistence>,
}

impl SecretBroker {
    /// Create an in-memory-only broker (no on-disk vault).
    pub fn new_in_memory() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            vault: None,
        }
    }

    /// Create or open an encrypted on-disk vault using Argon2id + AES-256-GCM.
    pub fn open_vault(path: PathBuf, passphrase: String) -> Result<Self> {
        let persistence = VaultPersistence {
            path: path.clone(),
            passphrase: Zeroizing::new(passphrase),
        };

        let mut map = HashMap::new();
        if path.exists() {
            let entries = load_vault_entries(&path, persistence.passphrase.as_str())?;
            for entry in entries {
                map.insert(entry.handle.clone(), entry);
            }
        }

        Ok(Self {
            entries: RwLock::new(map),
            vault: Some(persistence),
        })
    }

    /// Return the configured vault passphrase (if any), used to encrypt persistent session profiles.
    pub fn encryption_passphrase(&self) -> Option<&str> {
        self.vault.as_ref().map(|v| v.passphrase.as_str())
    }

    /// Add or update a secret entry.
    /// Every secret MUST have at least one valid `allowed_origins` entry.
    pub fn put_secret(
        &self,
        handle: String,
        kind: SecretKind,
        value: String,
        allowed_origins: Vec<String>,
        expires_at: Option<DateTime<Utc>>,
        ephemeral: bool,
    ) -> Result<SecretMetadata> {
        self.put_secret_for_profile(
            handle,
            kind,
            value,
            allowed_origins,
            expires_at,
            ephemeral,
            None,
        )
    }

    /// Add or update a secret entry optionally scoped to a named profile.
    #[allow(clippy::too_many_arguments)]
    pub fn put_secret_for_profile(
        &self,
        handle: String,
        kind: SecretKind,
        value: String,
        allowed_origins: Vec<String>,
        expires_at: Option<DateTime<Utc>>,
        ephemeral: bool,
        profile: Option<String>,
    ) -> Result<SecretMetadata> {
        let handle = normalize_handle(&handle).0.to_string();
        if handle.is_empty() {
            return Err(BrowserError::SecurityViolation(
                "secret handle must not be empty".to_string(),
            ));
        }
        if value.is_empty() {
            return Err(BrowserError::SecurityViolation(
                "secret value must not be empty".to_string(),
            ));
        }
        if allowed_origins.is_empty() {
            return Err(BrowserError::SecurityViolation(
                "every secret must specify at least one allowed_origin".to_string(),
            ));
        }

        let mut canonical_origins = Vec::with_capacity(allowed_origins.len());
        for origin in &allowed_origins {
            let canon = canonical_origin_str(origin)?;
            if !canonical_origins.contains(&canon) {
                canonical_origins.push(canon);
            }
        }

        let normalized_value = if kind == SecretKind::Totp {
            // Accept either raw Base32 seed OR full `otpauth://totp/...?...secret=BASE32...` URI
            let seed = extract_totp_seed(&value)?;
            decode_totp_seed(&seed)?;
            seed
        } else {
            value
        };

        let clean_profile = profile
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty());

        let entry = SecretEntry {
            handle: handle.clone(),
            kind,
            value: normalized_value,
            allowed_origins: canonical_origins,
            expires_at,
            ephemeral,
            profile: clean_profile,
        };
        let meta = entry.metadata();

        {
            let mut guard = self.entries.write().unwrap();
            guard.insert(handle, entry);
            if !ephemeral {
                self.persist_locked(&guard)?;
            }
        }

        Ok(meta)
    }

    /// Delete a secret by handle. Returns true if it existed.
    pub fn delete_secret(&self, handle: &str) -> Result<bool> {
        let (norm, _) = normalize_handle(handle);
        let mut guard = self.entries.write().unwrap();
        let removed = guard.remove(norm).is_some();
        if removed {
            self.persist_locked(&guard)?;
        }
        Ok(removed)
    }

    /// Look up non-sensitive metadata for a single handle (normalizing `$secret:` / `$totp:` prefixes).
    pub fn get_metadata(&self, handle: &str) -> Option<SecretMetadata> {
        let (norm, _) = normalize_handle(handle);
        let guard = self.entries.read().unwrap();
        guard
            .get(norm)
            .filter(|e| !e.is_expired())
            .map(SecretEntry::metadata)
    }

    /// List non-sensitive metadata for all non-expired secrets.
    pub fn list_metadata(&self) -> Vec<SecretMetadata> {
        let guard = self.entries.read().unwrap();
        let mut items: Vec<SecretMetadata> = guard
            .values()
            .filter(|e| !e.is_expired())
            .map(SecretEntry::metadata)
            .collect();
        items.sort_by(|a, b| a.handle.cmp(&b.handle));
        items
    }

    /// 3-Guard Origin-Bound Injection Check:
    /// 1. Secret exists and is not expired.
    /// 2. `current_page_origin` matches `allowed_origins`.
    /// 3. If `form_action_origin` is provided, it ALSO matches `allowed_origins`.
    pub fn resolve_for_fill(
        &self,
        handle: &str,
        current_page_origin: &str,
        form_action_origin: Option<&str>,
    ) -> Result<SecretValue> {
        let (norm_handle, expected_kind) = normalize_handle(handle);
        let page_origin = canonical_origin_str(current_page_origin)?;
        let action_origin = match form_action_origin {
            Some(a) => Some(canonical_origin_str(a)?),
            None => None,
        };

        let guard = self.entries.read().unwrap();

        // Guard 1: Exists & not expired
        let entry = guard
            .get(norm_handle)
            .ok_or_else(|| BrowserError::SecretNotFound(norm_handle.to_string()))?;

        if entry.is_expired() {
            return Err(BrowserError::SecretExpired(norm_handle.to_string()));
        }

        if let Some(expected) = expected_kind {
            if entry.kind != expected {
                return Err(BrowserError::SecurityViolation(format!(
                    "secret '{}' kind mismatch: expected {:?}",
                    norm_handle, expected
                )));
            }
        }

        // Guard 2: Current page origin must be in allowed_origins
        if !entry.allowed_origins.iter().any(|o| o == &page_origin) {
            return Err(BrowserError::SecurityViolation(format!(
                "blocked fill_secret('{}'): page origin '{}' is not in allowed_origins {:?}",
                norm_handle, page_origin, entry.allowed_origins
            )));
        }

        // Guard 3: Form action origin (if present) must ALSO be in allowed_origins
        if let Some(ref action_orig) = action_origin {
            if !entry.allowed_origins.iter().any(|o| o == action_orig) {
                return Err(BrowserError::SecurityViolation(format!(
                    "blocked fill_secret('{}'): form action origin '{}' is not in allowed_origins {:?}",
                    norm_handle, action_orig, entry.allowed_origins
                )));
            }
        }

        match entry.kind {
            SecretKind::Password => Ok(SecretValue::new(entry.value.clone())),
            SecretKind::Totp => {
                let code = generate_totp_now(&entry.value)?;
                Ok(SecretValue::new(code))
            }
        }
    }

    /// Build a `SecretScrubber` snapshot of all currently active secrets (including live TOTP codes).
    pub fn scrubber(&self) -> SecretScrubber {
        let guard = self.entries.read().unwrap();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut needles: Vec<String> = Vec::new();
        for entry in guard.values() {
            if entry.is_expired() {
                continue;
            }
            push_scrub_variants(&mut needles, &entry.value);

            if entry.kind == SecretKind::Totp {
                // Scrub TOTP codes for previous, current, and next 30-second windows
                for offset in [-30i64, 0, 30] {
                    let ts = (now_secs as i64 + offset).max(0) as u64;
                    if let Ok(code) = generate_totp_at(&entry.value, ts) {
                        push_scrub_variants(&mut needles, &code);
                    }
                }
            }
        }

        // Longest needles first so partial overlaps don't leave fragments
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();

        SecretScrubber { needles }
    }

    pub fn scrub_str(&self, input: &str) -> String {
        self.scrubber().scrub(input)
    }

    pub fn scrub_json(&self, value: &mut serde_json::Value) {
        self.scrubber().scrub_json(value);
    }

    fn persist_locked(&self, entries: &HashMap<String, SecretEntry>) -> Result<()> {
        let Some(ref vault) = self.vault else {
            return Ok(());
        };
        let persistent: Vec<SecretEntry> = entries
            .values()
            .filter(|e| !e.ephemeral && !e.is_expired())
            .cloned()
            .collect();
        save_vault_entries(&vault.path, vault.passphrase.as_str(), &persistent)
    }
}

/// Scrubs raw, URL-encoded, and Base64-encoded secret variants from outbound text & JSON.
pub struct SecretScrubber {
    needles: Vec<String>,
}

impl SecretScrubber {
    pub fn scrub(&self, input: &str) -> String {
        if self.needles.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut out = input.to_string();
        for needle in &self.needles {
            if out.contains(needle.as_str()) {
                out = out.replace(needle.as_str(), "[REDACTED]");
            }
        }
        out
    }

    pub fn scrub_json(&self, value: &mut serde_json::Value) {
        if self.needles.is_empty() {
            return;
        }
        match value {
            serde_json::Value::String(s) => {
                *s = self.scrub(s);
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    self.scrub_json(item);
                }
            }
            serde_json::Value::Object(map) => {
                for v in map.values_mut() {
                    self.scrub_json(v);
                }
            }
            _ => {}
        }
    }
}

fn push_scrub_variants(out: &mut Vec<String>, secret: &str) {
    if secret.len() < 4 {
        return;
    }
    out.push(secret.to_string());

    let url_enc = urlencoding::encode(secret);
    if url_enc.as_ref() != secret {
        out.push(url_enc.into_owned());
    }

    let b64_std = B64_STD.encode(secret.as_bytes());
    out.push(b64_std);

    let b64_url = B64_URL.encode(secret.as_bytes());
    out.push(b64_url);
}

fn normalize_handle(handle: &str) -> (&str, Option<SecretKind>) {
    if let Some(rest) = handle.strip_prefix("$secret:") {
        (rest.trim(), Some(SecretKind::Password))
    } else if let Some(rest) = handle.strip_prefix("$totp:") {
        (rest.trim(), Some(SecretKind::Totp))
    } else {
        (handle.trim(), None)
    }
}

/// Canonicalize a `Url` to `scheme://host` or `scheme://host:port` (omitting default ports).
pub fn canonical_origin(url: &Url) -> Result<String> {
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(BrowserError::InvalidUrl(format!(
            "unsupported scheme for origin: {scheme}"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| BrowserError::InvalidUrl("URL has no host".to_string()))?
        .to_ascii_lowercase();
    let port = url.port();
    match (scheme.as_str(), port) {
        ("http", None | Some(80)) | ("https", None | Some(443)) => Ok(format!("{scheme}://{host}")),
        (_, Some(p)) => Ok(format!("{scheme}://{host}:{p}")),
        (_, None) => Ok(format!("{scheme}://{host}")),
    }
}

pub fn canonical_origin_str(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw)
        .map_err(|e| BrowserError::InvalidUrl(format!("invalid origin '{raw}': {e}")))?;
    canonical_origin(&parsed)
}

/// Extract a Base32 TOTP seed from either a raw Base32 string or an `otpauth://totp/...?secret=...` URI.
pub fn extract_totp_seed(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed = Url::parse(trimmed)
            .map_err(|e| BrowserError::Vault(format!("invalid otpauth URI: {e}")))?;
        for (k, v) in parsed.query_pairs() {
            if k.eq_ignore_ascii_case("secret") && !v.trim().is_empty() {
                return Ok(v.trim().to_string());
            }
        }
        return Err(BrowserError::Vault(
            "otpauth URI is missing required 'secret' query parameter".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn decode_totp_seed(seed: &str) -> Result<Vec<u8>> {
    let cleaned: String = seed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(BrowserError::Vault("empty TOTP seed".to_string()));
    }
    BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| BrowserError::Vault(format!("invalid Base32 TOTP seed: {e}")))
}

/// RFC 6238 TOTP (HMAC-SHA1, 30-second time step, 6 digits).
pub fn generate_totp_at(seed: &str, unix_secs: u64) -> Result<String> {
    let key = decode_totp_seed(seed)?;
    let counter = unix_secs / 30;
    let counter_bytes = counter.to_be_bytes();

    let mut mac = <HmacSha1 as Mac>::new_from_slice(&key)
        .map_err(|e| BrowserError::Vault(format!("HMAC key error: {e}")))?;
    mac.update(&counter_bytes);
    let hash = mac.finalize().into_bytes();

    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let otp = binary % 1_000_000;
    Ok(format!("{otp:06}"))
}

pub fn generate_totp_now(seed: &str) -> Result<String> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| BrowserError::Internal(format!("system clock error: {e}")))?
        .as_secs();
    generate_totp_at(seed, now_secs)
}

fn derive_vault_key(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| BrowserError::Vault(format!("Argon2id key derivation failed: {e}")))?;
    Ok(key)
}

/// Encrypt arbitrary plaintext bytes using Argon2id + AES-256-GCM (random salt & nonce).
pub fn encrypt_bytes(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| BrowserError::Vault(format!("cipher init failed: {e}")))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| BrowserError::Vault(format!("encryption failed: {e}")))?;

    let envelope = VaultEnvelope {
        version: 1,
        salt: B64_STD.encode(salt),
        nonce: B64_STD.encode(nonce_bytes),
        ciphertext: B64_STD.encode(ciphertext),
    };
    serde_json::to_vec_pretty(&envelope)
        .map_err(|e| BrowserError::Vault(format!("encode envelope failed: {e}")))
}

/// Decrypt an Argon2id + AES-256-GCM envelope produced by `encrypt_bytes`.
pub fn decrypt_bytes(encoded: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>> {
    let envelope: VaultEnvelope = serde_json::from_slice(encoded)
        .map_err(|e| BrowserError::Vault(format!("invalid encrypted envelope: {e}")))?;
    if envelope.version != 1 {
        return Err(BrowserError::Vault(format!(
            "unsupported envelope version: {}",
            envelope.version
        )));
    }

    let salt = B64_STD
        .decode(&envelope.salt)
        .map_err(|e| BrowserError::Vault(format!("invalid salt: {e}")))?;
    let nonce_bytes = B64_STD
        .decode(&envelope.nonce)
        .map_err(|e| BrowserError::Vault(format!("invalid nonce: {e}")))?;
    let ciphertext = B64_STD
        .decode(&envelope.ciphertext)
        .map_err(|e| BrowserError::Vault(format!("invalid ciphertext: {e}")))?;

    let key = derive_vault_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| BrowserError::Vault(format!("cipher init failed: {e}")))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|_| {
            BrowserError::Vault(
                "decryption failed (wrong passphrase or corrupted file)".to_string(),
            )
        })?;
    Ok(Zeroizing::new(plaintext))
}

fn save_vault_entries(path: &Path, passphrase: &str, entries: &[SecretEntry]) -> Result<()> {
    let payload = VaultPayload {
        entries: entries.to_vec(),
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|e| BrowserError::Vault(format!("serialize vault failed: {e}")))?,
    );
    let encoded = encrypt_bytes(plaintext.as_slice(), passphrase)?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| BrowserError::Vault(format!("create vault dir failed: {e}")))?;
        }
    }

    let tmp_path = path.with_extension("tmp");
    std::fs::write(&tmp_path, encoded)
        .map_err(|e| BrowserError::Vault(format!("write vault temp file failed: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    std::fs::rename(&tmp_path, path)
        .map_err(|e| BrowserError::Vault(format!("atomic vault rename failed: {e}")))?;

    Ok(())
}

fn load_vault_entries(path: &Path, passphrase: &str) -> Result<Vec<SecretEntry>> {
    let raw = std::fs::read(path)
        .map_err(|e| BrowserError::Vault(format!("read vault file failed: {e}")))?;
    let plaintext = decrypt_bytes(&raw, passphrase)?;
    let payload: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| BrowserError::Vault(format!("corrupted vault payload: {e}")))?;
    Ok(payload.entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_totp_sha1_vector() {
        // RFC 6238 / RFC 4226 test secret: ASCII "12345678901234567890"
        // Base32("12345678901234567890") = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        // At t = 59s (counter = 1), 8-digit TOTP is 94287082 -> 6-digit is 287082
        let code = generate_totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
        assert_eq!(code, "287082");
    }

    #[test]
    fn vault_roundtrip_and_wrong_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("secrets.vault.json");

        {
            let broker =
                SecretBroker::open_vault(vault_path.clone(), "correct-horse".into()).unwrap();
            broker
                .put_secret(
                    "gh_pass".into(),
                    SecretKind::Password,
                    "s3cr3t-pw!".into(),
                    vec!["https://github.com:443".into()],
                    None,
                    false,
                )
                .unwrap();
        }

        // Reopen with correct passphrase
        let reopened =
            SecretBroker::open_vault(vault_path.clone(), "correct-horse".into()).unwrap();
        let val = reopened
            .resolve_for_fill("gh_pass", "https://github.com", Some("https://github.com"))
            .unwrap();
        assert_eq!(val.expose(), "s3cr3t-pw!");

        // Wrong passphrase must fail
        let bad = SecretBroker::open_vault(vault_path, "wrong-pass".into());
        assert!(bad.is_err());
    }

    #[test]
    fn scrubber_redacts_raw_urlencoded_and_base64() {
        let broker = SecretBroker::new_in_memory();
        broker
            .put_secret(
                "api_pw".into(),
                SecretKind::Password,
                "p@ss word/123!".into(),
                vec!["https://example.com".into()],
                None,
                true,
            )
            .unwrap();

        let raw = "p@ss word/123!";
        let url_enc = urlencoding::encode(raw);
        let b64 = B64_STD.encode(raw.as_bytes());
        let text = format!("raw={raw} url={url_enc} b64={b64}");

        let scrubbed = broker.scrub_str(&text);
        assert!(!scrubbed.contains(raw));
        assert!(!scrubbed.contains(url_enc.as_ref()));
        assert!(!scrubbed.contains(&b64));
        assert_eq!(scrubbed, "raw=[REDACTED] url=[REDACTED] b64=[REDACTED]");
    }
}
