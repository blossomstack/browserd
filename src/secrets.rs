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

/// Public, non-sensitive passkey metadata safe to expose to LLMs, `/ui`, and admin APIs.
/// NEVER includes `private_key_pkcs8`, `credential_id`, or `user_handle`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyMetadata {
    pub id: String,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub sign_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_eligibility: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_state: Option<bool>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// Internal credential material for CDP `WebAuthn.addCredential`.
/// Private key bytes are zeroized on drop and redacted in `Debug`.
pub struct PasskeyCredentialMaterial {
    pub id: String,
    pub rp_id: String,
    pub credential_id_b64: String,
    pub credential_id_key: String,
    pub private_key_pkcs8_b64: Zeroizing<String>,
    pub user_handle_b64: Option<String>,
    pub sign_count: u32,
    pub backup_eligibility: Option<bool>,
    pub backup_state: Option<bool>,
    pub profile: Option<String>,
}

impl fmt::Debug for PasskeyCredentialMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyCredentialMaterial")
            .field("id", &self.id)
            .field("rp_id", &self.rp_id)
            .field("credential_id_b64", &"[REDACTED]")
            .field("private_key_pkcs8_b64", &"[REDACTED]")
            .field(
                "user_handle_b64",
                &self.user_handle_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sign_count", &self.sign_count)
            .field("backup_eligibility", &self.backup_eligibility)
            .field("backup_state", &self.backup_state)
            .field("profile", &self.profile)
            .finish()
    }
}

/// Encrypted-at-rest passkey record stored inside the vault payload.
#[derive(Clone, Serialize, Deserialize)]
struct PasskeyEntry {
    id: String,
    rp_id: String,
    /// Canonical base64url (no-pad) credential ID.
    credential_id: String,
    /// Standard base64 PKCS#8 DER private key bytes (zeroized on drop, never exposed).
    private_key_pkcs8: String,
    /// Optional base64url (no-pad) user handle bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default)]
    sign_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_eligibility: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_state: Option<bool>,
    created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
}

impl Drop for PasskeyEntry {
    fn drop(&mut self) {
        self.private_key_pkcs8.zeroize();
    }
}

impl fmt::Debug for PasskeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyEntry")
            .field("id", &self.id)
            .field("rp_id", &self.rp_id)
            .field("credential_id", &"[REDACTED]")
            .field("private_key_pkcs8", &"[REDACTED]")
            .field(
                "user_handle",
                &self.user_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_name", &self.user_name)
            .field("label", &self.label)
            .field("sign_count", &self.sign_count)
            .field("backup_eligibility", &self.backup_eligibility)
            .field("backup_state", &self.backup_state)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .field("profile", &self.profile)
            .finish()
    }
}

impl PasskeyEntry {
    fn metadata(&self) -> PasskeyMetadata {
        PasskeyMetadata {
            id: self.id.clone(),
            rp_id: self.rp_id.clone(),
            user_name: self.user_name.clone(),
            label: self.label.clone(),
            sign_count: self.sign_count,
            backup_eligibility: self.backup_eligibility,
            backup_state: self.backup_state,
            created_at: self.created_at,
            last_used_at: self.last_used_at,
            profile: self.profile.clone(),
        }
    }

    fn to_material(&self) -> Result<PasskeyCredentialMaterial> {
        let cred_bytes = decode_b64_any(&self.credential_id, "credential_id")?;
        let user_handle_b64 = match self.user_handle.as_deref() {
            Some(uh) if !uh.is_empty() => {
                let bytes = decode_b64_any(uh, "user_handle")?;
                Some(B64_STD.encode(bytes))
            }
            _ => None,
        };
        Ok(PasskeyCredentialMaterial {
            id: self.id.clone(),
            rp_id: self.rp_id.clone(),
            credential_id_b64: B64_STD.encode(&cred_bytes),
            credential_id_key: B64_URL.encode(&cred_bytes),
            private_key_pkcs8_b64: Zeroizing::new(self.private_key_pkcs8.clone()),
            user_handle_b64,
            sign_count: self.sign_count,
            backup_eligibility: self.backup_eligibility,
            backup_state: self.backup_state,
            profile: self.profile.clone(),
        })
    }
}

/// Input parameters for adding/updating a passkey in the encrypted vault.
pub struct NewPasskey {
    pub rp_id: String,
    pub credential_id: String,
    pub private_key_pkcs8: Zeroizing<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub label: Option<String>,
    pub sign_count: u32,
    pub backup_eligibility: Option<bool>,
    pub backup_state: Option<bool>,
    pub profile: Option<String>,
}

impl fmt::Debug for NewPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPasskey")
            .field("rp_id", &self.rp_id)
            .field("credential_id", &"[REDACTED]")
            .field("private_key_pkcs8", &"[REDACTED]")
            .field(
                "user_handle",
                &self.user_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_name", &self.user_name)
            .field("label", &self.label)
            .field("sign_count", &self.sign_count)
            .field("backup_eligibility", &self.backup_eligibility)
            .field("backup_state", &self.backup_state)
            .field("profile", &self.profile)
            .finish()
    }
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
    #[serde(default)]
    passkeys: Vec<PasskeyEntry>,
}

#[derive(Default)]
struct VaultData {
    entries: HashMap<String, SecretEntry>,
    passkeys: HashMap<String, PasskeyEntry>,
}

struct VaultPersistence {
    path: PathBuf,
    passphrase: Zeroizing<String>,
}

/// Origin-bound zero-leak secret, TOTP, and passkey (WebAuthn / CTAP2) broker.
pub struct SecretBroker {
    data: RwLock<VaultData>,
    vault: Option<VaultPersistence>,
}

impl SecretBroker {
    /// Create an in-memory-only broker (no on-disk vault).
    pub fn new_in_memory() -> Self {
        Self {
            data: RwLock::new(VaultData::default()),
            vault: None,
        }
    }

    /// Create or open an encrypted on-disk vault using Argon2id + AES-256-GCM.
    pub fn open_vault(path: PathBuf, passphrase: String) -> Result<Self> {
        let persistence = VaultPersistence {
            path: path.clone(),
            passphrase: Zeroizing::new(passphrase),
        };

        let mut data = VaultData::default();
        if path.exists() {
            let payload = load_vault_payload(&path, persistence.passphrase.as_str())?;
            for entry in payload.entries {
                data.entries.insert(entry.handle.clone(), entry);
            }
            for pk in payload.passkeys {
                data.passkeys.insert(pk.id.clone(), pk);
            }
        }

        Ok(Self {
            data: RwLock::new(data),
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
            let mut guard = self.data.write().unwrap();
            guard.entries.insert(handle, entry);
            if !ephemeral {
                self.persist_locked(&guard)?;
            }
        }

        Ok(meta)
    }

    /// Delete a secret by handle. Returns true if it existed.
    pub fn delete_secret(&self, handle: &str) -> Result<bool> {
        let (norm, _) = normalize_handle(handle);
        let mut guard = self.data.write().unwrap();
        let removed = guard.entries.remove(norm).is_some();
        if removed {
            self.persist_locked(&guard)?;
        }
        Ok(removed)
    }

    /// Look up non-sensitive metadata for a single handle (normalizing `$secret:` / `$totp:` prefixes).
    pub fn get_metadata(&self, handle: &str) -> Option<SecretMetadata> {
        let (norm, _) = normalize_handle(handle);
        let guard = self.data.read().unwrap();
        guard
            .entries
            .get(norm)
            .filter(|e| !e.is_expired())
            .map(SecretEntry::metadata)
    }

    /// List non-sensitive metadata for all non-expired secrets.
    pub fn list_metadata(&self) -> Vec<SecretMetadata> {
        let guard = self.data.read().unwrap();
        let mut items: Vec<SecretMetadata> = guard
            .entries
            .values()
            .filter(|e| !e.is_expired())
            .map(SecretEntry::metadata)
            .collect();
        items.sort_by(|a, b| a.handle.cmp(&b.handle));
        items
    }

    /// Store or update a passkey in the encrypted vault.
    /// If a passkey with the same `(rp_id, credential_id)` already exists, it is updated
    /// in place (preserving the higher `sign_count`).
    pub fn put_passkey(&self, input: NewPasskey) -> Result<PasskeyMetadata> {
        let rp_id = normalize_rp_id(&input.rp_id)?;
        let cred_bytes = decode_b64_any(&input.credential_id, "credential_id")?;
        if cred_bytes.is_empty() {
            return Err(BrowserError::SecurityViolation(
                "passkey credential_id must not be empty".to_string(),
            ));
        }
        let cred_id_url = B64_URL.encode(&cred_bytes);

        let pk_bytes = Zeroizing::new(decode_b64_any(
            input.private_key_pkcs8.as_str(),
            "private_key_pkcs8",
        )?);
        if pk_bytes.is_empty() {
            return Err(BrowserError::SecurityViolation(
                "passkey private_key_pkcs8 must not be empty".to_string(),
            ));
        }
        let pk_std = B64_STD.encode(pk_bytes.as_slice());

        let user_handle = match input.user_handle.as_deref() {
            Some(uh) if !uh.trim().is_empty() => {
                let bytes = decode_b64_any(uh, "user_handle")?;
                Some(B64_URL.encode(&bytes))
            }
            _ => None,
        };

        let user_name = input
            .user_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let label = input
            .label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let clean_profile = clean_passkey_profile(input.profile)?;

        let now = Utc::now();
        let mut guard = self.data.write().unwrap();

        let existing_id = guard
            .passkeys
            .values()
            .find(|p| p.rp_id == rp_id && p.credential_id == cred_id_url)
            .map(|p| p.id.clone());

        let meta = if let Some(id) = existing_id {
            let entry = guard.passkeys.get_mut(&id).unwrap();
            entry.private_key_pkcs8.zeroize();
            entry.private_key_pkcs8 = pk_std;
            if user_handle.is_some() {
                entry.user_handle = user_handle;
            }
            if user_name.is_some() {
                entry.user_name = user_name;
            }
            if label.is_some() {
                entry.label = label;
            }
            if clean_profile.is_some() {
                entry.profile = clean_profile;
            }
            if input.sign_count > entry.sign_count {
                entry.sign_count = input.sign_count;
                entry.last_used_at = Some(now);
            }
            if input.backup_eligibility.is_some() {
                entry.backup_eligibility = input.backup_eligibility;
            }
            if input.backup_state.is_some() {
                entry.backup_state = input.backup_state;
            }
            entry.metadata()
        } else {
            let id = uuid::Uuid::new_v4().to_string();
            let entry = PasskeyEntry {
                id: id.clone(),
                rp_id,
                credential_id: cred_id_url,
                private_key_pkcs8: pk_std,
                user_handle,
                user_name,
                label,
                sign_count: input.sign_count,
                backup_eligibility: input.backup_eligibility,
                backup_state: input.backup_state,
                created_at: now,
                last_used_at: None,
                profile: clean_profile,
            };
            let m = entry.metadata();
            guard.passkeys.insert(id, entry);
            m
        };

        self.persist_locked(&guard)?;
        Ok(meta)
    }

    /// List non-sensitive metadata for all stored passkeys.
    pub fn list_passkeys(&self) -> Vec<PasskeyMetadata> {
        let guard = self.data.read().unwrap();
        let mut items: Vec<PasskeyMetadata> = guard
            .passkeys
            .values()
            .map(PasskeyEntry::metadata)
            .collect();
        items.sort_by(|a, b| {
            a.rp_id
                .cmp(&b.rp_id)
                .then_with(|| a.created_at.cmp(&b.created_at))
        });
        items
    }

    /// Look up non-sensitive metadata for a single passkey by ID.
    pub fn get_passkey_metadata(&self, id: &str) -> Option<PasskeyMetadata> {
        let guard = self.data.read().unwrap();
        guard.passkeys.get(id).map(PasskeyEntry::metadata)
    }

    /// Delete a passkey by ID. Returns true if it existed.
    pub fn delete_passkey(&self, id: &str) -> Result<bool> {
        let mut guard = self.data.write().unwrap();
        let removed = guard.passkeys.remove(id).is_some();
        if removed {
            self.persist_locked(&guard)?;
        }
        Ok(removed)
    }

    /// Assign or clear the `profile` scope on an existing passkey.
    /// Returns `Ok(None)` if no passkey with `id` exists.
    pub fn set_passkey_profile(
        &self,
        id: &str,
        profile: Option<String>,
    ) -> Result<Option<PasskeyMetadata>> {
        let clean_profile = clean_passkey_profile(profile)?;
        let mut guard = self.data.write().unwrap();
        let Some(entry) = guard.passkeys.get_mut(id) else {
            return Ok(None);
        };
        entry.profile = clean_profile;
        let meta = entry.metadata();
        self.persist_locked(&guard)?;
        Ok(Some(meta))
    }

    /// Return credential material ONLY for passkeys whose `profile` strictly equals
    /// `profile` AND whose `rp_id` strictly matches `host`.
    ///
    /// Fails closed: when `profile` is `None` (ephemeral session) or empty, returns ZERO
    /// passkeys. Unscoped passkeys (`entry.profile == None`) are NEVER returned.
    pub fn passkeys_for_host(
        &self,
        profile: Option<&str>,
        host: &str,
    ) -> Vec<PasskeyCredentialMaterial> {
        let Some(active_profile) = profile.map(str::trim).filter(|p| !p.is_empty()) else {
            return Vec::new();
        };
        let guard = self.data.read().unwrap();
        let mut out = Vec::new();
        for entry in guard.passkeys.values() {
            if entry.profile.as_deref() == Some(active_profile)
                && rp_id_matches_host(&entry.rp_id, host)
            {
                if let Ok(mat) = entry.to_material() {
                    out.push(mat);
                }
            }
        }
        out.sort_by(|a, b| a.rp_id.cmp(&b.rp_id).then_with(|| a.id.cmp(&b.id)));
        out
    }

    /// Persist an updated assertion `sign_count` for `(rp_id, credential_id)`.
    /// Updates `last_used_at` and writes atomically to disk when `sign_count` advances
    /// (or matches on first assertion). Returns `true` if a matching passkey was updated.
    pub fn record_passkey_assertion(
        &self,
        rp_id: &str,
        credential_id_raw: &str,
        new_sign_count: u32,
    ) -> Result<bool> {
        let norm_rp = normalize_rp_id(rp_id)?;
        let cred_bytes = decode_b64_any(credential_id_raw, "credential_id")?;
        let cred_id_url = B64_URL.encode(&cred_bytes);

        let mut guard = self.data.write().unwrap();
        let matched_id = guard
            .passkeys
            .values()
            .find(|p| p.rp_id == norm_rp && p.credential_id == cred_id_url)
            .map(|p| p.id.clone());

        let Some(id) = matched_id else {
            return Ok(false);
        };

        let entry = guard.passkeys.get_mut(&id).unwrap();
        if new_sign_count < entry.sign_count {
            return Ok(false);
        }
        let changed = new_sign_count > entry.sign_count || entry.last_used_at.is_none();
        entry.sign_count = new_sign_count;
        entry.last_used_at = Some(Utc::now());
        if changed {
            self.persist_locked(&guard)?;
        }
        Ok(changed)
    }

    /// Persist a passkey discovered from CDP (`WebAuthn.credentialAdded` / `WebAuthn.getCredentials`).
    /// When `(rp_id, credential_id)` already exists, preserves `private_key_pkcs8`, `profile`,
    /// `user_handle`, `user_name`, and `label`, only advancing `sign_count` / `last_used_at`
    /// and rewriting the vault when `input.sign_count > stored.sign_count`.
    pub fn upsert_discovered_passkey(&self, input: NewPasskey) -> Result<PasskeyMetadata> {
        let rp_id = normalize_rp_id(&input.rp_id)?;
        let cred_bytes = decode_b64_any(&input.credential_id, "credential_id")?;
        if cred_bytes.is_empty() {
            return Err(BrowserError::SecurityViolation(
                "passkey credential_id must not be empty".to_string(),
            ));
        }
        let cred_id_url = B64_URL.encode(&cred_bytes);

        {
            let mut guard = self.data.write().unwrap();
            let existing_id = guard
                .passkeys
                .values()
                .find(|p| p.rp_id == rp_id && p.credential_id == cred_id_url)
                .map(|p| p.id.clone());

            if let Some(id) = existing_id {
                let entry = guard.passkeys.get_mut(&id).unwrap();
                if input.sign_count > entry.sign_count {
                    entry.sign_count = input.sign_count;
                    entry.last_used_at = Some(Utc::now());
                    if entry.backup_eligibility.is_none() && input.backup_eligibility.is_some() {
                        entry.backup_eligibility = input.backup_eligibility;
                    }
                    if entry.backup_state.is_none() && input.backup_state.is_some() {
                        entry.backup_state = input.backup_state;
                    }
                    let meta = entry.metadata();
                    self.persist_locked(&guard)?;
                    return Ok(meta);
                }
                return Ok(entry.metadata());
            }
        }

        self.put_passkey(input)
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

        let guard = self.data.read().unwrap();

        // Guard 1: Exists & not expired
        let entry = guard
            .entries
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

    /// Build a `SecretScrubber` snapshot of all currently active secrets (including live TOTP codes
    /// and stored passkey private keys).
    pub fn scrubber(&self) -> SecretScrubber {
        let guard = self.data.read().unwrap();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut needles: Vec<String> = Vec::new();
        for entry in guard.entries.values() {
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
        for pk in guard.passkeys.values() {
            if pk.private_key_pkcs8.len() >= 8 {
                needles.push(pk.private_key_pkcs8.clone());
                if let Ok(raw) = decode_b64_any(&pk.private_key_pkcs8, "private_key_pkcs8") {
                    needles.push(B64_URL.encode(&raw));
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

    fn persist_locked(&self, data: &VaultData) -> Result<()> {
        let Some(ref vault) = self.vault else {
            return Ok(());
        };
        let persistent_entries: Vec<SecretEntry> = data
            .entries
            .values()
            .filter(|e| !e.ephemeral && !e.is_expired())
            .cloned()
            .collect();
        let persistent_passkeys: Vec<PasskeyEntry> = data.passkeys.values().cloned().collect();
        save_vault_payload(
            &vault.path,
            vault.passphrase.as_str(),
            &VaultPayload {
                entries: persistent_entries,
                passkeys: persistent_passkeys,
            },
        )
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

/// Decode either standard base64 (padded or unpadded) or base64url (padded or unpadded).
pub fn decode_b64_any(raw: &str, field_name: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim().trim_end_matches('=');
    if trimmed.is_empty() {
        return Err(BrowserError::InvalidArgument(format!(
            "{field_name} must not be empty"
        )));
    }
    B64_URL
        .decode(trimmed.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed.as_bytes()))
        .map_err(|e| BrowserError::InvalidArgument(format!("invalid base64 for {field_name}: {e}")))
}

/// Strictly normalize and validate a WebAuthn Relying Party ID (`rp_id`).
/// Rejects schemes, paths, ports, wildcards, IP literals, control chars, and invalid DNS labels.
pub fn normalize_rp_id(raw: &str) -> Result<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 {
        return Err(BrowserError::SecurityViolation(format!(
            "invalid rp_id '{raw}': must be a valid domain between 1 and 253 chars"
        )));
    }
    if s.contains("://")
        || s.contains('/')
        || s.contains('?')
        || s.contains('#')
        || s.contains(':')
        || s.contains('@')
        || s.contains('\\')
        || s.contains('*')
        || s.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(BrowserError::SecurityViolation(format!(
            "invalid rp_id '{raw}': must be a bare lowercase domain without scheme, port, path, or wildcard"
        )));
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Err(BrowserError::SecurityViolation(format!(
            "invalid rp_id '{raw}': IP addresses are not allowed as WebAuthn RP IDs"
        )));
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(BrowserError::SecurityViolation(format!(
                "invalid rp_id '{raw}': invalid DNS label"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(BrowserError::SecurityViolation(format!(
                "invalid rp_id '{raw}': DNS label cannot start or end with '-'"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(BrowserError::SecurityViolation(format!(
                "invalid rp_id '{raw}': DNS label contains invalid character"
            )));
        }
    }
    Ok(s)
}

/// WebAuthn RP ID domain-suffix match: `host` must equal `rp_id` or be a strict subdomain of it.
/// Prevents suffix spoofing (e.g. `evil-github.com` does NOT match `github.com`).
pub fn rp_id_matches_host(rp_id: &str, host: &str) -> bool {
    let rp = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if rp.is_empty() || h.is_empty() {
        return false;
    }
    h == rp || h.ends_with(&format!(".{rp}"))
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

fn save_vault_payload(path: &Path, passphrase: &str, payload: &VaultPayload) -> Result<()> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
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
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| BrowserError::Vault(format!("write vault temp file failed: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| BrowserError::Vault(format!("chmod vault temp file failed: {e}")))?;
        }
        f.write_all(&encoded)
            .map_err(|e| BrowserError::Vault(format!("write vault temp file failed: {e}")))?;
        f.sync_all()
            .map_err(|e| BrowserError::Vault(format!("fsync vault temp file failed: {e}")))?;
    }

    std::fs::rename(&tmp_path, path)
        .map_err(|e| BrowserError::Vault(format!("atomic vault rename failed: {e}")))?;

    Ok(())
}

fn load_vault_payload(path: &Path, passphrase: &str) -> Result<VaultPayload> {
    let raw = std::fs::read(path)
        .map_err(|e| BrowserError::Vault(format!("read vault file failed: {e}")))?;
    let plaintext = decrypt_bytes(&raw, passphrase)?;
    let payload: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| BrowserError::Vault(format!("corrupted vault payload: {e}")))?;
    Ok(payload)
}

/// Normalize a passkey profile scope: trims, maps empty to `None` (unassigned) and
/// rejects names that are not valid session profile names.
fn clean_passkey_profile(profile: Option<String>) -> Result<Option<String>> {
    let Some(p) = profile
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
    else {
        return Ok(None);
    };
    crate::session_jar::validate_profile_name(&p)
        .map_err(|e| BrowserError::InvalidArgument(format!("passkey profile: {e}")))?;
    Ok(Some(p))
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

    #[test]
    fn rp_id_validation_and_host_matching() {
        for good in [
            "apple.com",
            "GITHUB.COM",
            "bsky.app",
            "sub.example.com",
            "example.com.",
            "localhost",
            "app.localhost",
            "fixture",
        ] {
            assert!(
                normalize_rp_id(good).is_ok(),
                "expected valid rp_id: {good}"
            );
        }
        assert_eq!(normalize_rp_id("GITHUB.COM.").unwrap(), "github.com");

        for bad in [
            "",
            "https://github.com",
            "github.com:443",
            "github.com/login",
            "*.github.com",
            "user@github.com",
            "127.0.0.1",
            "::1",
            "-bad.com",
            "bad-.com",
            "bad..com",
            "bad domain.com",
            "bad\\host.com",
        ] {
            assert!(
                normalize_rp_id(bad).is_err(),
                "expected invalid rp_id: {bad}"
            );
        }

        assert!(rp_id_matches_host("github.com", "github.com"));
        assert!(rp_id_matches_host("github.com", "gist.github.com"));
        assert!(rp_id_matches_host("github.com", "GIST.GITHUB.COM."));
        assert!(!rp_id_matches_host("github.com", "evil-github.com"));
        assert!(!rp_id_matches_host("github.com", "github.com.evil.com"));
        assert!(!rp_id_matches_host("app.localhost", "other.localhost"));
    }

    #[test]
    fn vault_backward_compat_without_passkeys_field() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("legacy.vault.json");
        let legacy_json = serde_json::json!({
            "entries": [{
                "handle": "legacy_pw",
                "kind": "password",
                "value": "old-secret-value",
                "allowed_origins": ["https://legacy.example"],
                "expires_at": null
            }]
        });
        let encoded = encrypt_bytes(
            serde_json::to_vec(&legacy_json).unwrap().as_slice(),
            "vault-pass",
        )
        .unwrap();
        std::fs::write(&vault_path, encoded).unwrap();

        let broker = SecretBroker::open_vault(vault_path, "vault-pass".into()).unwrap();
        let val = broker
            .resolve_for_fill("legacy_pw", "https://legacy.example", None)
            .unwrap();
        assert_eq!(val.expose(), "old-secret-value");
        assert!(broker.list_passkeys().is_empty());
    }

    #[test]
    fn passkey_vault_roundtrip_sign_count_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("secrets.vault.json");
        let cred_b64 = B64_URL.encode(b"cred-id-bytes-123456");
        let pk_b64 = B64_STD.encode(b"super-secret-pkcs8-private-key-material");
        let uh_b64 = B64_URL.encode(b"user-handle-bytes");

        let created_id = {
            let broker = SecretBroker::open_vault(vault_path.clone(), "pw123".into()).unwrap();
            broker
                .put_secret(
                    "pw".into(),
                    SecretKind::Password,
                    "regular-pw".into(),
                    vec!["https://github.com".into()],
                    None,
                    false,
                )
                .unwrap();
            let meta = broker
                .put_passkey(NewPasskey {
                    rp_id: "GitHub.com".into(),
                    credential_id: cred_b64.clone(),
                    private_key_pkcs8: Zeroizing::new(pk_b64.clone()),
                    user_handle: Some(uh_b64.clone()),
                    user_name: Some("alice".into()),
                    label: Some("Alice GH".into()),
                    sign_count: 1,
                    backup_eligibility: Some(true),
                    backup_state: Some(true),
                    profile: Some("prof-a".into()),
                })
                .unwrap();
            assert_eq!(meta.rp_id, "github.com");
            assert_eq!(meta.sign_count, 1);
            assert_eq!(meta.backup_eligibility, Some(true));
            assert_eq!(meta.backup_state, Some(true));

            // Scrubber must redact the private key.
            let scrubbed = broker.scrub_str(&format!("oops {pk_b64}"));
            assert!(!scrubbed.contains(&pk_b64));
            assert!(scrubbed.contains("[REDACTED]"));

            // Debug on PasskeyCredentialMaterial must redact private key & credential id.
            let mats = broker.passkeys_for_host(Some("prof-a"), "gist.github.com");
            assert_eq!(mats.len(), 1);
            assert_eq!(mats[0].backup_eligibility, Some(true));
            assert_eq!(mats[0].backup_state, Some(true));
            let dbg = format!("{:?}", mats[0]);
            assert!(!dbg.contains(&pk_b64));
            assert!(!dbg.contains(&B64_STD.encode(b"cred-id-bytes-123456")));
            assert!(dbg.contains("[REDACTED]"));

            // Suffix spoof must NOT return credential material.
            assert!(broker
                .passkeys_for_host(Some("prof-a"), "evil-github.com")
                .is_empty());

            // Different profile or ephemeral session must NOT return credential material.
            assert!(broker
                .passkeys_for_host(Some("prof-b"), "github.com")
                .is_empty());
            assert!(broker.passkeys_for_host(None, "github.com").is_empty());

            // Advance sign_count monotonically; lower values are ignored.
            assert!(broker
                .record_passkey_assertion("github.com", &cred_b64, 5)
                .unwrap());
            assert!(!broker
                .record_passkey_assertion("github.com", &cred_b64, 3)
                .unwrap());
            meta.id
        };

        // Reopen vault: both password and passkey with sign_count=5 must survive.
        let reopened = SecretBroker::open_vault(vault_path, "pw123".into()).unwrap();
        assert_eq!(
            reopened
                .resolve_for_fill("pw", "https://github.com", None)
                .unwrap()
                .expose(),
            "regular-pw"
        );
        let list = reopened.list_passkeys();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, created_id);
        assert_eq!(list[0].sign_count, 5);
        assert!(list[0].last_used_at.is_some());

        // Delete persists cleanly.
        assert!(reopened.delete_passkey(&created_id).unwrap());
        assert!(reopened.list_passkeys().is_empty());
    }

    #[test]
    fn upsert_discovered_passkey_preserves_profile_and_skips_unchanged_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("secrets.vault.json");
        let cred_b64 = B64_URL.encode(b"cred-id-resync-test");
        let pk_orig = B64_STD.encode(b"original-private-key-bytes");
        let pk_other = B64_STD.encode(b"other-private-key-bytes");

        let broker = SecretBroker::open_vault(vault_path.clone(), "pw123".into()).unwrap();
        let initial = broker
            .put_passkey(NewPasskey {
                rp_id: "example.com".into(),
                credential_id: cred_b64.clone(),
                private_key_pkcs8: Zeroizing::new(pk_orig.clone()),
                user_handle: None,
                user_name: Some("alice".into()),
                label: Some("Work Key".into()),
                sign_count: 2,
                backup_eligibility: None,
                backup_state: None,
                profile: Some("work".into()),
            })
            .unwrap();
        assert_eq!(initial.profile.as_deref(), Some("work"));
        assert_eq!(initial.sign_count, 2);

        let vault_bytes_before = std::fs::read(&vault_path).unwrap();

        // Re-syncing with same sign_count must preserve profile & private key and NOT rewrite vault.
        let same = broker
            .upsert_discovered_passkey(NewPasskey {
                rp_id: "example.com".into(),
                credential_id: cred_b64.clone(),
                private_key_pkcs8: Zeroizing::new(pk_other.clone()),
                user_handle: None,
                user_name: Some("bob".into()),
                label: Some("Other Label".into()),
                sign_count: 2,
                backup_eligibility: None,
                backup_state: None,
                profile: Some("personal".into()),
            })
            .unwrap();
        assert_eq!(same.id, initial.id);
        assert_eq!(same.profile.as_deref(), Some("work"));
        assert_eq!(same.user_name.as_deref(), Some("alice"));
        assert_eq!(same.label.as_deref(), Some("Work Key"));
        assert_eq!(same.sign_count, 2);
        assert_eq!(std::fs::read(&vault_path).unwrap(), vault_bytes_before);

        // Lower sign_count must also be a no-op with no vault rewrite.
        let lower = broker
            .upsert_discovered_passkey(NewPasskey {
                rp_id: "example.com".into(),
                credential_id: cred_b64.clone(),
                private_key_pkcs8: Zeroizing::new(pk_other.clone()),
                user_handle: None,
                user_name: None,
                label: None,
                sign_count: 1,
                backup_eligibility: None,
                backup_state: None,
                profile: Some("personal".into()),
            })
            .unwrap();
        assert_eq!(lower.profile.as_deref(), Some("work"));
        assert_eq!(lower.sign_count, 2);
        assert_eq!(std::fs::read(&vault_path).unwrap(), vault_bytes_before);

        // Higher sign_count advances sign_count / last_used_at and rewrites vault,
        // while STILL preserving profile and private key.
        let advanced = broker
            .upsert_discovered_passkey(NewPasskey {
                rp_id: "example.com".into(),
                credential_id: cred_b64,
                private_key_pkcs8: Zeroizing::new(pk_other),
                user_handle: None,
                user_name: None,
                label: None,
                sign_count: 5,
                backup_eligibility: Some(true),
                backup_state: Some(false),
                profile: Some("personal".into()),
            })
            .unwrap();
        assert_eq!(advanced.profile.as_deref(), Some("work"));
        assert_eq!(advanced.sign_count, 5);
        assert_eq!(advanced.backup_eligibility, Some(true));
        assert_eq!(advanced.backup_state, Some(false));
        assert!(advanced.last_used_at.is_some());
        assert_ne!(std::fs::read(&vault_path).unwrap(), vault_bytes_before);

        let mats = broker.passkeys_for_host(Some("work"), "example.com");
        assert_eq!(mats.len(), 1);
        assert_eq!(mats[0].private_key_pkcs8_b64.as_str(), pk_orig);
        assert_eq!(mats[0].profile.as_deref(), Some("work"));
        assert!(broker
            .passkeys_for_host(Some("personal"), "example.com")
            .is_empty());
    }

    #[test]
    fn passkey_strict_profile_isolation_and_unscoped_never_injected() {
        let broker = SecretBroker::new_in_memory();

        let pk_a = broker
            .put_passkey(NewPasskey {
                rp_id: "google.com".into(),
                credential_id: B64_URL.encode(b"cred-google-blossomstack"),
                private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"pk-google-blossomstack")),
                user_handle: Some(B64_URL.encode(b"uh-a")),
                user_name: Some("admin@blossomstack.com".into()),
                label: Some("BlossomStack".into()),
                sign_count: 1,
                backup_eligibility: Some(true),
                backup_state: Some(true),
                profile: Some("gcp-blossomstack".into()),
            })
            .unwrap();

        let pk_b = broker
            .put_passkey(NewPasskey {
                rp_id: "google.com".into(),
                credential_id: B64_URL.encode(b"cred-google-marketing"),
                private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"pk-google-marketing")),
                user_handle: Some(B64_URL.encode(b"uh-b")),
                user_name: Some("mkt@blossomstack.com".into()),
                label: Some("Marketing".into()),
                sign_count: 2,
                backup_eligibility: Some(false),
                backup_state: Some(false),
                profile: Some("gcp-marketing".into()),
            })
            .unwrap();

        let pk_unscoped = broker
            .put_passkey(NewPasskey {
                rp_id: "google.com".into(),
                credential_id: B64_URL.encode(b"cred-google-unscoped"),
                private_key_pkcs8: Zeroizing::new(B64_STD.encode(b"pk-google-unscoped")),
                user_handle: Some(B64_URL.encode(b"uh-none")),
                user_name: Some("legacy@example.com".into()),
                label: Some("Legacy".into()),
                sign_count: 3,
                backup_eligibility: None,
                backup_state: None,
                profile: None,
            })
            .unwrap();

        // Profile A sees ONLY A's passkey.
        let mats_a = broker.passkeys_for_host(Some("gcp-blossomstack"), "accounts.google.com");
        assert_eq!(mats_a.len(), 1);
        assert_eq!(mats_a[0].id, pk_a.id);

        // Profile B sees ONLY B's passkey.
        let mats_b = broker.passkeys_for_host(Some("gcp-marketing"), "accounts.google.com");
        assert_eq!(mats_b.len(), 1);
        assert_eq!(mats_b[0].id, pk_b.id);

        // Ephemeral session (None) and empty string receive ZERO passkeys.
        assert!(broker
            .passkeys_for_host(None, "accounts.google.com")
            .is_empty());
        assert!(broker
            .passkeys_for_host(Some("  "), "accounts.google.com")
            .is_empty());

        // Assigning a profile to the unscoped passkey makes it visible ONLY to that profile.
        let updated = broker
            .set_passkey_profile(&pk_unscoped.id, Some("gcp-legacy".into()))
            .unwrap()
            .unwrap();
        assert_eq!(updated.profile.as_deref(), Some("gcp-legacy"));
        assert_eq!(
            broker
                .passkeys_for_host(Some("gcp-legacy"), "accounts.google.com")
                .iter()
                .map(|m| m.id.as_str())
                .collect::<Vec<_>>(),
            vec![pk_unscoped.id.as_str()]
        );
        assert_eq!(
            broker
                .passkeys_for_host(Some("gcp-blossomstack"), "accounts.google.com")
                .len(),
            1
        );
        assert_eq!(
            broker
                .passkeys_for_host(Some("gcp-marketing"), "accounts.google.com")
                .len(),
            1
        );
    }
}
