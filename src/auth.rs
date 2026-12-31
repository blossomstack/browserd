use axum::http::HeaderMap;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::config::{EngineMode, McpAuthMode, McpConfig};
use crate::error::{BrowserError, Result};
use crate::secrets::SecretMetadata;

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn sha256_bytes(input: &str) -> [u8; 32] {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_prefixed_hex(input: &str) -> String {
    format!("sha256:{}", encode_hex(&sha256_bytes(input)))
}

pub fn decode_sha256_hex(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    let hex_str = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex_str.len() != 64 {
        return Err(BrowserError::Config(format!(
            "invalid token_sha256 length ({}): expected 64 hex characters",
            hex_str.len()
        )));
    }
    let mut out = [0u8; 32];
    let bytes = hex_str.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BrowserError::Config(
            "invalid hex character in token_sha256".to_string(),
        )),
    }
}

/// Generate a random bearer token (`bwd_<64-hex>`) and its `sha256:<64-hex>` digest.
pub fn generate_bearer_token() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = format!("bwd_{}", encode_hex(&raw));
    let hash = sha256_prefixed_hex(&token);
    (token, hash)
}

#[derive(Debug, Clone)]
pub struct McpClientIdentity {
    pub name: String,
    pub allowed_profiles: Vec<String>,
    /// May create/use sessions with no named profile (ephemeral cookie jar).
    pub allow_ephemeral: bool,
    /// Allowed browser engines (`"*"`, `"auto"`, `"http"`, `"lightpanda"`, `"chromium"`).
    pub allow_engines: Vec<String>,
    /// Optional canonical secret-broker space ID bound to this client bearer token (D4).
    pub space_id: Option<String>,
}

/// Glob match where `*` matches any run of characters (including none).
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == value;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !value.starts_with(first) || value.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &value[first.len()..value.len() - last.len()];
    if !value.ends_with(last) {
        return false;
    }
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

impl McpClientIdentity {
    pub fn unrestricted() -> Self {
        Self {
            name: "local".to_string(),
            allowed_profiles: vec!["*".to_string()],
            allow_ephemeral: true,
            allow_engines: vec!["*".to_string()],
            space_id: None,
        }
    }

    /// Identity for REST callers presenting the admin token.
    pub fn admin() -> Self {
        Self {
            name: "admin".to_string(),
            ..Self::unrestricted()
        }
    }

    pub fn allows_profile(&self, profile: &str) -> bool {
        self.allowed_profiles.iter().any(|a| glob_match(a, profile))
    }

    pub fn allows_all(&self) -> bool {
        self.allowed_profiles.iter().any(|p| p == "*")
    }

    pub fn check_profile(&self, profile: Option<&str>) -> Result<()> {
        if self.allows_all() {
            return Ok(());
        }
        match profile {
            Some(p) if self.allows_profile(p) => Ok(()),
            Some(p) => Err(BrowserError::Forbidden(format!(
                "client '{}' is not allowed to access profile '{}'",
                self.name, p
            ))),
            None if self.allow_ephemeral => Ok(()),
            None => Err(BrowserError::Forbidden(format!(
                "client '{}' must specify an allowed profile ({:?})",
                self.name, self.allowed_profiles
            ))),
        }
    }

    pub fn allows_secret(&self, meta: &SecretMetadata) -> bool {
        if self.allows_all() {
            return true;
        }
        meta.profile
            .as_deref()
            .map(|p| self.allows_profile(p))
            .unwrap_or(false)
    }

    pub fn check_secret(&self, meta: &SecretMetadata) -> Result<()> {
        if self.allows_secret(meta) {
            Ok(())
        } else {
            Err(BrowserError::Forbidden(format!(
                "client '{}' is not allowed to use secret '{}'",
                self.name, meta.handle
            )))
        }
    }

    pub fn allows_engine(&self, engine: EngineMode) -> bool {
        let name = engine.as_str();
        self.allow_engines
            .iter()
            .any(|e| e == "*" || e.eq_ignore_ascii_case(name))
    }

    /// Effective concrete engine permissions `(allow_http, allow_lightpanda, allow_chromium)`
    /// used during `auto` navigation and per-domain engine routing.
    ///
    /// - `"*"` allows all three concrete engines.
    /// - `["auto"]` alone (with neither `"http"` nor `"lightpanda"` listed) allows `http` and
    ///   `lightpanda` for auto-escalation, while keeping `chromium` opt-in (`false`).
    /// - Otherwise, only the explicitly listed concrete engines are allowed (e.g.
    ///   `["auto", "lightpanda"]` -> `(false, true, false)`,
    ///   `["auto", "chromium"]` -> `(true, true, true)`,
    ///   `["http", "chromium"]` -> `(true, false, true)`).
    pub fn concrete_engine_permissions(&self) -> (bool, bool, bool) {
        let has_http = self.allows_engine(EngineMode::Http);
        let has_lp = self.allows_engine(EngineMode::Lightpanda);
        let has_chromium = self.allows_engine(EngineMode::Chromium);
        if !has_http && !has_lp && self.allows_engine(EngineMode::Auto) {
            (true, true, has_chromium)
        } else {
            (has_http, has_lp, has_chromium)
        }
    }

    pub fn check_engine(&self, engine: EngineMode) -> Result<()> {
        if self.allows_engine(engine) {
            Ok(())
        } else {
            Err(BrowserError::Forbidden(format!(
                "client '{}' is not allowed to use engine '{}' (allowed: {:?})",
                self.name,
                engine.as_str(),
                self.allow_engines
            )))
        }
    }

    pub fn check_owner(&self, owner: Option<&str>) -> Result<()> {
        if self.allows_all() {
            return Ok(());
        }
        // Restricted clients may only touch resources they own; ownerless
        // resources (created via stdio/off mode) are admin-only.
        match owner {
            Some(o) if o == self.name => Ok(()),
            other => Err(BrowserError::Forbidden(format!(
                "client '{}' cannot access resource owned by '{}'",
                self.name,
                other.unwrap_or("<none>")
            ))),
        }
    }
}

#[derive(Clone)]
struct CompiledClient {
    name: String,
    token_hash: [u8; 32],
    allowed_profiles: Vec<String>,
    allow_ephemeral: bool,
    allow_engines: Vec<String>,
    space_id: Option<String>,
}

fn normalize_allow_engine(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "*" => Ok("*".to_string()),
        "auto" => Ok("auto".to_string()),
        "http" | "tier0" => Ok("http".to_string()),
        "lightpanda" | "tier1" | "cdp" => Ok("lightpanda".to_string()),
        "chromium" | "tier2" => Ok("chromium".to_string()),
        other => Err(BrowserError::Config(format!(
            "invalid allow_engines entry '{other}': expected *, auto, http, lightpanda, or chromium"
        ))),
    }
}

#[derive(Clone)]
pub struct McpAuthorizer {
    mode: McpAuthMode,
    clients: Vec<CompiledClient>,
}

impl McpAuthorizer {
    pub fn from_config(cfg: &McpConfig) -> Result<Self> {
        let mut compiled = Vec::with_capacity(cfg.clients.len());
        for c in &cfg.clients {
            if c.name.trim().is_empty() {
                return Err(BrowserError::Config(
                    "mcp.clients entry has empty name".to_string(),
                ));
            }
            let token_hash = decode_sha256_hex(&c.token_sha256)?;
            let mut allow_engines = Vec::with_capacity(c.allow_engines.len());
            for raw in &c.allow_engines {
                allow_engines.push(normalize_allow_engine(raw)?);
            }
            compiled.push(CompiledClient {
                name: c.name.trim().to_string(),
                token_hash,
                allowed_profiles: c.allowed_profiles.clone(),
                allow_ephemeral: c.allow_ephemeral,
                allow_engines,
                space_id: c
                    .space_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            });
        }
        Ok(Self {
            mode: cfg.effective_mode(),
            clients: compiled,
        })
    }

    pub fn mode(&self) -> McpAuthMode {
        self.mode
    }

    /// Authenticate an incoming `/mcp` request.
    /// - `Off`: returns unrestricted local identity without checking headers.
    /// - `Log`: validates bearer token; if missing/invalid, logs a warning (never the token!)
    ///   and returns an `"unauthenticated"` identity that logs policy violations without blocking.
    /// - `Enforce`: rejects missing/invalid bearer token with `401 Unauthorized`.
    pub fn authenticate(&self, headers: &HeaderMap) -> Result<McpClientIdentity> {
        self.authenticate_from(headers, None)
    }

    /// Like [`authenticate`], with the TCP peer for violation logs (never the token).
    pub fn authenticate_from(
        &self,
        headers: &HeaderMap,
        peer: Option<std::net::SocketAddr>,
    ) -> Result<McpClientIdentity> {
        if self.mode == McpAuthMode::Off {
            return Ok(McpClientIdentity::unrestricted());
        }

        let auth_result = self.verify_bearer(headers);
        match (self.mode, auth_result) {
            (_, Ok(identity)) => Ok(identity),
            (McpAuthMode::Log, Err(e)) => {
                let reason = match &e {
                    BrowserError::Unauthorized(m) if m.starts_with("invalid") => "invalid_token",
                    _ => "missing_token",
                };
                let user_agent = headers
                    .get(axum::http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-");
                let forwarded_for = headers
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-");
                tracing::warn!(
                    client = "unauthenticated",
                    reason,
                    peer = %peer.map(|p| p.ip().to_string()).unwrap_or_else(|| "-".into()),
                    forwarded_for,
                    user_agent,
                    mode = "log",
                    "mcp auth violation: missing or invalid bearer token (allowed in log mode)"
                );
                Ok(McpClientIdentity {
                    name: "unauthenticated".to_string(),
                    allowed_profiles: Vec::new(),
                    allow_ephemeral: false,
                    allow_engines: Vec::new(),
                    space_id: None,
                })
            }
            (McpAuthMode::Enforce, Err(e)) => Err(e),
            (McpAuthMode::Off, _) => unreachable!(),
        }
    }

    /// Enforce or log a policy check result (e.g. profile/secret/session allowlist).
    /// In `Log` mode, logs client + profile only (never any token/secret) and returns `Ok(())`.
    pub fn enforce_or_log(
        &self,
        client: &McpClientIdentity,
        profile: Option<&str>,
        action: &str,
        check: Result<()>,
    ) -> Result<()> {
        match (self.mode, check) {
            (_, Ok(())) => Ok(()),
            (McpAuthMode::Off, Err(_)) => Ok(()),
            (McpAuthMode::Log, Err(_)) => {
                tracing::warn!(
                    client = %client.name,
                    profile = %profile.unwrap_or("<none>"),
                    action = %action,
                    mode = "log",
                    "mcp authz violation: access outside allowlist (allowed in log mode)"
                );
                Ok(())
            }
            (McpAuthMode::Enforce, Err(e)) => Err(e),
        }
    }

    fn verify_bearer(&self, headers: &HeaderMap) -> Result<McpClientIdentity> {
        let auth = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                BrowserError::Unauthorized(
                    "missing Authorization Bearer token for /mcp".to_string(),
                )
            })?;

        let token = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                BrowserError::Unauthorized("expected Authorization: Bearer <token>".to_string())
            })?;

        let presented = sha256_bytes(token);
        let mut matched: Option<&CompiledClient> = None;
        for client in &self.clients {
            if constant_time_eq(&presented, &client.token_hash) {
                matched = Some(client);
            }
        }

        match matched {
            Some(c) => Ok(McpClientIdentity {
                name: c.name.clone(),
                allowed_profiles: c.allowed_profiles.clone(),
                allow_ephemeral: c.allow_ephemeral,
                allow_engines: c.allow_engines.clone(),
                space_id: c.space_id.clone(),
            }),
            None => Err(BrowserError::Unauthorized(
                "invalid MCP bearer token".to_string(),
            )),
        }
    }
}
