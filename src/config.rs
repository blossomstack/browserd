use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{BrowserError, Result};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineMode {
    #[default]
    Auto,
    #[serde(alias = "tier0")]
    Http,
    #[serde(alias = "tier1", alias = "cdp")]
    Lightpanda,
    #[serde(alias = "tier2")]
    Chromium,
}

impl EngineMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Http => "http",
            Self::Lightpanda => "lightpanda",
            Self::Chromium => "chromium",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub mcp: McpConfig,
    pub secret_broker: SecretBrokerConfig,
    pub lightpanda: LightpandaConfig,
    pub chromium: ChromiumConfig,
    pub defaults: DefaultsConfig,
    pub domains: HashMap<String, DomainProfile>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretBrokerMode {
    #[default]
    Off,
    Optional,
    Required,
}

fn default_secret_broker_audience() -> String {
    "svc:browserd".to_string()
}

fn default_grant_recheck_secs() -> u64 {
    300
}

fn default_introspect_timeout_ms() -> u64 {
    5_000
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretBrokerConfig {
    /// Grant introspection mode:
    /// - `"off"` (default): `sbt_` grants disabled; static per-client allowlists only.
    /// - `"optional"`: requests without a grant keep existing static-token behavior;
    ///   requests with a grant are introspected (fail closed).
    /// - `"required"`: named profile access requires a valid `sbt_` grant (fail closed).
    pub mode: SecretBrokerMode,
    /// Base URL of secret-broker (e.g. `"https://secrets.lan.tthh.ca"`).
    pub url: Option<String>,
    /// Tool bearer credential for `POST /v1/introspect` (`svc:browserd`).
    pub credential: Option<String>,
    /// Expected token audience (default: `"svc:browserd"`).
    #[serde(default = "default_secret_broker_audience")]
    pub audience: String,
    /// Re-introspection interval in seconds for active grant-backed sessions (S14, default: 300).
    #[serde(default = "default_grant_recheck_secs")]
    pub grant_recheck_secs: u64,
    /// HTTP timeout in milliseconds for `POST /v1/introspect` calls (default: 5000).
    #[serde(default = "default_introspect_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for SecretBrokerConfig {
    fn default() -> Self {
        Self {
            mode: SecretBrokerMode::Off,
            url: None,
            credential: None,
            audience: default_secret_broker_audience(),
            grant_recheck_secs: default_grant_recheck_secs(),
            timeout_ms: default_introspect_timeout_ms(),
        }
    }
}

impl fmt::Debug for SecretBrokerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBrokerConfig")
            .field("mode", &self.mode)
            .field("url", &self.url)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[REDACTED]"),
            )
            .field("audience", &self.audience)
            .field("grant_recheck_secs", &self.grant_recheck_secs)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpAuthMode {
    #[default]
    Off,
    Log,
    Enforce,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct McpConfig {
    /// `/mcp` authentication mode:
    /// - `"off"` (default when no clients configured): no auth check on `/mcp`.
    /// - `"log"`: evaluate tokens & profile allowlists, log violations (client & profile only, never tokens), and allow requests through for safe rollout.
    /// - `"enforce"`: reject unauthenticated `/mcp` with 401 and disallowed profiles/resources with 403.
    #[serde(alias = "mcp_auth")]
    pub mode: McpAuthMode,
    /// Per-client hashed bearer tokens and profile allowlists.
    /// Can also be supplied via `BROWSERD_MCP_CLIENTS` env var (JSON array).
    pub clients: Vec<McpClientConfig>,
}

impl McpConfig {
    pub fn effective_mode(&self) -> McpAuthMode {
        self.mode
    }
}

fn default_allow_engines() -> Vec<String> {
    vec!["*".to_string()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpClientConfig {
    /// Logical client name (e.g. "marketing", "admin").
    pub name: String,
    /// Hex-encoded SHA-256 hash of the client's bearer token (optional "sha256:" prefix).
    pub token_sha256: String,
    /// Allowed named profiles for this client. Use ["*"] for unrestricted access.
    #[serde(default)]
    pub allowed_profiles: Vec<String>,
    /// Allow sessions without a named profile (ephemeral cookie jar).
    #[serde(default)]
    pub allow_ephemeral: bool,
    /// Allowed browser engines for this client (e.g. `["http"]`, `["http", "auto"]`, or `["*"]`).
    #[serde(default = "default_allow_engines")]
    pub allow_engines: Vec<String>,
    /// Optional canonical secret-broker space ID bound to this client bearer token (D4).
    /// Required when presenting `sbt_` grants so browserd can verify `grant.space == client.space_id`.
    #[serde(default)]
    pub space_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub admin_token: Option<String>,
    pub vault_path: Option<PathBuf>,
    pub vault_passphrase: Option<String>,
    /// Directory where encrypted named session profiles (`profiles/<name>.enc`) are stored.
    pub data_dir: PathBuf,
    /// Idle session timeout in seconds before automatic reaping (default 300s).
    pub idle_timeout_secs: u64,
    /// Optional public base URL (e.g. "https://browserd.lan.tthh.ca") used to construct
    /// directly clickable takeover URLs returned by `request_human_takeover`.
    #[serde(default)]
    pub public_url: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".to_string(),
            admin_token: None,
            vault_path: None,
            vault_passphrase: None,
            data_dir: PathBuf::from("./data"),
            idle_timeout_secs: 300,
            public_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LightpandaConfig {
    /// Path or binary name for on-demand local spawning (default: "lightpanda").
    pub binary: String,
    /// Optional external/Docker CDP WebSocket endpoint (e.g., "ws://lightpanda:9222").
    /// When set, browserd connects directly instead of spawning a local process.
    pub cdp_endpoint: Option<String>,
    /// Startup wait timeout in milliseconds when spawning local lightpanda.
    pub startup_timeout_ms: u64,
    /// Idle timeout in seconds before reaping an idle spawned lightpanda process (default 300s).
    pub idle_timeout_secs: u64,
    /// Extra CLI arguments passed to `lightpanda serve`.
    pub extra_args: Vec<String>,
}

impl Default for LightpandaConfig {
    fn default() -> Self {
        Self {
            binary: "lightpanda".to_string(),
            cdp_endpoint: None,
            startup_timeout_ms: 5_000,
            idle_timeout_secs: 300,
            extra_args: Vec::new(),
        }
    }
}

fn default_chromium_max_sessions() -> usize {
    2
}

fn default_chromium_idle_timeout_secs() -> u64 {
    300
}

fn default_chromium_viewport_width() -> u32 {
    1440
}

fn default_chromium_viewport_height() -> u32 {
    900
}

fn default_chromium_startup_timeout_ms() -> u64 {
    15_000
}

fn default_takeover_token_ttl_secs() -> u64 {
    900
}

fn default_takeover_idle_timeout_secs() -> u64 {
    300
}

fn default_takeover_max_ttl_secs() -> u64 {
    900
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ChromiumConfig {
    /// Base URL of the on-demand `browserd-chromium-launcher` sidecar
    /// (e.g., `"http://browserd-chromium:9223"`).
    /// When unset, `chromium` engine requests fail closed with 503 Service Unavailable.
    pub launcher_url: Option<String>,
    /// Optional shared bearer secret sent to the launcher sidecar. Never logged.
    pub launcher_token: Option<String>,
    /// Maximum concurrent headed Chromium sessions (default: 2).
    #[serde(default = "default_chromium_max_sessions")]
    pub max_sessions: usize,
    /// Idle timeout in seconds for Chromium sessions (default: 300).
    #[serde(default = "default_chromium_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Viewport width in pixels (default: 1440).
    #[serde(default = "default_chromium_viewport_width")]
    pub viewport_width: u32,
    /// Viewport height in pixels (default: 900).
    #[serde(default = "default_chromium_viewport_height")]
    pub viewport_height: u32,
    /// Optional explicit desktop User-Agent override for Chromium sessions.
    /// When unset, headed Chromium uses its native desktop UA (without `HeadlessChrome`).
    pub user_agent: Option<String>,
    /// Startup timeout in milliseconds when spawning a sidecar Chromium session (default: 15000).
    #[serde(default = "default_chromium_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    /// How long an issued takeover link stays valid if nobody opens it (default: 900).
    /// The session idle reaper never reaps a session while its link is pending, so the
    /// session always outlives the link. Env: `BROWSERD_TAKEOVER_TOKEN_TTL_SECS`.
    #[serde(default = "default_takeover_token_ttl_secs")]
    pub takeover_token_ttl_secs: u64,
    /// Idle timeout in seconds before an opened human takeover auto-stops (default: 300).
    #[serde(default = "default_takeover_idle_timeout_secs")]
    pub takeover_idle_timeout_secs: u64,
    /// Hard maximum TTL in seconds for an opened human takeover, counted from when the link
    /// was opened (default: 900).
    #[serde(default = "default_takeover_max_ttl_secs")]
    pub takeover_max_ttl_secs: u64,
}

impl ChromiumConfig {
    pub fn is_configured(&self) -> bool {
        self.launcher_url
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
    }
}

impl Default for ChromiumConfig {
    fn default() -> Self {
        Self {
            launcher_url: None,
            launcher_token: None,
            max_sessions: default_chromium_max_sessions(),
            idle_timeout_secs: default_chromium_idle_timeout_secs(),
            viewport_width: default_chromium_viewport_width(),
            viewport_height: default_chromium_viewport_height(),
            user_agent: None,
            startup_timeout_ms: default_chromium_startup_timeout_ms(),
            takeover_token_ttl_secs: default_takeover_token_ttl_secs(),
            takeover_idle_timeout_secs: default_takeover_idle_timeout_secs(),
            takeover_max_ttl_secs: default_takeover_max_ttl_secs(),
        }
    }
}

impl fmt::Debug for ChromiumConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChromiumConfig")
            .field("launcher_url", &self.launcher_url)
            .field(
                "launcher_token",
                &self.launcher_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("max_sessions", &self.max_sessions)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("viewport_width", &self.viewport_width)
            .field("viewport_height", &self.viewport_height)
            .field("user_agent", &self.user_agent)
            .field("takeover_token_ttl_secs", &self.takeover_token_ttl_secs)
            .field(
                "takeover_idle_timeout_secs",
                &self.takeover_idle_timeout_secs,
            )
            .field("takeover_max_ttl_secs", &self.takeover_max_ttl_secs)
            .field("startup_timeout_ms", &self.startup_timeout_ms)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DefaultsConfig {
    pub engine: EngineMode,
    pub user_agent: String,
    pub timeout_ms: u64,
    pub max_redirects: usize,
    #[serde(alias = "extra_headers")]
    pub headers: HashMap<String, String>,
    pub proxy: Option<String>,
    pub init_scripts: Vec<String>,
    pub block_resource_types: Vec<String>,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            engine: EngineMode::Auto,
            user_agent: "browserd/0.2 (AI-Agent; +https://github.com/browserd)".to_string(),
            timeout_ms: 15_000,
            max_redirects: 10,
            headers: HashMap::new(),
            proxy: None,
            init_scripts: Vec::new(),
            block_resource_types: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainProfile {
    pub engine: Option<EngineMode>,
    pub user_agent: Option<String>,
    pub timeout_ms: Option<u64>,
    #[serde(alias = "extra_headers")]
    pub headers: HashMap<String, String>,
    pub proxy: Option<String>,
    pub init_scripts: Vec<String>,
    pub block_resource_types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveDomainProfile {
    pub engine: EngineMode,
    pub user_agent: String,
    /// Domain-specific User-Agent override, if explicitly set on the matched domain profile.
    pub domain_user_agent: Option<String>,
    pub timeout_ms: u64,
    pub max_redirects: usize,
    pub headers: Vec<(String, String)>,
    pub proxy: Option<String>,
    pub init_scripts: Vec<String>,
    pub block_resource_types: Vec<String>,
}

impl Config {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| BrowserError::Config(format!("failed to read {}: {e}", path.display())))?;
        let cfg: Config = toml::from_str(&raw).map_err(|e| {
            BrowserError::Config(format!("failed to parse {}: {e}", path.display()))
        })?;
        Ok(cfg)
    }

    pub fn load_optional(path: Option<&Path>) -> Result<Self> {
        match path {
            Some(p) if p.exists() => Self::load_from_path(p),
            Some(p) => Err(BrowserError::Config(format!(
                "config file not found: {}",
                p.display()
            ))),
            None => {
                let default_path = Path::new("config.toml");
                if default_path.exists() {
                    Self::load_from_path(default_path)
                } else {
                    Ok(Self::default())
                }
            }
        }
    }

    /// Resolve the effective profile for a given hostname.
    /// Exact host match takes priority; otherwise the longest matching wildcard
    /// (`*.example.com` or `.example.com`) is applied on top of defaults.
    pub fn resolve_domain(&self, host: &str) -> EffectiveDomainProfile {
        let host_lower = host.to_ascii_lowercase();

        let matched = self.domains.get(&host_lower).or_else(|| {
            self.domains
                .iter()
                .filter_map(|(pattern, profile)| {
                    let pat = pattern.to_ascii_lowercase();
                    let suffix = pat.strip_prefix("*.").or_else(|| pat.strip_prefix('.'))?;
                    if host_lower == suffix || host_lower.ends_with(&format!(".{suffix}")) {
                        Some((suffix.len(), profile))
                    } else {
                        None
                    }
                })
                .max_by_key(|(len, _)| *len)
                .map(|(_, profile)| profile)
        });

        let mut merged_headers = self.defaults.headers.clone();
        if let Some(p) = matched {
            for (k, v) in &p.headers {
                merged_headers.insert(k.clone(), v.clone());
            }
        }
        let mut headers: Vec<(String, String)> = merged_headers.into_iter().collect();
        headers.sort_by(|a, b| a.0.cmp(&b.0));

        let mut init_scripts = self.defaults.init_scripts.clone();
        if let Some(p) = matched {
            init_scripts.extend(p.init_scripts.iter().cloned());
        }

        let mut block_resource_types = self.defaults.block_resource_types.clone();
        if let Some(p) = matched {
            for rt in &p.block_resource_types {
                if !block_resource_types.contains(rt) {
                    block_resource_types.push(rt.clone());
                }
            }
        }

        let domain_user_agent = matched.and_then(|p| p.user_agent.clone());

        EffectiveDomainProfile {
            engine: matched
                .and_then(|p| p.engine)
                .unwrap_or(self.defaults.engine),
            user_agent: domain_user_agent
                .clone()
                .unwrap_or_else(|| self.defaults.user_agent.clone()),
            domain_user_agent,
            timeout_ms: matched
                .and_then(|p| p.timeout_ms)
                .unwrap_or(self.defaults.timeout_ms),
            max_redirects: self.defaults.max_redirects,
            headers,
            proxy: matched
                .and_then(|p| p.proxy.clone())
                .or_else(|| self.defaults.proxy.clone()),
            init_scripts,
            block_resource_types,
        }
    }
}
