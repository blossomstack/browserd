use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{BrowserError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub defaults: DefaultsConfig,
    pub domains: HashMap<String, DomainProfile>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            defaults: DefaultsConfig::default(),
            domains: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind: String,
    pub admin_token: Option<String>,
    pub vault_path: Option<PathBuf>,
    pub vault_passphrase: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".to_string(),
            admin_token: None,
            vault_path: None,
            vault_passphrase: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DefaultsConfig {
    pub engine: String,
    pub user_agent: String,
    pub timeout_ms: u64,
    pub max_redirects: usize,
    pub headers: HashMap<String, String>,
    pub proxy: Option<String>,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            engine: "tier0".to_string(),
            user_agent: "browserd/0.1 (AI-Agent; +https://github.com/browserd)".to_string(),
            timeout_ms: 15_000,
            max_redirects: 10,
            headers: HashMap::new(),
            proxy: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainProfile {
    pub engine: Option<String>,
    pub user_agent: Option<String>,
    pub timeout_ms: Option<u64>,
    pub headers: HashMap<String, String>,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveDomainProfile {
    pub engine: String,
    pub user_agent: String,
    pub timeout_ms: u64,
    pub max_redirects: usize,
    pub headers: Vec<(String, String)>,
    pub proxy: Option<String>,
}

impl Config {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| BrowserError::Config(format!("failed to read {}: {e}", path.display())))?;
        let cfg: Config = toml::from_str(&raw)
            .map_err(|e| BrowserError::Config(format!("failed to parse {}: {e}", path.display())))?;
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
                    let suffix = pat
                        .strip_prefix("*.")
                        .or_else(|| pat.strip_prefix('.'))?;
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

        EffectiveDomainProfile {
            engine: matched
                .and_then(|p| p.engine.clone())
                .unwrap_or_else(|| self.defaults.engine.clone()),
            user_agent: matched
                .and_then(|p| p.user_agent.clone())
                .unwrap_or_else(|| self.defaults.user_agent.clone()),
            timeout_ms: matched
                .and_then(|p| p.timeout_ms)
                .unwrap_or(self.defaults.timeout_ms),
            max_redirects: self.defaults.max_redirects,
            headers,
            proxy: matched
                .and_then(|p| p.proxy.clone())
                .or_else(|| self.defaults.proxy.clone()),
        }
    }
}
