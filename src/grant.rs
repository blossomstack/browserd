use std::collections::HashMap;
use std::fmt;
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::auth::McpClientIdentity;
use crate::config::{SecretBrokerConfig, SecretBrokerMode};
use crate::error::{BrowserError, Result};

/// Maximum consecutive transient recheck failures (broker unreachable / non-200)
/// before a grant-backed session is terminated (S14).
pub const MAX_CONSECUTIVE_RECHECK_FAILURES: u32 = 2;

/// Session-scoped authorization state backed by a secret-broker `sbt_` grant (D4, S14).
///
/// Stored on a single `SessionRecord` and never shared across sessions or callers.
/// The raw `sbt_` token is held in `Zeroizing<String>` solely for periodic S14
/// re-introspection and is never logged or formatted in `Debug`.
pub struct SessionGrant {
    token: Zeroizing<String>,
    pub token_id: Option<String>,
    pub profile: String,
    pub space_id: String,
    pub expires_at: DateTime<Utc>,
    pub last_recheck: Instant,
    pub consecutive_failures: u32,
}

impl SessionGrant {
    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.expires_at
    }

    pub fn token_str(&self) -> &str {
        self.token.as_str()
    }
}

impl fmt::Debug for SessionGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionGrant")
            .field("token", &"[REDACTED]")
            .field("token_id", &self.token_id)
            .field("profile", &self.profile)
            .field("space_id", &self.space_id)
            .field("expires_at", &self.expires_at)
            .field("consecutive_failures", &self.consecutive_failures)
            .finish()
    }
}

#[derive(Debug)]
pub enum IntrospectOutcome {
    /// Grant is active and matches audience, profile, space, and expiry.
    Active {
        token_id: Option<String>,
        expires_at: DateTime<Utc>,
    },
    /// Grant is inactive, revoked, expired, or does not authorize the requested profile/space/audience.
    Inactive { reason: String },
    /// Broker could not be reached, returned a non-200 status, or returned malformed JSON.
    Unreachable { reason: String },
}

#[derive(Serialize)]
struct IntrospectRequest<'a> {
    token: &'a str,
    audience: &'a str,
}

#[derive(Deserialize)]
struct IntrospectResponse {
    active: bool,
    #[serde(default)]
    token_id: Option<String>,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    claims: Option<HashMap<String, String>>,
}

/// Validates `sbt_` grants against `secret-broker` (`POST /v1/introspect`) with fail-closed semantics.
#[derive(Clone)]
pub struct GrantValidator {
    mode: SecretBrokerMode,
    introspect_url: Option<String>,
    credential: Option<Zeroizing<String>>,
    audience: String,
    recheck_interval: StdDuration,
    http: reqwest::Client,
}

impl fmt::Debug for GrantValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantValidator")
            .field("mode", &self.mode)
            .field("introspect_url", &self.introspect_url)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[REDACTED]"),
            )
            .field("audience", &self.audience)
            .field("recheck_interval", &self.recheck_interval)
            .finish()
    }
}

impl GrantValidator {
    pub fn from_config(cfg: &SecretBrokerConfig) -> Self {
        let introspect_url = cfg
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|base| format!("{}/v1/introspect", base.trim_end_matches('/')));

        let credential = cfg
            .credential
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string()));

        let audience = if cfg.audience.trim().is_empty() {
            "svc:browserd".to_string()
        } else {
            cfg.audience.trim().to_string()
        };

        let recheck_secs = cfg.grant_recheck_secs.max(1);
        let timeout_ms = cfg.timeout_ms.max(100);

        // Disable HTTP redirects so the broker tool credential is never forwarded to another host.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(StdDuration::from_millis(timeout_ms))
            .build()
            .expect("failed to build secret-broker HTTP client");

        Self {
            mode: cfg.mode,
            introspect_url,
            credential,
            audience,
            recheck_interval: StdDuration::from_secs(recheck_secs),
            http,
        }
    }

    pub fn mode(&self) -> SecretBrokerMode {
        self.mode
    }

    pub fn recheck_interval(&self) -> StdDuration {
        self.recheck_interval
    }

    /// Authorize `session_create` according to `secret_broker.mode` (D4).
    ///
    /// - `Off`: `grant = None` succeeds (`Ok(None)`); presenting a `grant` is rejected (fail closed).
    /// - `Optional`: `grant = None` keeps existing static-token behavior (`Ok(None)`);
    ///   `grant = Some(...)` introspects against `secret-broker` (fail closed).
    /// - `Required`: named profiles MUST present a valid `sbt_` grant (fail closed);
    ///   ephemeral sessions (`profile = None, grant = None`) continue to use `allow_ephemeral`.
    pub async fn authorize_session_create(
        &self,
        client: &McpClientIdentity,
        profile: Option<&str>,
        grant: Option<&str>,
    ) -> Result<Option<SessionGrant>> {
        match (self.mode, profile, grant) {
            (SecretBrokerMode::Off, _, None) => Ok(None),
            (SecretBrokerMode::Off, _, Some(_)) => Err(BrowserError::Forbidden(
                "sbt_ grants are disabled (secret_broker.mode = off)".to_string(),
            )),
            (SecretBrokerMode::Optional, _, None) => Ok(None),
            (SecretBrokerMode::Required, None, None) => Ok(None),
            (SecretBrokerMode::Required, Some(_), None) => Err(BrowserError::Forbidden(
                "profile access requires an sbt_ grant (secret_broker.mode = required)".to_string(),
            )),
            (SecretBrokerMode::Optional | SecretBrokerMode::Required, None, Some(_)) => Err(
                BrowserError::Forbidden("sbt_ grant requires a named profile".to_string()),
            ),
            (SecretBrokerMode::Optional | SecretBrokerMode::Required, Some(prof), Some(raw)) => {
                let grant_state = self.validate_initial_grant(client, prof, raw).await?;
                Ok(Some(grant_state))
            }
        }
    }

    async fn validate_initial_grant(
        &self,
        client: &McpClientIdentity,
        profile: &str,
        raw_token: &str,
    ) -> Result<SessionGrant> {
        let token = raw_token.trim();
        if !is_plausible_sbt_token(token) {
            tracing::warn!(
                client = %client.name,
                profile = %profile,
                reason = "invalid_token_format",
                "sbt_ grant denied"
            );
            return Err(BrowserError::Forbidden(
                "invalid sbt_ grant token".to_string(),
            ));
        }

        let Some(caller_space) = client
            .space_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            tracing::warn!(
                client = %client.name,
                profile = %profile,
                reason = "client_missing_space_id",
                "sbt_ grant denied: client bearer is not bound to a canonical space_id"
            );
            return Err(BrowserError::Forbidden(format!(
                "client '{}' has no space_id configured for sbt_ grant verification",
                client.name
            )));
        };

        match self.introspect(token, profile, caller_space).await {
            IntrospectOutcome::Active {
                token_id,
                expires_at,
            } => {
                tracing::info!(
                    client = %client.name,
                    profile = %profile,
                    space = %caller_space,
                    token_id = %token_id.as_deref().unwrap_or("-"),
                    expires_at = %expires_at.to_rfc3339(),
                    "sbt_ grant authorized"
                );
                Ok(SessionGrant {
                    token: Zeroizing::new(token.to_string()),
                    token_id,
                    profile: profile.to_string(),
                    space_id: caller_space.to_string(),
                    expires_at,
                    last_recheck: Instant::now(),
                    consecutive_failures: 0,
                })
            }
            IntrospectOutcome::Inactive { reason } => {
                tracing::warn!(
                    client = %client.name,
                    profile = %profile,
                    space = %caller_space,
                    reason = %reason,
                    "sbt_ grant denied"
                );
                Err(BrowserError::Forbidden(format!(
                    "sbt_ grant denied: {reason}"
                )))
            }
            IntrospectOutcome::Unreachable { reason } => {
                tracing::warn!(
                    client = %client.name,
                    profile = %profile,
                    space = %caller_space,
                    reason = %reason,
                    "sbt_ grant introspection failed closed"
                );
                Err(BrowserError::Forbidden(
                    "sbt_ grant verification unavailable (fail closed)".to_string(),
                ))
            }
        }
    }

    /// Re-introspect an existing session's grant (S14).
    pub async fn recheck_grant(&self, grant: &SessionGrant) -> IntrospectOutcome {
        self.introspect(grant.token_str(), &grant.profile, &grant.space_id)
            .await
    }

    async fn introspect(
        &self,
        token: &str,
        expected_profile: &str,
        expected_space_id: &str,
    ) -> IntrospectOutcome {
        let Some(ref url) = self.introspect_url else {
            return IntrospectOutcome::Unreachable {
                reason: "secret_broker.url is not configured".to_string(),
            };
        };
        let Some(ref cred) = self.credential else {
            return IntrospectOutcome::Unreachable {
                reason: "secret_broker.credential is not configured".to_string(),
            };
        };

        let body = IntrospectRequest {
            token,
            audience: &self.audience,
        };

        let resp = match self
            .http
            .post(url)
            .bearer_auth(cred.as_str())
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let kind = if e.is_timeout() {
                    "timeout"
                } else if e.is_connect() {
                    "connect_error"
                } else {
                    "transport_error"
                };
                return IntrospectOutcome::Unreachable {
                    reason: format!("broker request failed ({kind})"),
                };
            }
        };

        let status = resp.status();
        if status != reqwest::StatusCode::OK {
            return IntrospectOutcome::Unreachable {
                reason: format!("broker returned HTTP {}", status.as_u16()),
            };
        }

        let parsed: IntrospectResponse = match resp.json().await {
            Ok(p) => p,
            Err(_) => {
                return IntrospectOutcome::Unreachable {
                    reason: "broker returned invalid JSON".to_string(),
                };
            }
        };

        if !parsed.active {
            return IntrospectOutcome::Inactive {
                reason: "grant is inactive or revoked".to_string(),
            };
        }

        if parsed.audience.as_deref() != Some(self.audience.as_str()) {
            return IntrospectOutcome::Inactive {
                reason: "grant audience mismatch".to_string(),
            };
        }

        let grant_space = parsed
            .space
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if grant_space != Some(expected_space_id) {
            return IntrospectOutcome::Inactive {
                reason: "grant space does not match caller space".to_string(),
            };
        }

        let grant_profile = parsed
            .claims
            .as_ref()
            .and_then(|c| c.get("profile"))
            .map(|s| s.as_str());
        if grant_profile != Some(expected_profile) {
            return IntrospectOutcome::Inactive {
                reason: "grant does not authorize requested profile".to_string(),
            };
        }

        let Some(exp_raw) = parsed.expires_at.as_deref() else {
            return IntrospectOutcome::Inactive {
                reason: "grant missing expires_at".to_string(),
            };
        };
        let expires_at = match DateTime::parse_from_rfc3339(exp_raw) {
            Ok(dt) => dt.with_timezone(&Utc),
            Err(_) => {
                return IntrospectOutcome::Inactive {
                    reason: "grant has invalid expires_at timestamp".to_string(),
                };
            }
        };
        if expires_at <= Utc::now() {
            return IntrospectOutcome::Inactive {
                reason: "grant is expired".to_string(),
            };
        }

        IntrospectOutcome::Active {
            token_id: parsed.token_id,
            expires_at,
        }
    }
}

fn is_plausible_sbt_token(token: &str) -> bool {
    token.starts_with("sbt_")
        && token.len() > 4
        && !token.bytes().any(|b| b.is_ascii_whitespace() || b < 0x21)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn debug_impls_redact_raw_tokens_and_credentials() {
        let raw_cred = "sb_tool_super_secret_credential_12345";
        let raw_grant = "sbt_super_secret_grant_token_67890";

        let cfg = SecretBrokerConfig {
            mode: SecretBrokerMode::Required,
            url: Some("https://secrets.lan.tthh.ca".to_string()),
            credential: Some(raw_cred.to_string()),
            ..Default::default()
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains(raw_cred));
        assert!(cfg_dbg.contains("[REDACTED]"));

        let validator = GrantValidator::from_config(&cfg);
        let val_dbg = format!("{validator:?}");
        assert!(!val_dbg.contains(raw_cred));
        assert!(val_dbg.contains("[REDACTED]"));

        let grant = SessionGrant {
            token: Zeroizing::new(raw_grant.to_string()),
            token_id: Some("tok_abc123".to_string()),
            profile: "work".to_string(),
            space_id: "b8ywrvat".to_string(),
            expires_at: Utc::now() + Duration::minutes(10),
            last_recheck: Instant::now(),
            consecutive_failures: 0,
        };
        let grant_dbg = format!("{grant:?}");
        assert!(!grant_dbg.contains(raw_grant));
        assert!(grant_dbg.contains("[REDACTED]"));
        assert!(grant_dbg.contains("tok_abc123"));
    }

    #[tokio::test]
    async fn authorize_mode_matrix_enforces_fail_closed_rules() {
        let client = McpClientIdentity {
            name: "random".to_string(),
            allowed_profiles: vec!["work".to_string()],
            allow_ephemeral: true,
            allow_engines: vec!["*".to_string()],
            space_id: Some("b8ywrvat".to_string()),
        };

        // Mode Off: no grant ok, presenting grant rejected
        let off = GrantValidator::from_config(&SecretBrokerConfig::default());
        assert!(off
            .authorize_session_create(&client, Some("work"), None)
            .await
            .unwrap()
            .is_none());
        assert!(off
            .authorize_session_create(&client, Some("work"), Some("sbt_abc"))
            .await
            .is_err());

        // Mode Optional: no grant ok, grant without profile rejected
        let opt = GrantValidator::from_config(&SecretBrokerConfig {
            mode: SecretBrokerMode::Optional,
            ..Default::default()
        });
        assert!(opt
            .authorize_session_create(&client, Some("work"), None)
            .await
            .unwrap()
            .is_none());
        assert!(opt
            .authorize_session_create(&client, None, Some("sbt_abc"))
            .await
            .is_err());

        // Mode Required: ephemeral without grant ok, named profile without grant rejected
        let req = GrantValidator::from_config(&SecretBrokerConfig {
            mode: SecretBrokerMode::Required,
            ..Default::default()
        });
        assert!(req
            .authorize_session_create(&client, None, None)
            .await
            .unwrap()
            .is_none());
        assert!(req
            .authorize_session_create(&client, Some("work"), None)
            .await
            .is_err());
        // Non-sbt_ prefix rejected immediately without leaking token in error
        let err = req
            .authorize_session_create(&client, Some("work"), Some("bad_secret_token_xyz"))
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("bad_secret_token_xyz"));
    }
}
