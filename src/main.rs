use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use qrcode::render::unicode;
use qrcode::QrCode;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use browserd::auth::generate_bearer_token;
use browserd::config::{Config, McpAuthMode, McpClientConfig, SecretBrokerMode};
use browserd::secrets::{SecretBroker, SecretKind};
use browserd::server::{build_router, run_mcp_stdio, spawn_idle_reaper, AppState};

#[derive(Debug, Parser)]
#[command(
    name = "browserd",
    version,
    about = "Lightweight zero-Chromium browser-use daemon & CLI for AI agents"
)]
struct Cli {
    /// Path to config.toml (server mode)
    #[arg(short, long, env = "BROWSERD_CONFIG")]
    config: Option<PathBuf>,

    /// Address to bind HTTP/MCP server (overrides config.toml)
    #[arg(short, long, env = "BROWSERD_BIND")]
    bind: Option<String>,

    /// Admin bearer token for POST /admin/secrets
    #[arg(long, env = "BROWSERD_ADMIN_TOKEN")]
    admin_token: Option<String>,

    /// Path to encrypted secret vault file
    #[arg(long, env = "BROWSERD_VAULT_PATH")]
    vault_path: Option<PathBuf>,

    /// Passphrase for encrypted secret vault & named session profiles
    #[arg(long, env = "BROWSERD_VAULT_PASSPHRASE")]
    vault_passphrase: Option<String>,

    /// `/mcp` auth mode override: off | log | enforce
    #[arg(long, env = "BROWSERD_MCP_AUTH")]
    mcp_auth: Option<String>,

    /// JSON array of MCP client configs (`[{"name":...,"token_sha256":...,"allowed_profiles":[...]}]`)
    #[arg(long, env = "BROWSERD_MCP_CLIENTS")]
    mcp_clients: Option<String>,

    /// secret-broker sbt_ grant mode override: off | optional | required
    #[arg(long, env = "BROWSERD_SECRET_BROKER_MODE")]
    secret_broker_mode: Option<String>,

    /// Base URL of secret-broker for POST /v1/introspect
    #[arg(long, env = "BROWSERD_SECRET_BROKER_URL")]
    secret_broker_url: Option<String>,

    /// Tool bearer credential for secret-broker (svc:browserd)
    #[arg(long, env = "BROWSERD_SECRET_BROKER_CREDENTIAL")]
    secret_broker_credential: Option<String>,

    /// Re-introspection interval in seconds for grant-backed sessions (default 300)
    #[arg(long, env = "BROWSERD_SECRET_BROKER_RECHECK_SECS")]
    secret_broker_recheck_secs: Option<u64>,

    /// Base URL of the opt-in headed Chromium sidecar launcher (e.g. http://browserd-chromium:9223)
    #[arg(long, env = "BROWSERD_CHROMIUM_URL")]
    chromium_url: Option<String>,

    /// Optional shared bearer token for the Chromium sidecar launcher (never logged)
    #[arg(long, env = "BROWSERD_CHROMIUM_TOKEN")]
    chromium_token: Option<String>,

    /// Maximum concurrent headed Chromium sessions (default 2)
    #[arg(long, env = "BROWSERD_CHROMIUM_MAX_SESSIONS")]
    chromium_max_sessions: Option<usize>,

    /// Idle timeout in seconds for headed Chromium sessions (default 300)
    #[arg(long, env = "BROWSERD_CHROMIUM_IDLE_TIMEOUT_SECS")]
    chromium_idle_timeout_secs: Option<u64>,

    /// How long an unopened human takeover link stays valid, in seconds (default 900)
    #[arg(long, env = "BROWSERD_TAKEOVER_TOKEN_TTL_SECS")]
    takeover_token_ttl_secs: Option<u64>,

    /// Idle timeout in seconds for an opened human takeover (default 300)
    #[arg(long, env = "BROWSERD_TAKEOVER_IDLE_TIMEOUT_SECS")]
    takeover_idle_timeout_secs: Option<u64>,

    /// Hard max duration in seconds of an opened human takeover (default 900)
    #[arg(long, env = "BROWSERD_TAKEOVER_MAX_TTL_SECS")]
    takeover_max_ttl_secs: Option<u64>,

    /// Optional public base URL (e.g. https://browserd.lan.tthh.ca) for takeover links
    #[arg(long, env = "BROWSERD_PUBLIC_URL")]
    public_url: Option<String>,

    /// Run MCP JSON-RPC 2.0 server over stdin/stdout instead of HTTP
    #[arg(long)]
    mcp_stdio: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Check health and engine status of a running browserd instance
    Health {
        #[arg(long, env = "BROWSERD_URL", default_value = "http://127.0.0.1:8420")]
        url: String,
    },
    /// Manage origin-bound secrets on a running browserd instance
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    /// Print a browserd://pair URI and scannable terminal QR code for BrowserdKey iOS
    #[command(alias = "pair-qr")]
    PairUrl {
        #[arg(
            long,
            env = "BROWSERD_URL",
            default_value = "http://192.168.68.52:8420"
        )]
        url: String,

        /// Admin bearer token (or set BROWSERD_ADMIN_TOKEN)
        #[arg(long, env = "BROWSERD_ADMIN_TOKEN")]
        token: Option<String>,
    },
    /// Generate a random `/mcp` client bearer token and its SHA-256 hash + config snippets
    TokenGen {
        /// Logical client name (e.g. "marketing", "admin")
        #[arg(long)]
        name: String,

        /// Allowed profile name (repeatable; use "*" for unrestricted)
        #[arg(long = "profile", default_value = "*")]
        profiles: Vec<String>,

        /// Allowed browser engine (repeatable: *, auto, http, lightpanda, chromium; default "*")
        #[arg(long = "engine", default_value = "*")]
        engines: Vec<String>,

        /// Optional canonical secret-broker space ID bound to this client (D4)
        #[arg(long)]
        space_id: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSecretKind {
    Password,
    Totp,
}

impl From<CliSecretKind> for SecretKind {
    fn from(k: CliSecretKind) -> Self {
        match k {
            CliSecretKind::Password => SecretKind::Password,
            CliSecretKind::Totp => SecretKind::Totp,
        }
    }
}

#[derive(Debug, Subcommand)]
enum SecretCommands {
    /// Add or update an origin-bound password or TOTP secret
    Add {
        #[arg(long, env = "BROWSERD_URL", default_value = "http://127.0.0.1:8420")]
        url: String,

        /// Secret handle (e.g. github_pass)
        #[arg(long)]
        handle: String,

        /// Secret kind: password or totp
        #[arg(long, value_enum, default_value = "password")]
        kind: CliSecretKind,

        /// Allowed origin (repeatable, e.g. --origin https://github.com)
        #[arg(long = "origin", required = true)]
        origins: Vec<String>,

        /// Secret value (password, Base32 seed, or otpauth:// URI). If omitted, reads from stdin.
        #[arg(long)]
        value: Option<String>,

        /// Optional TTL (e.g. 15m, 1h, 24h, 3600, or never)
        #[arg(long)]
        ttl: Option<String>,

        /// Store in RAM only (not persisted to encrypted vault)
        #[arg(long)]
        ephemeral: bool,

        /// Optional profile scope for MCP client allowlists
        #[arg(long)]
        profile: Option<String>,

        /// Admin bearer token (or set BROWSERD_ADMIN_TOKEN)
        #[arg(long, env = "BROWSERD_ADMIN_TOKEN")]
        token: Option<String>,
    },
    /// List active secret handles and allowed origins (never shows values)
    List {
        #[arg(long, env = "BROWSERD_URL", default_value = "http://127.0.0.1:8420")]
        url: String,
    },
    /// Delete/revoke a secret by handle
    Delete {
        #[arg(long, env = "BROWSERD_URL", default_value = "http://127.0.0.1:8420")]
        url: String,

        /// Secret handle to delete
        #[arg(long)]
        handle: String,

        /// Admin bearer token (or set BROWSERD_ADMIN_TOKEN)
        #[arg(long, env = "BROWSERD_ADMIN_TOKEN")]
        token: Option<String>,
    },
}

fn parse_ttl_secs(raw: &str) -> anyhow::Result<Option<i64>> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "never" || s == "none" {
        return Ok(None);
    }
    if let Some(m) = s.strip_suffix('m') {
        return Ok(Some(m.parse::<i64>()? * 60));
    }
    if let Some(h) = s.strip_suffix('h') {
        return Ok(Some(h.parse::<i64>()? * 3600));
    }
    if let Some(d) = s.strip_suffix('d') {
        return Ok(Some(d.parse::<i64>()? * 86_400));
    }
    if let Some(sec) = s.strip_suffix('s') {
        return Ok(Some(sec.parse::<i64>()?));
    }
    Ok(Some(s.parse::<i64>()?))
}

async fn run_cli_command(cmd: Commands) -> anyhow::Result<()> {
    let client = reqwest::Client::new();
    match cmd {
        Commands::TokenGen {
            name,
            profiles,
            engines,
            space_id,
        } => {
            let (token, hash) = generate_bearer_token();
            let mut entry = json!({
                "name": name,
                "token_sha256": hash,
                "allowed_profiles": profiles,
                "allow_engines": engines,
            });
            if let Some(ref sid) = space_id {
                entry["space_id"] = Value::String(sid.clone());
            }
            let env_entry = json!([entry]);
            println!("Plaintext token (give to client; NEVER commit to git):\n  {token}\n");
            println!("SHA-256 hash (safe for config.toml / env):\n  {hash}\n");
            println!("config.toml snippet:");
            println!("  [mcp]");
            println!("  mode = \"log\"  # switch to \"enforce\" after all callers send tokens\n");
            println!("  [[mcp.clients]]");
            println!("  name = \"{name}\"");
            println!("  token_sha256 = \"{hash}\"");
            println!("  allowed_profiles = {profiles:?}");
            println!("  allow_engines = {engines:?}");
            if let Some(ref sid) = space_id {
                println!("  space_id = \"{sid}\"");
            }
            println!();
            println!("BROWSERD_MCP_CLIENTS env snippet:");
            println!(
                "  BROWSERD_MCP_CLIENTS='{}'",
                serde_json::to_string(&env_entry)?
            );
        }
        Commands::PairUrl { url, token } => {
            let token = token.ok_or_else(|| {
                anyhow::anyhow!("missing admin token: pass --token or set BROWSERD_ADMIN_TOKEN")
            })?;
            let clean_url = url.trim().trim_end_matches('/');
            let uri = format!(
                "browserd://pair?url={}&token={}",
                urlencoding::encode(clean_url),
                urlencoding::encode(token.trim())
            );
            let code = QrCode::new(uri.as_bytes())?;
            let rendered = code
                .render::<unicode::Dense1x2>()
                .dark_color(unicode::Dense1x2::Light)
                .light_color(unicode::Dense1x2::Dark)
                .build();
            println!("{rendered}\n");
            println!("Pairing URI (scan with BrowserdKey iOS):\n{uri}");
        }
        Commands::Health { url } => {
            let base = url.trim_end_matches('/');
            let resp = client.get(format!("{base}/health")).send().await?;
            let status = resp.status();
            let body: Value = resp.json().await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            if !status.is_success() {
                anyhow::bail!("health check failed with status {status}");
            }
        }
        Commands::Secret { action } => match action {
            SecretCommands::Add {
                url,
                handle,
                kind,
                origins,
                value,
                ttl,
                ephemeral,
                profile,
                token,
            } => {
                let token = token.ok_or_else(|| {
                    anyhow::anyhow!("missing admin token: pass --token or set BROWSERD_ADMIN_TOKEN")
                })?;
                let secret_value = match value {
                    Some(v) => v,
                    None => {
                        let mut buf = String::new();
                        std::io::stdin().read_to_string(&mut buf)?;
                        let trimmed = buf.trim().to_string();
                        if trimmed.is_empty() {
                            anyhow::bail!("no secret value provided via --value or stdin");
                        }
                        trimmed
                    }
                };
                let ttl_secs = match ttl {
                    Some(ref t) => parse_ttl_secs(t)?,
                    None => None,
                };
                let base = url.trim_end_matches('/');
                let kind_val: SecretKind = kind.into();
                let resp = client
                    .post(format!("{base}/admin/secrets"))
                    .bearer_auth(&token)
                    .json(&json!({
                        "action": "put",
                        "handle": handle,
                        "kind": kind_val,
                        "value": secret_value,
                        "allowed_origins": origins,
                        "ttl_secs": ttl_secs,
                        "ephemeral": ephemeral,
                        "profile": profile,
                    }))
                    .send()
                    .await?;
                let status = resp.status();
                let body: Value = resp.json().await?;
                println!("{}", serde_json::to_string_pretty(&body)?);
                if !status.is_success() {
                    anyhow::bail!("secret add failed ({status})");
                }
            }
            SecretCommands::List { url } => {
                let base = url.trim_end_matches('/');
                let resp = client.get(format!("{base}/secrets")).send().await?;
                let status = resp.status();
                let body: Value = resp.json().await?;
                println!("{}", serde_json::to_string_pretty(&body)?);
                if !status.is_success() {
                    anyhow::bail!("secret list failed ({status})");
                }
            }
            SecretCommands::Delete { url, handle, token } => {
                let token = token.ok_or_else(|| {
                    anyhow::anyhow!("missing admin token: pass --token or set BROWSERD_ADMIN_TOKEN")
                })?;
                let base = url.trim_end_matches('/');
                let resp = client
                    .post(format!("{base}/admin/secrets"))
                    .bearer_auth(&token)
                    .json(&json!({
                        "action": "delete",
                        "handle": handle,
                    }))
                    .send()
                    .await?;
                let status = resp.status();
                let body: Value = resp.json().await?;
                println!("{}", serde_json::to_string_pretty(&body)?);
                if !status.is_success() {
                    anyhow::bail!("secret delete failed ({status})");
                }
            }
        },
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if let Some(cmd) = cli.command {
        return run_cli_command(cmd).await;
    }

    // Always log to stderr so `--mcp-stdio` keeps stdout strictly JSON-RPC
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("browserd=info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut cfg = Config::load_optional(cli.config.as_deref())?;
    if let Some(ref mode_raw) = cli.mcp_auth {
        cfg.mcp.mode = match mode_raw.trim().to_ascii_lowercase().as_str() {
            "off" => McpAuthMode::Off,
            "log" => McpAuthMode::Log,
            "enforce" => McpAuthMode::Enforce,
            other => anyhow::bail!("invalid BROWSERD_MCP_AUTH '{other}': expected off|log|enforce"),
        };
    }
    if let Some(ref clients_raw) = cli.mcp_clients {
        let trimmed = clients_raw.trim();
        if !trimmed.is_empty() {
            let parsed: Vec<McpClientConfig> = serde_json::from_str(trimmed)
                .map_err(|e| anyhow::anyhow!("invalid BROWSERD_MCP_CLIENTS JSON: {e}"))?;
            cfg.mcp.clients = parsed;
        }
    }
    if let Some(ref mode_raw) = cli.secret_broker_mode {
        cfg.secret_broker.mode = match mode_raw.trim().to_ascii_lowercase().as_str() {
            "off" => SecretBrokerMode::Off,
            "optional" => SecretBrokerMode::Optional,
            "required" => SecretBrokerMode::Required,
            other => anyhow::bail!(
                "invalid BROWSERD_SECRET_BROKER_MODE '{other}': expected off|optional|required"
            ),
        };
    }
    if let Some(url) = cli.secret_broker_url {
        let trimmed = url.trim().to_string();
        if !trimmed.is_empty() {
            cfg.secret_broker.url = Some(trimmed);
        }
    }
    if let Some(cred) = cli.secret_broker_credential {
        let trimmed = cred.trim().to_string();
        if !trimmed.is_empty() {
            cfg.secret_broker.credential = Some(trimmed);
        }
    }
    if let Some(secs) = cli.secret_broker_recheck_secs {
        cfg.secret_broker.grant_recheck_secs = secs;
    }
    if let Some(url) = cli.chromium_url {
        let trimmed = url.trim().to_string();
        if !trimmed.is_empty() {
            cfg.chromium.launcher_url = Some(trimmed);
        }
    }
    if let Some(token) = cli.chromium_token {
        let trimmed = token.trim().to_string();
        if !trimmed.is_empty() {
            cfg.chromium.launcher_token = Some(trimmed);
        }
    }
    if let Some(max) = cli.chromium_max_sessions {
        cfg.chromium.max_sessions = max;
    }
    if let Some(secs) = cli.chromium_idle_timeout_secs {
        cfg.chromium.idle_timeout_secs = secs;
    }
    if let Some(secs) = cli.takeover_token_ttl_secs {
        cfg.chromium.takeover_token_ttl_secs = secs;
    }
    if let Some(secs) = cli.takeover_idle_timeout_secs {
        cfg.chromium.takeover_idle_timeout_secs = secs;
    }
    if let Some(secs) = cli.takeover_max_ttl_secs {
        cfg.chromium.takeover_max_ttl_secs = secs;
    }
    if let Some(url) = cli.public_url {
        let trimmed = url.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() {
            cfg.server.public_url = Some(trimmed);
        }
    }
    if cfg.secret_broker.mode != SecretBrokerMode::Off {
        let has_url = cfg
            .secret_broker
            .url
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        let has_cred = cfg
            .secret_broker
            .credential
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has_url || !has_cred {
            anyhow::bail!(
                "secret_broker.mode is {:?} but secret_broker.url (BROWSERD_SECRET_BROKER_URL) or secret_broker.credential (BROWSERD_SECRET_BROKER_CREDENTIAL) is missing",
                cfg.secret_broker.mode
            );
        }
    }
    let bind_addr = cli.bind.unwrap_or_else(|| cfg.server.bind.clone());
    let admin_token = cli.admin_token.or_else(|| cfg.server.admin_token.clone());
    let vault_path = cli.vault_path.or_else(|| cfg.server.vault_path.clone());
    let vault_passphrase = cli
        .vault_passphrase
        .or_else(|| cfg.server.vault_passphrase.clone());

    let broker = match (&vault_path, &vault_passphrase) {
        (Some(path), Some(pass)) => SecretBroker::open_vault(path.clone(), pass.clone())?,
        (Some(_), None) => {
            anyhow::bail!(
                "vault_path is set but vault_passphrase (or BROWSERD_VAULT_PASSPHRASE) is missing"
            );
        }
        _ => SecretBroker::new_in_memory(),
    };

    let state = AppState::new(Arc::new(cfg), Arc::new(broker), admin_token)
        .with_profile_passphrase(vault_passphrase);

    if cli.mcp_stdio {
        tracing::info!("starting browserd in MCP stdio mode");
        run_mcp_stdio(state).await?;
    } else {
        let _reaper = spawn_idle_reaper(state.clone());
        let app = build_router(state);
        let listener = TcpListener::bind(&bind_addr).await?;
        tracing::info!("browserd listening on http://{bind_addr}");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await?;
    }

    Ok(())
}
