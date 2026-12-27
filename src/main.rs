use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use browserd::config::Config;
use browserd::secrets::SecretBroker;
use browserd::server::{build_router, run_mcp_stdio, spawn_idle_reaper, AppState};

#[derive(Debug, Parser)]
#[command(name = "browserd", version, about = "Lightweight zero-Chromium browser-use daemon for AI agents")]
struct Cli {
    /// Path to config.toml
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

    /// Passphrase for encrypted secret vault
    #[arg(long, env = "BROWSERD_VAULT_PASSPHRASE")]
    vault_passphrase: Option<String>,

    /// Run MCP JSON-RPC 2.0 server over stdin/stdout instead of HTTP
    #[arg(long)]
    mcp_stdio: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Always log to stderr so `--mcp-stdio` keeps stdout strictly JSON-RPC
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("browserd=info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cfg = Config::load_optional(cli.config.as_deref())?;
    let bind_addr = cli.bind.unwrap_or_else(|| cfg.server.bind.clone());
    let admin_token = cli.admin_token.or_else(|| cfg.server.admin_token.clone());
    let vault_path = cli.vault_path.or_else(|| cfg.server.vault_path.clone());
    let vault_passphrase = cli
        .vault_passphrase
        .or_else(|| cfg.server.vault_passphrase.clone());

    let broker = match (&vault_path, &vault_passphrase) {
        (Some(path), Some(pass)) => SecretBroker::open_vault(path.clone(), pass.clone())?,
        (Some(_), None) => {
            anyhow::bail!("vault_path is set but vault_passphrase (or BROWSERD_VAULT_PASSPHRASE) is missing");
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
        axum::serve(listener, app).await?;
    }

    Ok(())
}
