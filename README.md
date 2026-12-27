# browserd

A lightweight, **zero-Chromium**, first-principles browser-use daemon in **Rust** built specifically for AI agents (designed for `homelab2.local`, ~20 MB idle RAM).

## Core Design Principles

- **Zero Chromium, zero pixel rendering, zero noVNC takeover:** Purely structured semantic interaction for AI agents.
- **Lightweight:** Single compiled Rust binary with `reqwest` (`rustls-tls`) + `scraper` (`html5ever`) + `axum`.
- **Pluggable `BrowserBackend` trait:**
  - **Tier 0 (M1):** Native Rust HTTP + DOM + per-session cookie jar (`Tier0HttpBackend`).
  - **Tier 1 (M2):** Lightpanda CDP backend for JS-heavy apps.
  - **Custom engines:** Implement `BrowserBackend` and route per-domain via `config.toml`.
- **Zero-Leak Origin-Bound Secret & TOTP Broker:** Users store passwords and TOTP seeds; the LLM **never** sees plaintext and prompt injection cannot exfiltrate them to another origin.

## Architecture

```text
src/
├── main.rs        # CLI entrypoint (HTTP/MCP server + --mcp-stdio mode)
├── config.rs      # config.toml loader & per-domain profile resolver (engine, UA, headers, proxy, timeouts)
├── backend.rs     # BrowserBackend trait + Tier0HttpBackend (reqwest + rustls + cookie jar)
├── distiller.rs   # Semantic DOM Distiller -> compact @1/@2 action tree + clean readable text
├── secrets.rs     # Argon2id + AES-256-GCM vault, 3-guard origin check, RFC 6238 TOTP, SecretScrubber
├── server.rs      # Axum REST API + MCP JSON-RPC 2.0 (/mcp & --mcp-stdio) + admin secret endpoint
└── error.rs       # Typed errors mapped to HTTP status codes
```

## Security Model (Zero-Leak Secret & TOTP Broker)

1. **Encrypted at rest:** Persistent secrets are encrypted with **Argon2id** key derivation (random 16-byte salt) + **AES-256-GCM** (random 12-byte nonce), written atomically with `0600` permissions. Ephemeral in-memory secrets support automatic TTL expiry.
2. **3-Guard Origin-Bound Injection (`fill_secret`):**
   - **Guard 1:** Secret exists and is not expired.
   - **Guard 2:** Current page origin (`scheme://host[:port]`) matches the secret's `allowed_origins`.
   - **Guard 3:** If the target input is inside a `<form>`, the resolved `<form action>` origin **also** matches `allowed_origins` (blocks `<form action="https://evil.com/steal">` even on a same-origin page).
3. **Built-in RFC 6238 TOTP:** `kind: "totp"` entries compute live 6-digit HMAC-SHA1 codes on the fly inside the broker—no human 2FA takeover required.
4. **DOM Snapshot Redaction:** `distiller.rs` **never** emits `.value` for `type="password"` inputs or any input populated via `fill_secret`.
5. **Outbound `SecretScrubber`:** Every REST and MCP response (plus error messages) scrubs active secret values (and live TOTP codes) across **raw**, **URL-encoded**, and **Base64-encoded** forms, replacing them with `[REDACTED]`.

## Usage

### Run HTTP + MCP Server

```bash
export BROWSERD_ADMIN_TOKEN="super-secret-admin-token"
export BROWSERD_VAULT_PATH="./secrets.vault.json"
export BROWSERD_VAULT_PASSPHRASE="vault-master-passphrase"

cargo run --release -- --bind 127.0.0.1:8787
```

### Run MCP over stdio

```bash
cargo run --release -- --mcp-stdio
```

### REST API

- `GET /health`
- `POST /sessions` → `{ "session_id": "..." }`
- `DELETE /sessions/{id}`
- `POST /sessions/{id}/navigate` `{ "url": "https://example.com" }`
- `GET /sessions/{id}/snapshot`
- `POST /sessions/{id}/click` `{ "ref": "@1" }`
- `POST /sessions/{id}/fill` `{ "ref": "@2", "value": "alice@example.com" }`
- `POST /sessions/{id}/fill_secret` `{ "ref": "@3", "secret_handle": "site_pass" }`
- `POST /sessions/{id}/submit` `{ "ref": "@4" }`
- `GET /sessions/{id}/cookies`
- `GET /secrets` → returns handles, kind, `allowed_origins`, and expiry (**never values**)
- `POST /admin/secrets` (requires `Authorization: Bearer <BROWSERD_ADMIN_TOKEN>`):
  ```json
  {
    "action": "put",
    "handle": "github_pass",
    "kind": "password",
    "value": "my-password",
    "allowed_origins": ["https://github.com"],
    "ephemeral": false
  }
  ```

### MCP Tools (`POST /mcp` or `--mcp-stdio`)

`session_create`, `session_close`, `navigate`, `snapshot`, `click`, `fill`, `fill_secret`, `submit`, `secret_list`.

## Testing

```bash
cargo test
```
