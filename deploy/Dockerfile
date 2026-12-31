# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY extension ./extension

RUN cargo build --release --locked --bin browserd

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /data browserd \
    && mkdir -p /data /etc/browserd \
    && chown -R browserd:browserd /data /etc/browserd

COPY --from=builder /src/target/release/browserd /usr/local/bin/browserd

USER browserd
WORKDIR /data
EXPOSE 8420

ENV BROWSERD_CONFIG=/etc/browserd/config.toml
ENV BROWSERD_BIND=0.0.0.0:8420
ENV BROWSERD_VAULT_PATH=/data/secrets.vault.json

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8420/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/browserd"]
