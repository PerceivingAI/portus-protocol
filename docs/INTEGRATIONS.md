# Portus Protocol (`v0.1.0`) — Operations & Integrations

Portus Protocol is **agent-first and standalone by default**: a single static binary with bundled SQLite WAL storage and zero required external infrastructure.

For Tier 2 (SMB) and multi-node agent-mesh deployments, Portus provides **opt-in, zero-dependency operational adapters** so you can plug nodes into your existing logging, metrics, alerting, webhook, or local review stack without bundling external services.

---

## 1. Structured Operational Logging (`stderr`)

Long-running server commands (`portus-protocol start` and `portus-protocol relay start`) emit structured operational logs strictly to **`stderr`**, preserving pure JSON on `stdout` for scripts and agents. One-shot CLI commands remain silent on `stderr`.

### Configuration

In YAML (`config/default.yaml` or your node profile):

```yaml
observability:
  log_format: "json"   # "json" (JSONL, default) or "text"
  log_level: "info"    # "off", "error", "warn", "info" (default), or "debug"
```

Or override per invocation via CLI flags:

```bash
portus-protocol start \
  --db portus.db \
  --keyring portus.keyring.json \
  --log-format json \
  --log-level info

portus-protocol relay start \
  --host 127.0.0.1 \
  --port 8790 \
  --log-format text \
  --log-level warn
```

### Security & Redaction
- Sensitive keys (`private_key`, `seed_hex`, `passphrase`, `secret`, `authorization`, `bearer_token`, `token`) are recursively redacted to `[REDACTED]` before serialization.
- JSONL lines pipe cleanly into `jq`, `systemd`/`journald`, Docker log drivers, Grafana Loki, CloudWatch, or Datadog:

```bash
portus-protocol start --db portus.db --keyring portus.keyring.json 2>&1 | jq -r 'select(.level == "WARN")'
```

---

## 2. Prometheus & Grafana (`GET /metrics`)

Portus exposes an **opt-in, auth-gated** Prometheus text exposition endpoint (`text/plain; version=0.0.4; charset=utf-8`). It is **disabled by default** (`404 Not Found`) and requires no external agent or exporter sidecar.

### Enabling `/metrics`

In YAML:

```yaml
observability:
  prometheus_enabled: true
```

Or via CLI flag:

```bash
portus-protocol start --db portus.db --keyring portus.keyring.json --prometheus
```

### Authentication & Prometheus Scrape Config

`GET /metrics` uses the same authorization boundary as `GET /v1/metrics/attention` (a valid UCAN bearer token via `Authorization: Bearer <token>`, or loopback `--allow-local-admin-unlock` for local-only testing).

Example `prometheus.yml` scrape job:

```yaml
scrape_configs:
  - job_name: "portus-protocol"
    scrape_interval: 15s
    metrics_path: "/metrics"
    authorization:
      type: "Bearer"
      credentials_file: "/etc/prometheus/secrets/portus_ucan.token"
    static_configs:
      - targets: ["127.0.0.1:8787"]
```

### Exported Metrics (Strictly Bounded Cardinality)

Portus **never** attaches unbounded identifiers (`state_uri`, `packet_id`, `role_uri`, or `did:key`) as Prometheus labels.

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `portus_states_total` | Gauge | `status` (`NEGOTIATING`, `ESCALATED`, `COMMITTED`, `REJECTED`) | Total state objects by lifecycle status |
| `portus_escalations_pending` | Gauge | `urgency` (`CRITICAL_INTERRUPT`, `NEXT_BREAK`, `AMBIENT_DIGEST`) | Currently pending escalated states by urgency |
| `portus_ttl_expired_total` | Counter | — | Escalated states auto-expired by escalation TTL |
| `portus_autonomy_rate_pct` | Gauge | — | Percentage of committed states resolved without human escalation *(omitted until ≥1 committed state)* |
| `portus_median_time_to_resolve_seconds` | Gauge | — | Median human resolution latency in seconds *(omitted until ≥1 resolution)* |
| `portus_roles_health_total` | Gauge | `status` (`HEALTHY`, `NEEDS_ROTATION`, `QUORUM_UNREACHABLE`) | Roles grouped by derived operational health |
| `portus_http_rate_limited_total` | Counter | — | HTTP requests rejected with `429` rate limit or admission cap |
| `portus_webhook_deliveries_total` | Counter | `result` (`ok`, `failed`) | Outbound webhook delivery outcomes |
| `portus_ws_active_connections` | Gauge | — | Active `/v1/stream` WebSocket connections |

> **Tip:** For standalone Tier 1 nodes without Prometheus/Grafana, use the built-in JSON snapshot endpoint `GET /v1/metrics/attention` or `portus-protocol deck watch`.

---

## 3. Outbound Webhooks (`notifications.webhooks`)

Push signed JSON notifications to Slack bridges, PagerDuty, ticketing systems, or custom automation when escalations, resolutions, or quorum updates occur. Disabled by default (zero overhead when `notifications.webhooks` is empty).

### Configuration

```yaml
notifications:
  webhooks:
    - url: "https://hooks.example.com/portus"
      events: ["packet:escalated", "state:resolved"]   # empty defaults to escalation/resolution events; "*" for all
      urgencies: ["CRITICAL_INTERRUPT", "NEXT_BREAK"]  # optional urgency filter
      secret_env: "PORTUS_WEBHOOK_SECRET"              # env var name for HMAC-SHA256 (never stored in YAML/SQLite)
      allow_private_endpoints: false                   # SSRF guard: blocks loopback/LAN by default; metadata always blocked
      timeout_seconds: 5                               # clamped 1..=30
      max_attempts: 3                                  # clamped 1..=5 with exponential backoff
```

### Verification Headers
Every delivery is canonicalized (RFC 8785 JCS) and signed:
- `X-Portus-Node-Did`: Node root `did:key`
- `X-Portus-Event`: Event name (e.g., `packet:escalated`)
- `X-Portus-Signature`: Node Ed25519 signature over the canonical JSON body
- `X-Portus-Signature-256`: Optional `sha256=<hex>` RFC 2104 HMAC-SHA256 when `secret_env` is set

---

## 4. Opt-In Local Web Attention Deck (`--ui`) & Legacy Bridge

### Local Web Attention Deck (`ui.enabled` / `--ui`)
- Disabled by default; strictly **loopback-only** (`127.0.0.1` / `::1` — non-loopback binds are rejected with exit code `2`).
- Serves a zero-CDN, self-hosted split-pane triage UI at `/` and `/deck` with strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`).
- Includes Dark (`Obsidian`) / Light (`Porcelain`) theme toggle, urgency & status filtering (`All`, `Critical`, `Next break`, `Digest`, `Waiting`, `History`), `Ctrl K` search, Role Health warnings popover (`GET /v1/roles`), quorum signer/lock visibility, and touch-friendly portrait tablet drill-down.
- Supports zero-custody Ed25519 `ResolutionEnvelope` signing locally in-browser (WebCrypto, strictly in-memory) or shell-quoted CLI commands (`portus-protocol deck sign` + `deck resolve`) when no browser signer key is loaded.
- Browser WebSocket `/v1/stream` connections authenticate via a first-frame `{ "type": "auth", "token": "<ucan>" }` handshake within 5 seconds and auto-refresh on tab wake-up.

### External Legacy Bridge (`/v1/bridge/status`, `/v1/bridge/sync`)
- Disabled by default (`bridge.email_enabled: false`).
- When enabled, external adapters (e.g., email/chat gateways) can check bridge status via `GET /v1/bridge/status` and submit bounded batches (up to `64` `IntentPacket`s / `ResolutionEnvelope`s per call) via `POST /v1/bridge/sync` using UCAN bearer auth.
