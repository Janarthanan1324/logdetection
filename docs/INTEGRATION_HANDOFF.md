# Application Owner Integration Handoff — Live Log Monitor

> **Deployment Verification Status:** **UNVERIFIED against the confidential application.**
> All current verification passes exclusively against local synthetic JSONL and completed JSON array fixtures. Production deployment against the confidential application remains **UNVERIFIED** until the application owner supplies, approves, and signs off on the actual log directory or API feed contract.

---

## 1. Architecture & Authorized Isolation

Live Log Monitor operates strictly as a **read-only out-of-band monitoring layer** split into two decoupled services:

1. **Read-Only Collector & Versioned Rule Detector** (`scripts/run_collector.py`)
   - Reads configured log sources incrementally using `BaseLogConnector` (`live_log_monitor/connectors.py`).
   - Never writes, deletes, renames, or locks files in the owner-approved log directory.
   - Normalizes input records (`live_log_monitor/normalizer.py`) and evaluates versioned rules (`live_log_monitor/detector.py`), persisting offsets, health telemetry, events, malformed records, and incidents into SQLite (`WAL` mode).
   - Input connectors are isolated from detection logic so an approved API or log feed (`ApprovedApiFeedConnector`) can be plugged in once its contract is finalized without changing rule logic.

2. **Read-Only ASGI Security Dashboard** (`scripts/run_dashboard.py`)
   - Binds to localhost (`127.0.0.1:8501`) by default, opens SQLite strictly with `?mode=ro`, serves local offline `plotly.min.js`, enforces strict CSP/XSS-safe text rendering, and streams live updates via Server-Sent Events (`/api/stream`).

---

## 2. Required Permissions & Feed Scope

### Option A — Owner-Approved Log Directory (`connector_type: "json_directory"`)
Run the collector under a dedicated, least-privilege OS service account (e.g., `svc_log_monitor`):
- **Log Directory (`sources[].path`)**: **Read-only (`List Folder / Read Data`)**. Deny write/modify/delete permissions for `svc_log_monitor`.
- **SQLite State Directory (`db_path` parent)**: **Read/Write/Create** exclusively for `svc_log_monitor` (collector); **Read-only** for the dashboard process if run under a separate account (note SQLite WAL mode requires the dashboard process to open the `-shm`/`-wal` files, or run collector and dashboard with appropriate group ACLs where only collector writes).
- **Dashboard Service**: **No access** to application credentials, database, or raw log write handles.

### Option B — Future Approved API / Log Feed (`connector_type: "api_feed"`)
Once the owner supplies the API contract:
- **Required Token Scope**: Read-only audit/log scope (e.g., `security_logs:read`). Never grant admin, write, or user-impersonation scopes.
- **Transport**: Mutual TLS or HTTPS with short-lived token injected via environment variable (`OWNER_APP_FEED_TOKEN`), never committed to `config.json`.
- **Contract Details Needed**: Endpoint URL, pagination/cursor parameter, response JSON envelope path, rate limit headers, and retry/backoff policy.

---

## 3. Supported Input Modes & Event Schema

Explicitly configured per source via `sources[].input_mode`:
1. **`"jsonl"`** (Append-only JSON Lines): One JSON object per `\n`-terminated line. Incomplete trailing lines without `\n` remain pending until newline completion.
2. **`"json_array"`** (Completed JSON Array files): Top-level JSON array (`[ {...}, {...} ]`) written atomically (temp file + rename) or completed within `partial_grace_seconds`. Non-array JSON or malformed elements are recorded in `malformed_entries` with exact `record_index`.

### Canonical Event Schema (Configurable via `field_mapping` dot-paths)

| Canonical Field | Default JSON Key | Required | Notes / Validation |
| --- | --- | --- | --- |
| `event_id` | `event_id` | Recommended | Used for idempotent deduplication. If omitted, collector computes deterministic SHA-256 fallback ID (`auto-<hash>`). |
| `timestamp` | `timestamp` | **Yes** | ISO-8601 UTC (`2026-12-02T02:35:00.123456Z`) or explicit numeric offset (`+05:30`) or Unix epoch seconds. |
| `outcome` | `outcome` | **Yes** | Non-empty string (normalized lowercase, e.g., `"allowed"`, `"denied"`, `"forbidden"`, `"unauthorized"`, `"rejected"`). |
| `source_ip` | `source_ip` | Recommended | Client or actor IP address (stored verbatim; **never** used for IP geolocation). Defaults to `"Unknown"` if missing. |
| `source_location` | `source_location` | Optional | Explicit human-readable location label from logs. Missing/blank becomes `"Unknown"`. |
| `destination` | `destination_service` | Recommended | Target service, site, or API host. Defaults to `"Unknown"` if missing. |
| `action` | `action` | Optional | Action verb (e.g., `login`, `token_verify`, `api_access`). Defaults to `"Unknown"` if missing. |
| `latitude` / `longitude` | `latitude`, `longitude` | Optional | Validated numeric WGS84 coordinates (`-90..90`, `-180..180`). Map plots **only** records with explicit supported coordinates; never inferred from IP. |

Dot-path nested mapping example: `"source_ip": "actor.ip"`, `"event_id": "meta.id"`.

---

## 4. Timestamp Convention

- **Producer Requirement**: Emit timestamps in **ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ` or `...Z`)** or ISO-8601 with an explicit numeric timezone offset (e.g. `+05:30`). Avoid naive local timestamps without an offset; naive timestamps are interpreted as UTC.
- **Internal Storage**: Normalized to UTC epoch seconds (`REAL`) and canonical UTC ISO-8601 (`...Z`).
- **UI Display**: Configured via `timezone_display` (default `"UTC"`, supports IANA names such as `"Asia/Kolkata"` or `"America/New_York"`) and prominently shown in the dashboard header, filter scope bar, charts, and evidence tables.

---

## 5. File Rotation Behavior

- **`jsonl` mode**:
  - **Copy-truncate rotation**: Detected via `file_size < saved_offset` or SHA-256 header prefix mismatch (`header_fingerprint_bytes`); resets offset to `0` and ingests the rotated active file cleanly.
  - **Rename + create rotation** (e.g., `app.jsonl` -> `app-2026-12-02.jsonl`, new `app.jsonl`): Matched via `(st_dev, st_ino)` + header prefix fingerprint when the original path changes, preserving exact processed byte offset & line number without replaying history.
  - **Idempotency**: Any overlapping records during rotation/replay are deduplicated via `UNIQUE(event_id)` and `UNIQUE(rule_id, event_id)`.
- **`json_array` mode**:
  - Tracked by `(file_size, mtime_ns, content_sha256)`.
  - Recommended producer pattern: write to `filename.tmp` and atomically rename to `filename.json` so the collector never observes partial writes. If a partial `[` file appears, collector holds it as `pending` for `partial_grace_seconds` before flagging incomplete JSON.
  - Re-written / replaced array files with changed SHA-256 are re-evaluated safely with event deduplication.

---

## 6. Expected Peak Rate & Sizing Envelope

- **Verified Baseline Envelope**:
  - **Sustained live rate**: Tested >= **20,000 events/hour** (~5.6–8+ events/sec) with fault injection, restart catch-up, and rotation at 0 remaining backlog.
  - **Burst drain**: Tested **10,000-event burst** across multi-file directories in under 1 second.
  - **Collection-to-Browser latency target**: `< 1.0s` (verified via automated headless browser trials).
- **Tuning for Higher Peak Rates**:
  - If expected peak rate exceeds **50,000 events/hour** or **15,000-event bursts**, verify disk IOPS on `db_path` (SSD recommended for SQLite WAL), tune `collector.poll_interval_seconds` (e.g., `0.05`–`0.1`), and archive historical rotated log files older than retention policy out of the active watched directory to keep directory enumeration fast.

---

## 7. Dashboard URL, Navigation Link & Identity Protection

- **Local Service Binding**: `http://127.0.0.1:8501/` (or `http://127.0.0.1:8501/security-dashboard/` when `dashboard.base_path` is set to `"/security-dashboard"`).
- **Health Check Endpoint**: `GET /healthz` (returns HTTP `200` JSON with `feed_state` and collector status for load-balancer/proxy health probes).

### Adding a "Security Dashboard" Link in the Owner Application
Add a link in the owner application's admin/security navigation pointing to the proxied URL with named tab reuse:
```html
<a href="/security-dashboard/" target="live_log_monitor_dashboard" rel="noopener">
  Security Dashboard
</a>
```
*(Use `rel="noopener"` in production so the dashboard tab cannot access `window.opener` on the confidential application.)*

### Protecting the Dashboard with an Approved Identity Provider / Authenticated Reverse Proxy
Live Log Monitor deliberately **does not implement its own password database**. Protect it behind the owner's approved identity provider (Microsoft Entra ID / Okta / OIDC / SAML via oauth2-proxy, Nginx, Caddy, Envoy, IIS ARR, or AWS ALB):

1. Keep `dashboard.host` bound strictly to `127.0.0.1` so the dashboard port (`8501`) is unreachable directly over the LAN/WAN.
2. Configure the reverse proxy to enforce SSO/MFA before forwarding to `http://127.0.0.1:8501`:
   - **SSE Compatibility**: Disable proxy response buffering for `/api/stream` (e.g., Nginx `proxy_buffering off; proxy_read_timeout 3600s;`).
   - **Optional User Banner**: Set `dashboard.trusted_proxy_headers: true` **only** when the proxy strips client-supplied `X-Forwarded-User` / `X-Auth-Request-User` headers and injects the verified identity from the IdP.

Example Nginx location snippet behind `oauth2-proxy`:
```nginx
location /security-dashboard/ {
    auth_request /oauth2/auth;
    auth_request_set $auth_user $upstream_http_x_auth_request_user;
    proxy_set_header X-Auth-Request-User $auth_user;
    proxy_set_header Host $host;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_pass http://127.0.0.1:8501/security-dashboard/;
}
```

---

## 8. Integration Readiness Checklist (Pre-Go-Live)

- [ ] Application owner approves read-only log directory path or supplies API feed contract.
- [ ] OS read-only ACLs verified for `svc_log_monitor` against target log directory.
- [ ] Sample anonymized/synthetic production log payload tested against `config.json` `field_mapping`.
- [ ] Reverse proxy SSO/IdP authentication & `/api/stream` SSE pass-through verified.
- [ ] Owner sign-off recorded (until completed, confidential app integration remains **UNVERIFIED**).
