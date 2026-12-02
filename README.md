# Live Log Monitor (Production-Ready Internal Review Candidate)

A local, read-only security log monitoring service and live analytics dashboard built with Python, SQLite (WAL mode), Starlette + Server-Sent Events (SSE), and offline Plotly.js. Keeps the local synthetic demo runnable for regression tests and internal reviews while separating input connectors from normalization and versioned rule detection.

> **Deployment Verification Status:** **UNVERIFIED against the confidential target application.** All tests and measurements run against local synthetic JSONL, completed JSON array, and mock feed fixtures until the application owner supplies and approves the production directory or API feed contract. See [docs/INTEGRATION_HANDOFF.md](docs/INTEGRATION_HANDOFF.md).

## Architecture

1. **Component 1 — Synthetic Demo Log Source** (`scripts/run_demo_source.py`, `live_log_monitor/demo_source.py`)
   - Writes synthetic JSON Lines (`*.jsonl`) across multiple files (`delhi-portal.jsonl`, `auth-gateway.jsonl`, `edge-proxy.jsonl`, `billing-api.jsonl`).
   - Uses strictly RFC 5737 documentation IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), fictional `.example.invalid` hostnames, and explicitly simulated location labels (plus missing/blank locations).
   - Serves a local control panel (`http://127.0.0.1:8502`, no login) with **Run 100-event demo**, **Start live feed**, **Stop feed**, and **Open dashboard** (reuses the named `live_log_monitor_dashboard` tab).

2. **Component 2 — Read-Only Monitoring Layer**
   - **Decoupled Input Connectors** (`live_log_monitor/connectors.py`):
     - `JsonDirectoryConnector` supports explicit `jsonl` (append-only JSON Lines) and `json_array` (completed JSON array files `[...]`) input modes, using Windows `FILE_SHARE_DELETE` shared read-only handles so log rotation never blocks the writer.
     - `ApprovedApiFeedConnector` defines the isolated connector interface for adding an owner-approved API or log feed without altering normalization or detection.
   - **Normalization & Versioned Rule Engine** (`live_log_monitor/normalizer.py`, `live_log_monitor/detector.py`, `live_log_monitor/collector.py`, `live_log_monitor/db.py`):
     - Persists incremental byte offsets, line numbers / array record indexes, content SHA-256 fingerprints, and per-source health telemetry in SQLite (`WAL` mode).
     - Handles partial lines/arrays, syntax-malformed JSON, schema-invalid records, copy-truncate & rename rotation, collector restarts, and replay deduplication.
     - Evaluates versioned rules strictly from observed fields and separates observed outcomes from possible interpretations and `Unknown` factors.
   - **Read-Only ASGI + SSE Security Dashboard** (`live_log_monitor/dashboard.py`, `scripts/run_dashboard.py`, `live_log_monitor/static/`):
     - Single scrollable page (`http://127.0.0.1:8501`) with three sections (**Overview**, **Incident Investigation**, **Collector Health**).
     - Streams real-time state updates via Server-Sent Events (`/api/stream`) and patches charts in-place (`Plotly.react` using local `plotly.min.js`), preserving selected file, filters, open incident, and scroll position while keeping all log text strictly escaped as plain data.
     - **Bottleneck Justification vs. Previous Streamlit Prototype**: Measured under continuous 8 events/s streaming with 2,000 events and 20 incidents, Streamlit's `@st.fragment(run_every=0.35)` + `st.rerun()` full-script re-execution exhibited `max = 1.824s` end-to-end latency (`2/5` trials > `1.0s`) and scroll drift (`900 -> 968`). Replacing the live update mechanism with Starlette + SSE push + in-place `Plotly.react` reduced 20-trial end-to-end `p95` latency to `0.1776s` (`100.0% < 1.0s`) with exact scroll preservation (`650 -> 650`).

## Windows PowerShell Setup

Run from the repository root (`D:\hrdd`):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r requirements.txt
```

## Windows PowerShell Launch Commands

### Option A: Launch all components in separate terminals (recommended for inspecting independent services)

**Terminal 1 — Read-only Log Collector & Versioned Detector:**
```powershell
.\.venv\Scripts\python.exe scripts/run_collector.py
```

**Terminal 2 — Read-only Live Security Dashboard (`http://127.0.0.1:8501`):**
```powershell
.\.venv\Scripts\python.exe scripts/run_dashboard.py
```

**Terminal 3 — Synthetic Demo Log Source (`http://127.0.0.1:8502`):**
```powershell
.\.venv\Scripts\python.exe scripts/run_demo_source.py
```

Open `http://127.0.0.1:8502` in your browser, click **Run 100-event demo** (or **Start live feed**), and click **Open dashboard** (`http://127.0.0.1:8501`).

### Option B: Single PowerShell launcher script

To clear `data/` for a fresh demo and launch all three independent processes:
```powershell
.\scripts\start_demo.ps1 -Fresh
```

To point at an owner configuration file:
```powershell
.\scripts\start_demo.ps1 -ConfigPath .\config.example.json
```

### Sample Data

A reproducible 100-event synthetic dataset (`95` ordinary events + `5` denials within 20 seconds in `delhi-portal.jsonl`) is included in `sample_data/`. Regenerate it with:
```powershell
.\.venv\Scripts\python.exe scripts/generate_sample_data.py
```

## Configuration & Integration Handoff

- **Local Demo Config**: [config.json](config.json)
- **Production Candidate Example Config**: [config.example.json](config.example.json) (includes `jsonl` directory, `json_array` completed array directory, disabled `api_feed` stub, custom field mapping, versioned rules, and reverse proxy subpath settings)
- **Owner Integration Handoff**: [docs/INTEGRATION_HANDOFF.md](docs/INTEGRATION_HANDOFF.md) (documents required permissions/scope, event schema, timestamp convention, file rotation, peak rate envelope, dashboard URL, adding a Security Dashboard link, and IdP / reverse proxy authentication)

## Verification & Test Results

All checks below ran on Windows against synthetic fixtures after the final code edit.

### Unit & Integration Suite (`pytest -v`)

```powershell
.\.venv\Scripts\pytest.exe -v
```
- **Passed (12 / 12 in 2.16s)**:
  - `tests/test_collector_and_rules.py` (7 tests): 100-event demo, 4-denial control, window expiry, partial line & malformed handling, replay dedup & restart recovery, file rotation (truncate & rename), configurable field mapping & Unknown explanations.
  - `tests/test_dashboard_queries.py` (2 tests): file/location filter agreement across all widgets, severity/rule filtering, sidebar search & sorting.
  - `tests/test_production_features.py` (3 tests): completed JSON array (`json_array`) partial/invalid/replay/rotation with `record_index`, decoupled `ApprovedApiFeedConnector` & unavailable source health + proxy subpath routing, backend API filters (`source_query`, `destination_query`), heatmap, ranked rules, pagination, XSS safety, timezone formatting, and empty-state distinction.
- **Failed**: None (0)

### Acceptance Test Suite (`scripts/run_acceptance_tests.py`)

```powershell
.\.venv\Scripts\python.exe scripts/run_acceptance_tests.py
```

| Check | Status | Measured Result |
| --- | --- | --- |
| Fresh 100-event demo | **PASSED** | `100` valid events checked, `1` incident with `5` distinct evidence records |
| Control run (4 qualifying denials) | **PASSED** | `100` valid events checked, `0` incidents |
| Live rate >= 20,000 events/hr + faults + rotation + restart recovery | **PASSED** | `20.09s` at `31,894.8` events/hr (`185` generated = `178` processed + `2` invalid + `5` duplicates + `0` pending; rename & truncate rotations; `10` downtime events recovered) |
| 10,000-event burst | **PASSED** | `10,015` generated drained in `0.66s` (`15,150.9` events/sec): `10,000` processed, `5` invalid, `10` duplicates, `0` pending, `3` incidents |
| Collection-to-detection delay (20 trials) | **PASSED** | `100.0%` under `1.0s`; `p95 = 0.0436s` (min `0.0249s`, max `0.0532s`) |
| Live ASGI+SSE browser UI & offline checks (headless Edge CDP) | **PASSED** | Named tab reuse, 3-section render, accuracy fields, scroll `650 -> 650` & open incident preserved, XSS payload neutralized, file/location/source/destination filters, live feed `+6` events, `12` offline Plotly SVGs, `0` external requests |
| Live browser latency (20 trials, headless Edge CDP) | **PASSED** | Collection-to-detection: `100.0% < 1s` (`p95 = 0.0484s`); Detection-to-browser: `100.0% < 1s` (`p95 = 0.147s`); End-to-end: `100.0% < 1s` (`p95 = 0.1776s`) |
| Deployment against confidential target application | **UNVERIFIED** | Pending owner-approved interface/directory contract |
