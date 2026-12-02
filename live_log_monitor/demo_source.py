"""Component 1: Synthetic Demo Log Source (JSONL generator + local control UI)."""

from __future__ import annotations

import json
import random
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from live_log_monitor.config import AppConfig

LOG_FILES = (
    "delhi-portal.jsonl",
    "auth-gateway.jsonl",
    "edge-proxy.jsonl",
    "billing-api.jsonl",
)

# Documentation IPs ONLY (RFC 5737 TEST-NET-1, TEST-NET-2, TEST-NET-3)
ORDINARY_SOURCES: tuple[tuple[str, str | None], ...] = (
    ("192.0.2.15", "Simulated: Bengaluru, IN"),
    ("192.0.2.28", "Simulated: Mumbai, IN"),
    ("192.0.2.44", "Simulated: Chennai, IN"),
    ("198.51.100.19", "Simulated: Hyderabad, IN"),
    ("198.51.100.73", "Simulated: Pune, IN"),
    ("203.0.113.12", "Simulated: Kolkata, IN"),
    ("203.0.113.55", "Simulated: New Delhi, IN"),
    ("203.0.113.88", "Simulated: Ahmedabad, IN"),
    ("192.0.2.91", None),  # Missing location example
    ("198.51.100.104", ""),  # Blank location example
)

FICTIONAL_DESTINATIONS: tuple[str, ...] = (
    "delhi-demo.example.invalid",
    "mumbai-auth.example.invalid",
    "chennai-api.example.invalid",
    "bengaluru-billing.example.invalid",
    "edge-portal.example.invalid",
)

ACTIONS: tuple[str, ...] = (
    "login",
    "api_access",
    "resource_request",
    "token_verify",
    "session_check",
)

DEMO_DENIAL_SOURCE_IP = "198.51.100.42"
DEMO_DENIAL_LOCATION = "Simulated: Coimbatore, IN"
DEMO_DENIAL_DESTINATION = "delhi-demo.example.invalid"
DEMO_DENIAL_FILE = "delhi-portal.jsonl"

LIVE_BURST_SCENARIOS: tuple[tuple[str, str | None, str, str], ...] = (
    ("198.51.100.42", "Simulated: Coimbatore, IN", "delhi-demo.example.invalid", "delhi-portal.jsonl"),
    ("203.0.113.77", "Simulated: Chennai, IN", "mumbai-auth.example.invalid", "auth-gateway.jsonl"),
    ("192.0.2.140", None, "bengaluru-billing.example.invalid", "billing-api.jsonl"),
)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _new_event_id(prefix: str = "evt") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def build_synthetic_event(
    *,
    event_id: str,
    timestamp_dt: datetime,
    source_ip: str,
    source_location: str | None,
    destination_service: str,
    action: str,
    outcome: str,
    omit_location_key: bool = False,
) -> dict[str, Any]:
    """Construct one synthetic JSON log record without scenario labels."""
    record: dict[str, Any] = {
        "event_id": event_id,
        "timestamp": _format_utc(timestamp_dt),
        "source_ip": source_ip,
        "destination_service": destination_service,
        "action": action,
        "outcome": outcome,
    }
    if not omit_location_key:
        record["source_location"] = source_location
    return record


class DemoLogGenerator:
    """Thread-safe synthetic log writer for 100-event demo and continuous live feed."""

    def __init__(self, config: AppConfig, seed: int | None = None) -> None:
        self.config = config
        self.log_dir = config.log_dir
        self._rng = random.Random(seed)
        self._write_lock = threading.Lock()
        self._live_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

        self.live_running = False
        self.total_emitted = 0
        self.demo_runs = 0
        self.last_action_message = "Ready (idle)"

    def _ensure_log_dir(self) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)

    def _append_records(self, grouped_lines: dict[str, list[dict[str, Any]]]) -> int:
        self._ensure_log_dir()
        written = 0
        with self._write_lock:
            for filename, events in grouped_lines.items():
                if not events:
                    continue
                target = self.log_dir / filename
                with target.open("a", encoding="utf-8", newline="\n") as fh:
                    for ev in events:
                        fh.write(json.dumps(ev, separators=(",", ":")) + "\n")
                        written += 1
                    fh.flush()
            self.total_emitted += written
        return written

    def _generate_ordinary_event(
        self, timestamp_dt: datetime, idx: int
    ) -> tuple[str, dict[str, Any]]:
        file_name = LOG_FILES[idx % len(LOG_FILES)]
        source_ip, source_loc = self._rng.choice(ORDINARY_SOURCES)
        dest_map = {
            "delhi-portal.jsonl": "delhi-demo.example.invalid",
            "auth-gateway.jsonl": "mumbai-auth.example.invalid",
            "edge-proxy.jsonl": "edge-portal.example.invalid",
            "billing-api.jsonl": "bengaluru-billing.example.invalid",
        }
        destination = dest_map.get(file_name, self._rng.choice(FICTIONAL_DESTINATIONS))
        action = self._rng.choice(ACTIONS)
        omit_key = source_loc is None and (idx % 2 == 0)
        ev = build_synthetic_event(
            event_id=_new_event_id("evt"),
            timestamp_dt=timestamp_dt,
            source_ip=source_ip,
            source_location=source_loc,
            destination_service=destination,
            action=action,
            outcome="allowed",
            omit_location_key=omit_key,
        )
        return file_name, ev

    def run_100_event_demo(
        self, base_time: datetime | None = None, denial_count: int = 5
    ) -> dict[str, Any]:
        """Write 100 synthetic events: (100 - denial_count) ordinary + denial_count denials within 30s."""
        now = base_time or datetime.now(timezone.utc)
        ordinary_count = 100 - denial_count
        grouped: dict[str, list[tuple[datetime, dict[str, Any]]]] = {
            name: [] for name in LOG_FILES
        }

        # Spread ordinary events over [now - 55s, now - 1s]
        for idx in range(ordinary_count):
            offset_sec = 55.0 * (1.0 - (idx / max(1, ordinary_count)))
            ts = now - timedelta(seconds=offset_sec)
            fname, ev = self._generate_ordinary_event(ts, idx)
            grouped[fname].append((ts, ev))

        # Place qualifying denials within a 20-second span ending at `now`
        denial_actions = ["login", "login", "token_verify", "login", "api_access"]
        for d_idx in range(denial_count):
            secs_before = 20.0 - (d_idx * (20.0 / max(1, denial_count - 1))) if denial_count > 1 else 0.0
            ts = now - timedelta(seconds=secs_before)
            ev = build_synthetic_event(
                event_id=_new_event_id("evt-den"),
                timestamp_dt=ts,
                source_ip=DEMO_DENIAL_SOURCE_IP,
                source_location=DEMO_DENIAL_LOCATION,
                destination_service=DEMO_DENIAL_DESTINATION,
                action=denial_actions[d_idx % len(denial_actions)],
                outcome="denied",
            )
            grouped[DEMO_DENIAL_FILE].append((ts, ev))

        ordered_payload: dict[str, list[dict[str, Any]]] = {}
        for fname, items in grouped.items():
            items.sort(key=lambda pair: pair[0])
            ordered_payload[fname] = [pair[1] for pair in items]

        written = self._append_records(ordered_payload)
        self.demo_runs += 1
        self.last_action_message = (
            f"Wrote {written} events ({ordinary_count} ordinary + {denial_count} denials)"
        )
        return {
            "written": written,
            "ordinary_events": ordinary_count,
            "denial_events": denial_count,
            "denial_file": DEMO_DENIAL_FILE,
            "files": list(LOG_FILES),
        }

    def start_live_feed(self, events_per_second: float | None = None) -> bool:
        """Start continuous live feed appending synthetic JSON events until stopped."""
        if self.live_running:
            return False
        rate = max(0.5, float(events_per_second or self.config.live_events_per_second))
        self._stop_event.clear()
        self.live_running = True
        self.last_action_message = f"Live feed running (~{rate:.1f} events/s)"
        self._live_thread = threading.Thread(
            target=self._live_loop, args=(rate,), daemon=True
        )
        self._live_thread.start()
        return True

    def stop_live_feed(self) -> bool:
        """Stop the live feed cleanly."""
        if not self.live_running:
            return False
        self._stop_event.set()
        if self._live_thread is not None:
            self._live_thread.join(timeout=3.0)
        self.live_running = False
        self.last_action_message = "Live feed stopped"
        return True

    def emit_live_batch(
        self,
        *,
        tick: int = 0,
        ordinary_count: int = 1,
        burst: bool = False,
        burst_idx: int = 0,
    ) -> tuple[dict[str, list[dict[str, Any]]], str]:
        """Generate and append one live-feed batch (ordinary events or 5-denial burst)."""
        now = datetime.now(timezone.utc)
        if burst:
            sip, sloc, dest, fname = LIVE_BURST_SCENARIOS[
                burst_idx % len(LIVE_BURST_SCENARIOS)
            ]
            burst_events = []
            for step in range(5):
                ts = now - timedelta(seconds=(4 - step) * 0.4)
                burst_events.append(
                    build_synthetic_event(
                        event_id=_new_event_id("evt-live-den"),
                        timestamp_dt=ts,
                        source_ip=sip,
                        source_location=sloc,
                        destination_service=dest,
                        action=self._rng.choice(["login", "api_access", "token_verify"]),
                        outcome="denied",
                        omit_location_key=(sloc is None and step % 2 == 0),
                    )
                )
            grouped = {fname: burst_events}
            self._append_records(grouped)
            msg = f"Live feed active — emitted 5-denial burst to {fname}"
            self.last_action_message = msg
            return grouped, msg

        grouped_ord: dict[str, list[dict[str, Any]]] = {}
        for step in range(max(1, ordinary_count)):
            ts = now - timedelta(milliseconds=max(0, (ordinary_count - 1 - step) * 80))
            fname, ev = self._generate_ordinary_event(ts, tick + step)
            grouped_ord.setdefault(fname, []).append(ev)
        self._append_records(grouped_ord)
        msg = f"Live feed active — {self.total_emitted} synthetic events emitted"
        self.last_action_message = msg
        return grouped_ord, msg

    def _live_loop(self, rate: float) -> None:
        interval = 1.0 / rate
        tick = 0
        burst_idx = 0
        while not self._stop_event.is_set():
            is_burst = tick > 0 and tick % 40 == 0
            self.emit_live_batch(
                tick=tick,
                ordinary_count=1,
                burst=is_burst,
                burst_idx=burst_idx,
            )
            if is_burst:
                burst_idx += 1
            tick += 1
            if self._stop_event.wait(interval):
                break

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "live_running": self.live_running,
            "total_emitted": self.total_emitted,
            "demo_runs": self.demo_runs,
            "log_dir": str(self.log_dir),
            "dashboard_url": self.config.dashboard_url,
            "dashboard_window_name": self.config.dashboard_window_name,
            "last_action_message": self.last_action_message,
        }


def _render_control_html(config: AppConfig) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Demo Log Source — {config.app_name}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --primary: #2563eb;
      --primary-hover: #1d4ed8;
      --success: #059669;
      --danger: #dc2626;
      --accent: #0ea5e9;
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 2rem;
    }}
    .container {{
      max-width: 780px;
      margin: 0 auto;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 2rem;
      box-shadow: 0 12px 30px rgba(0,0,0,0.35);
    }}
    h1 {{ margin-top: 0; font-size: 1.65rem; }}
    .subtitle {{ color: var(--muted); margin-bottom: 1.5rem; line-height: 1.5; }}
    .controls {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 0.75rem;
      margin-bottom: 1.5rem;
    }}
    button, .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      text-decoration: none;
      padding: 0.8rem 1rem;
      border: none;
      border-radius: 8px;
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
      color: #fff;
      transition: opacity 0.15s ease, transform 0.05s ease;
    }}
    button:active, .btn:active {{ transform: translateY(1px); }}
    button:disabled {{ opacity: 0.45; cursor: not-allowed; }}
    .btn-demo {{ background: var(--primary); }}
    .btn-start {{ background: var(--success); }}
    .btn-stop {{ background: var(--danger); }}
    .btn-dash {{ background: var(--accent); }}
    .status-box {{
      background: #0b1220;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem 1.25rem;
      font-size: 0.92rem;
    }}
    .status-row {{
      display: flex;
      justify-content: space-between;
      padding: 0.35rem 0;
      border-bottom: 1px solid #1e293b;
      gap: 1rem;
    }}
    .status-row:last-child {{ border-bottom: none; }}
    .label {{ color: var(--muted); }}
    .value {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; text-align: right; }}
    .badge {{
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
    }}
    .badge-on {{ background: #064e3b; color: #6ee7b7; }}
    .badge-off {{ background: #334155; color: #cbd5e1; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Synthetic Demo Log Source</h1>
    <p class="subtitle">
      Independent synthetic event generator for <strong>{config.app_name}</strong>.
      Writes JSONL files using RFC 5737 documentation IP addresses, fictional <code>.example.invalid</code> hosts,
      and explicitly simulated locations (including missing locations). No login is required.
    </p>

    <div class="controls">
      <button id="btn-demo" class="btn-demo" onclick="runDemo100()">Run 100-event demo</button>
      <button id="btn-start" class="btn-start" onclick="startLive()">Start live feed</button>
      <button id="btn-stop" class="btn-stop" onclick="stopLive()">Stop feed</button>
      <a id="btn-dash" class="btn btn-dash" href="{config.dashboard_url}" target="{config.dashboard_window_name}" rel="opener" onclick="return openDashboard();">Open dashboard</a>
    </div>

    <div class="status-box">
      <div class="status-row">
        <span class="label">Live Feed Status</span>
        <span id="st-live" class="value"><span class="badge badge-off">Stopped</span></span>
      </div>
      <div class="status-row">
        <span class="label">Total Events Emitted</span>
        <span id="st-total" class="value">0</span>
      </div>
      <div class="status-row">
        <span class="label">100-Event Demo Runs</span>
        <span id="st-runs" class="value">0</span>
      </div>
      <div class="status-row">
        <span class="label">Target Log Directory</span>
        <span id="st-dir" class="value">-</span>
      </div>
      <div class="status-row">
        <span class="label">Last Action</span>
        <span id="st-msg" class="value">Loading...</span>
      </div>
    </div>
  </div>

  <script>
    const DASHBOARD_URL = {json.dumps(config.dashboard_url)};
    const DASHBOARD_WINDOW = {json.dumps(config.dashboard_window_name)};
    let dashboardTab = null;

    function openDashboard() {{
      if (dashboardTab && !dashboardTab.closed) {{
        dashboardTab.focus();
        return false;
      }}
      dashboardTab = window.open(DASHBOARD_URL, DASHBOARD_WINDOW);
      if (dashboardTab) {{
        dashboardTab.focus();
        return false;
      }}
      return true;
    }}

    async function postAction(endpoint) {{
      const res = await fetch(endpoint, {{ method: "POST" }});
      const data = await res.json();
      updateUI(data.status || data);
    }}

    function runDemo100() {{ return postAction("/api/demo-100"); }}
    function startLive() {{ return postAction("/api/live/start"); }}
    function stopLive() {{ return postAction("/api/live/stop"); }}

    function updateUI(st) {{
      const liveEl = document.getElementById("st-live");
      liveEl.innerHTML = st.live_running
        ? '<span class="badge badge-on">Running</span>'
        : '<span class="badge badge-off">Stopped</span>';
      document.getElementById("btn-start").disabled = !!st.live_running;
      document.getElementById("btn-stop").disabled = !st.live_running;
      document.getElementById("st-total").textContent = st.total_emitted;
      document.getElementById("st-runs").textContent = st.demo_runs;
      document.getElementById("st-dir").textContent = st.log_dir;
      document.getElementById("st-msg").textContent = st.last_action_message;
    }}

    async function pollStatus() {{
      try {{
        const res = await fetch("/api/status");
        const data = await res.json();
        updateUI(data);
      }} catch (err) {{}}
    }}

    pollStatus();
    setInterval(pollStatus, 1000);
  </script>
</body>
</html>"""


def create_demo_server(
    config: AppConfig, generator: DemoLogGenerator | None = None
) -> tuple[ThreadingHTTPServer, DemoLogGenerator]:
    """Create the standalone HTTP control panel server for the demo log source."""
    gen = generator or DemoLogGenerator(config)
    html_bytes = _render_control_html(config).encode("utf-8")

    class DemoHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path in ("/", "/index.html"):
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return
            if self.path == "/api/status":
                self._send_json(HTTPStatus.OK, gen.status_snapshot())
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if self.path == "/api/demo-100":
                result = gen.run_100_event_demo()
                self._send_json(
                    HTTPStatus.OK, {"result": result, "status": gen.status_snapshot()}
                )
                return
            if self.path == "/api/live/start":
                started = gen.start_live_feed()
                self._send_json(
                    HTTPStatus.OK, {"started": started, "status": gen.status_snapshot()}
                )
                return
            if self.path == "/api/live/stop":
                stopped = gen.stop_live_feed()
                self._send_json(
                    HTTPStatus.OK, {"stopped": stopped, "status": gen.status_snapshot()}
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    server = ThreadingHTTPServer((config.demo_host, config.demo_port), DemoHandler)
    return server, gen

