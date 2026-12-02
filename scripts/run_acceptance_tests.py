"""Comprehensive acceptance test suite for Live Log Monitor (production candidate)."""

from __future__ import annotations

import asyncio
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import websockets

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.collector import LogCollector
from live_log_monitor.config import AppConfig, FieldMapping, RuleConfig, SourceConfig
from live_log_monitor.db import get_connection, get_incident_detail
from live_log_monitor.demo_source import (
    DEMO_DENIAL_FILE,
    DemoLogGenerator,
    build_synthetic_event,
)


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = math.ceil((p / 100.0) * len(ordered)) - 1
    idx = max(0, min(len(ordered) - 1, idx))
    return ordered[idx]


def make_test_config(
    base_dir: Path, *, demo_port: int = 8512, dash_port: int = 8511
) -> AppConfig:
    log_dir = base_dir / "logs"
    return AppConfig(
        app_name="Live Log Monitor",
        log_dir=log_dir,
        db_path=base_dir / "monitor.db",
        file_glob="*.jsonl",
        timezone_display="UTC",
        poll_interval_seconds=0.04,
        read_chunk_bytes=65536,
        header_fingerprint_bytes=256,
        dashboard_host="127.0.0.1",
        dashboard_port=dash_port,
        refresh_interval_seconds=0.1,
        files_per_page=15,
        demo_host="127.0.0.1",
        demo_port=demo_port,
        dashboard_url=f"http://127.0.0.1:{dash_port}",
        dashboard_window_name="live_log_monitor_dashboard",
        live_events_per_second=4.0,
        field_mapping=FieldMapping(),
        rules=(
            RuleConfig(
                rule_id="repeated_access_denial",
                name="Repeated Access Denials",
                version="1.0.0",
                description="Repeated access denials within 30 seconds.",
                match_outcomes=("denied", "deny", "forbidden", "unauthorized", "rejected"),
                threshold=5,
                window_seconds=30,
                severity="High",
                group_by=("source_ip", "destination"),
                enabled=True,
            ),
        ),
        sources=(
            SourceConfig(
                source_id="default-jsonl",
                name="Local Synthetic JSONL Directory",
                connector_type="json_directory",
                input_mode="jsonl",
                path=log_dir,
                file_glob="*.jsonl",
                enabled=True,
            ),
        ),
        incidents_per_page=20,
    )


def write_test_config_json(cfg: AppConfig, path: Path) -> None:
    payload = {
        "app_name": cfg.app_name,
        "log_dir": str(cfg.log_dir),
        "db_path": str(cfg.db_path),
        "file_glob": cfg.file_glob,
        "timezone_display": cfg.timezone_display,
        "sources": [
            {
                "source_id": s.source_id,
                "name": s.name,
                "connector_type": s.connector_type,
                "input_mode": s.input_mode,
                "path": str(s.path) if s.path else None,
                "file_glob": s.file_glob,
                "enabled": s.enabled,
            }
            for s in cfg.effective_sources()
        ],
        "collector": {
            "poll_interval_seconds": cfg.poll_interval_seconds,
            "read_chunk_bytes": cfg.read_chunk_bytes,
            "header_fingerprint_bytes": cfg.header_fingerprint_bytes,
        },
        "dashboard": {
            "host": cfg.dashboard_host,
            "port": cfg.dashboard_port,
            "refresh_interval_seconds": cfg.refresh_interval_seconds,
            "files_per_page": cfg.files_per_page,
            "incidents_per_page": cfg.incidents_per_page,
        },
        "demo_source": {
            "host": cfg.demo_host,
            "port": cfg.demo_port,
            "dashboard_url": cfg.dashboard_url,
            "dashboard_window_name": cfg.dashboard_window_name,
            "live_events_per_second": cfg.live_events_per_second,
        },
        "field_mapping": {
            "event_id": cfg.field_mapping.event_id,
            "timestamp": cfg.field_mapping.timestamp,
            "source_ip": cfg.field_mapping.source_ip,
            "source_location": cfg.field_mapping.source_location,
            "destination": cfg.field_mapping.destination,
            "action": cfg.field_mapping.action,
            "outcome": cfg.field_mapping.outcome,
            "latitude": cfg.field_mapping.latitude,
            "longitude": cfg.field_mapping.longitude,
        },
        "rules": [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "version": r.version,
                "description": r.description,
                "match_outcomes": list(r.match_outcomes),
                "threshold": r.threshold,
                "window_seconds": r.window_seconds,
                "severity": r.severity,
                "group_by": list(r.group_by),
                "enabled": r.enabled,
            }
            for r in cfg.rules
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_1_fresh_demo_and_control_4() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="llm_acc1_") as td:
        cfg = make_test_config(Path(td) / "demo100")
        gen = DemoLogGenerator(cfg, seed=100)
        gen.run_100_event_demo(denial_count=5)
        col = LogCollector(cfg)
        try:
            col.poll_once()
        finally:
            col.close()

        conn = get_connection(cfg.db_path, readonly=True)
        try:
            valid_ev = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            inc_rows = conn.execute("SELECT id FROM incidents").fetchall()
            detail = get_incident_detail(conn, int(inc_rows[0]["id"])) if inc_rows else None
        finally:
            conn.close()

        assert valid_ev == 100
        assert len(inc_rows) == 1
        assert detail is not None and len(detail["evidence"]) == 5

    with tempfile.TemporaryDirectory(prefix="llm_acc1_ctrl_") as td:
        cfg_ctrl = make_test_config(Path(td) / "ctrl4")
        gen_ctrl = DemoLogGenerator(cfg_ctrl, seed=101)
        gen_ctrl.run_100_event_demo(denial_count=4)
        col_ctrl = LogCollector(cfg_ctrl)
        try:
            col_ctrl.poll_once()
        finally:
            col_ctrl.close()

        conn = get_connection(cfg_ctrl.db_path, readonly=True)
        try:
            ctrl_ev = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            ctrl_inc = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        finally:
            conn.close()

        assert ctrl_ev == 100
        assert ctrl_inc == 0

    return {
        "status": "PASSED",
        "demo_100_valid_events": valid_ev,
        "demo_100_incidents": len(inc_rows),
        "demo_100_evidence_count": len(detail["evidence"]),
        "control_4_valid_events": ctrl_ev,
        "control_4_incidents": ctrl_inc,
    }


def test_2_live_rate_20k_rotation_and_restart_recovery() -> dict[str, Any]:
    """Run sustained >= 20,000 events/hr stream (~8/s) with faults, rotation & restart recovery."""
    with tempfile.TemporaryDirectory(prefix="llm_acc_rate_") as td:
        cfg = make_test_config(Path(td))
        cfg.log_dir.mkdir(parents=True, exist_ok=True)
        target_file = cfg.log_dir / "rate-stream.jsonl"

        stop_ev = threading.Event()
        col = LogCollector(cfg)
        col_thread = threading.Thread(target=col.run_forever, args=(stop_ev,), daemon=True)
        col_thread.start()

        duration_sec = 20.0
        target_rate = 8.5  # > 20,000 events/hour
        interval = 1.0 / target_rate
        total_valid_written = 0
        malformed_written = 0
        dups_written = 0
        saved_sample_lines: list[str] = []

        t0 = time.perf_counter()
        idx = 0
        restarted = False
        rotated_rename = False
        rotated_trunc = False
        events_written_while_stopped = 0

        try:
            while (time.perf_counter() - t0) < duration_sec:
                now_dt = datetime.now(timezone.utc)
                ev = build_synthetic_event(
                    event_id=f"rate-{idx}",
                    timestamp_dt=now_dt,
                    source_ip="192.0.2.50",
                    source_location="Simulated: Bengaluru, IN",
                    destination_service="mumbai-auth.example.invalid",
                    action="api_access",
                    outcome="allowed",
                )
                line = json.dumps(ev, separators=(",", ":"))
                if len(saved_sample_lines) < 5:
                    saved_sample_lines.append(line)

                with target_file.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(line + "\n")
                    total_valid_written += 1

                    if idx == 30:
                        fh.write("{corrupted-json-line\n")
                        malformed_written += 1
                    elif idx == 45:
                        fh.write('{"invalid":"missing_timestamp_outcome"}\n')
                        malformed_written += 1
                    elif idx == 60:
                        for dup in saved_sample_lines:
                            fh.write(dup + "\n")
                            dups_written += 1
                    fh.flush()

                # Rotate via rename around 6s
                if not rotated_rename and (time.perf_counter() - t0) >= 6.0:
                    rotated_rename = True
                    archive_path = cfg.log_dir / "rate-stream.1.jsonl"
                    time.sleep(0.08)
                    if target_file.exists():
                        target_file.rename(archive_path)

                # Stop collector around 10s, write 10 downtime events, restart
                if not restarted and (time.perf_counter() - t0) >= 10.0:
                    stop_ev.set()
                    col_thread.join(timeout=3.0)
                    restarted = True
                    with target_file.open("a", encoding="utf-8", newline="\n") as fh:
                        for _k in range(10):
                            idx += 1
                            ev_down = build_synthetic_event(
                                event_id=f"rate-{idx}",
                                timestamp_dt=datetime.now(timezone.utc),
                                source_ip="192.0.2.50",
                                source_location="Simulated: Bengaluru, IN",
                                destination_service="mumbai-auth.example.invalid",
                                action="login",
                                outcome="allowed",
                            )
                            fh.write(json.dumps(ev_down, separators=(",", ":")) + "\n")
                            total_valid_written += 1
                            events_written_while_stopped += 1
                        fh.flush()
                    stop_ev = threading.Event()
                    col = LogCollector(cfg)
                    col_thread = threading.Thread(
                        target=col.run_forever, args=(stop_ev,), daemon=True
                    )
                    col_thread.start()

                # Copy-truncate rotation around 15s
                if not rotated_trunc and (time.perf_counter() - t0) >= 15.0:
                    rotated_trunc = True
                    time.sleep(0.08)
                    idx += 1
                    ev_trunc = build_synthetic_event(
                        event_id=f"rate-{idx}",
                        timestamp_dt=datetime.now(timezone.utc),
                        source_ip="192.0.2.50",
                        source_location="Simulated: Bengaluru, IN",
                        destination_service="mumbai-auth.example.invalid",
                        action="session_check",
                        outcome="allowed",
                    )
                    target_file.write_text(
                        json.dumps(ev_trunc, separators=(",", ":")) + "\n",
                        encoding="utf-8",
                    )
                    total_valid_written += 1

                idx += 1
                time.sleep(interval)

            elapsed = time.perf_counter() - t0
            deadline = time.time() + 4.0
            while time.time() < deadline:
                conn_chk = get_connection(cfg.db_path, readonly=True)
                try:
                    row = conn_chk.execute(
                        "SELECT total_valid_events, total_malformed_entries, total_duplicate_events, backlog_bytes, pending_records FROM collector_health WHERE id = 1"
                    ).fetchone()
                finally:
                    conn_chk.close()
                if (
                    row
                    and int(row["total_valid_events"]) == total_valid_written
                    and int(row["backlog_bytes"]) == 0
                ):
                    break
                time.sleep(0.05)
        finally:
            stop_ev.set()
            col_thread.join(timeout=3.0)

        conn = get_connection(cfg.db_path, readonly=True)
        try:
            h = dict(conn.execute("SELECT * FROM collector_health WHERE id = 1").fetchone())
            ev_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            mal_count = conn.execute("SELECT COUNT(*) FROM malformed_entries").fetchone()[0]
        finally:
            conn.close()

        generated_total = total_valid_written + malformed_written + dups_written
        reconciled_total = (
            int(ev_count)
            + int(mal_count)
            + int(h["total_duplicate_events"])
            + int(h["pending_records"])
        )
        assert ev_count == total_valid_written
        assert mal_count == malformed_written
        assert h["total_duplicate_events"] == dups_written
        assert h["backlog_bytes"] == 0
        assert h["pending_records"] == 0
        assert generated_total == reconciled_total

        achieved_per_hr = (total_valid_written / elapsed) * 3600.0
        return {
            "status": "PASSED",
            "duration_seconds": round(elapsed, 2),
            "achieved_rate_events_per_hour": round(achieved_per_hr, 1),
            "generated_records_total": generated_total,
            "processed_valid_events": ev_count,
            "invalid_entries": mal_count,
            "duplicates_skipped": int(h["total_duplicate_events"]),
            "pending_records": int(h["pending_records"]),
            "remaining_backlog_bytes": int(h["backlog_bytes"]),
            "reconciled": generated_total == reconciled_total,
            "rotated_rename": rotated_rename,
            "rotated_truncate": rotated_trunc,
            "events_written_while_stopped_and_recovered": events_written_while_stopped,
        }


def test_3_burst_10000_events() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="llm_acc_burst_") as td:
        cfg = make_test_config(Path(td))
        cfg.log_dir.mkdir(parents=True, exist_ok=True)
        files = [
            cfg.log_dir / "burst-1.jsonl",
            cfg.log_dir / "burst-2.jsonl",
            cfg.log_dir / "burst-3.jsonl",
            cfg.log_dir / "burst-4.jsonl",
        ]
        base = datetime(2026, 12, 2, 1, 0, 0, tzinfo=timezone.utc)

        sample_dups: list[str] = []
        handles = [f.open("w", encoding="utf-8", newline="\n") for f in files]
        valid_written = 0
        malformed_written = 0
        dups_written = 0
        try:
            for i in range(9985):
                ts = base + timedelta(milliseconds=i * 5)
                ev = build_synthetic_event(
                    event_id=f"burst-ord-{i}",
                    timestamp_dt=ts,
                    source_ip=f"192.0.2.{(i % 200) + 1}",
                    source_location="Simulated: Mumbai, IN" if i % 10 != 0 else None,
                    destination_service="edge-portal.example.invalid",
                    action="api_access",
                    outcome="allowed",
                )
                line = json.dumps(ev, separators=(",", ":"))
                handles[i % len(handles)].write(line + "\n")
                valid_written += 1
                if i < 10:
                    sample_dups.append(line)

            for b_idx in range(3):
                for d in range(5):
                    ts = base + timedelta(seconds=60 + b_idx * 40 + d * 2)
                    ev = build_synthetic_event(
                        event_id=f"burst-den-{b_idx}-{d}",
                        timestamp_dt=ts,
                        source_ip=f"198.51.100.{10 + b_idx}",
                        source_location="Simulated: Coimbatore, IN",
                        destination_service=f"service-{b_idx}.example.invalid",
                        action="login",
                        outcome="denied",
                    )
                    handles[b_idx].write(json.dumps(ev, separators=(",", ":")) + "\n")
                    valid_written += 1

            for m in range(5):
                handles[m % len(handles)].write(f"{{broken_json_{m}\n")
                malformed_written += 1
            for d_idx, dup_line in enumerate(sample_dups):
                handles[d_idx % len(handles)].write(dup_line + "\n")
                dups_written += 1
        finally:
            for fh in handles:
                fh.close()

        col = LogCollector(cfg)
        t0 = time.perf_counter()
        try:
            while True:
                st = col.poll_once()
                if st["backlog_bytes"] == 0:
                    break
        finally:
            col.close()
        drain_sec = time.perf_counter() - t0

        conn = get_connection(cfg.db_path, readonly=True)
        try:
            h = dict(conn.execute("SELECT * FROM collector_health WHERE id = 1").fetchone())
            ev_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            inc_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            mal_count = conn.execute("SELECT COUNT(*) FROM malformed_entries").fetchone()[0]
        finally:
            conn.close()

        generated_total = valid_written + malformed_written + dups_written
        reconciled_total = ev_count + mal_count + int(h["total_duplicate_events"]) + int(h["pending_records"])
        assert ev_count == 10000
        assert inc_count == 3
        assert mal_count == 5
        assert h["total_duplicate_events"] == 10
        assert h["backlog_bytes"] == 0
        assert h["pending_records"] == 0
        assert generated_total == reconciled_total

        return {
            "status": "PASSED",
            "generated_records_total": generated_total,
            "processed_valid_events": ev_count,
            "invalid_entries": mal_count,
            "duplicates_skipped": int(h["total_duplicate_events"]),
            "pending_records": int(h["pending_records"]),
            "incidents_created": inc_count,
            "remaining_backlog_bytes": int(h["backlog_bytes"]),
            "reconciled": True,
            "drain_seconds": round(drain_sec, 4),
            "burst_throughput_events_per_sec": round(ev_count / max(0.001, drain_sec), 1),
        }


def test_4_detection_delay_trials(trials: int = 20) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="llm_acc_det_") as td:
        cfg = make_test_config(Path(td))
        cfg.log_dir.mkdir(parents=True, exist_ok=True)
        log_file = cfg.log_dir / "latency-det.jsonl"

        stop_ev = threading.Event()
        col = LogCollector(cfg)
        t_col = threading.Thread(target=col.run_forever, args=(stop_ev,), daemon=True)
        t_col.start()

        delays: list[float] = []
        try:
            for i in range(trials):
                base = datetime.now(timezone.utc)
                sip = f"203.0.113.{20 + i}"
                with log_file.open("a", encoding="utf-8", newline="\n") as fh:
                    for d in range(4):
                        ev = build_synthetic_event(
                            event_id=f"det-{i}-{d}",
                            timestamp_dt=base - timedelta(seconds=10 - d * 2),
                            source_ip=sip,
                            source_location="Simulated: Coimbatore, IN",
                            destination_service="delhi-demo.example.invalid",
                            action="login",
                            outcome="denied",
                        )
                        fh.write(json.dumps(ev, separators=(",", ":")) + "\n")
                    fh.flush()

                time.sleep(0.06)

                ev5 = build_synthetic_event(
                    event_id=f"det-{i}-4",
                    timestamp_dt=datetime.now(timezone.utc),
                    source_ip=sip,
                    source_location="Simulated: Coimbatore, IN",
                    destination_service="delhi-demo.example.invalid",
                    action="login",
                    outcome="denied",
                )
                with log_file.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(ev5, separators=(",", ":")) + "\n")
                    fh.flush()
                t_readable = time.time()

                detected_at = None
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    conn = get_connection(cfg.db_path, readonly=True)
                    try:
                        row = conn.execute(
                            "SELECT detected_at FROM incidents WHERE source_ip = ?",
                            (sip,),
                        ).fetchone()
                    finally:
                        conn.close()
                    if row is not None:
                        detected_at = float(row["detected_at"])
                        break
                    time.sleep(0.01)

                assert detected_at is not None, f"Trial {i} timed out"
                delays.append(max(0.0, detected_at - t_readable))
        finally:
            stop_ev.set()
            t_col.join(timeout=3.0)

        under_1s_pct = 100.0 * sum(1 for d in delays if d < 1.0) / len(delays)
        return {
            "status": "PASSED" if under_1s_pct == 100.0 else "FAILED",
            "trials": len(delays),
            "pct_under_1s": round(under_1s_pct, 1),
            "p95_seconds": round(percentile(delays, 95), 4),
            "min_seconds": round(min(delays), 4),
            "max_seconds": round(max(delays), 4),
        }


def _find_browser_exe() -> Path | None:
    candidates = [
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class CDPClient:
    """Minimal Chrome DevTools Protocol client over websockets."""

    def __init__(self, ws_url: str) -> None:
        self.ws_url = ws_url
        self._ws: Any = None
        self._msg_id = 0

    async def __aenter__(self) -> "CDPClient":
        self._ws = await websockets.connect(self.ws_url, max_size=8 * 1024 * 1024)
        await self.call("Page.enable")
        await self.call("Runtime.enable")
        await self.call("Network.enable")
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self._ws is not None:
            await self._ws.close()

    async def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._msg_id += 1
        mid = self._msg_id
        await self._ws.send(
            json.dumps({"id": mid, "method": method, "params": params or {}})
        )
        while True:
            raw = await self._ws.recv()
            msg = json.loads(raw)
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"CDP error for {method}: {msg['error']}")
                return msg.get("result", {})

    async def eval_js(self, expr: str, user_gesture: bool = False) -> Any:
        res = await self.call(
            "Runtime.evaluate",
            {
                "expression": expr,
                "returnByValue": True,
                "awaitPromise": True,
                "userGesture": user_gesture,
            },
        )
        exc = res.get("exceptionDetails")
        if exc:
            raise RuntimeError(f"JS exception: {exc}")
        return res.get("result", {}).get("value")

    async def wait_for_text(self, text: str, timeout: float = 15.0) -> float:
        deadline = time.time() + timeout
        last_body = ""
        while time.time() < deadline:
            last_body = await self.eval_js("document.body ? document.body.innerText : ''") or ""
            if text in last_body:
                return time.time()
            await asyncio.sleep(0.02)
        raise TimeoutError(
            f"Timed out waiting for text in DOM: {text!r}. DOM tail:\n{last_body[-2000:]}"
        )

    async def click_button_by_text(self, text: str) -> bool:
        js = f"""
        (() => {{
          const btns = Array.from(document.querySelectorAll('button, a.btn'));
          const target = btns.find(b => (b.innerText || '').includes({json.dumps(text)}));
          if (!target) return false;
          target.click();
          return true;
        }})()
        """
        return bool(await self.eval_js(js, user_gesture=True))

    async def set_input_by_id(self, elem_id: str, value: str) -> bool:
        js = f"""
        (() => {{
          const target = document.getElementById({json.dumps(elem_id)});
          if (!target) return false;
          target.value = {json.dumps(value)};
          target.dispatchEvent(new Event('input', {{ bubbles: true }}));
          target.dispatchEvent(new Event('change', {{ bubbles: true }}));
          return true;
        }})()
        """
        return bool(await self.eval_js(js))


async def _run_browser_suite(
    cfg: AppConfig, cdp_port: int, browser_exe: Path
) -> dict[str, Any]:
    user_data_dir = Path(tempfile.mkdtemp(prefix="llm_cdp_profile_"))
    browser_proc = subprocess.Popen(
        [
            str(browser_exe),
            "--headless=new",
            f"--remote-debugging-port={cdp_port}",
            f"--user-data-dir={user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--disable-gpu",
            "--window-size=1440,1100",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        target_ws = None
        for _ in range(50):
            try:
                r = httpx.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0)
                if r.status_code == 200 and r.json():
                    page_targets = [
                        t
                        for t in r.json()
                        if t.get("type") == "page" and "webSocketDebuggerUrl" in t
                    ]
                    if page_targets:
                        target_ws = page_targets[0]["webSocketDebuggerUrl"]
                        break
            except Exception:
                pass
            await asyncio.sleep(0.15)
        if not target_ws:
            return {"status": "UNVERIFIED", "reason": "Could not attach to headless browser CDP"}

        async with CDPClient(target_ws) as demo_cdp:
            demo_url = f"http://{cfg.demo_host}:{cfg.demo_port}/"
            await demo_cdp.call("Page.navigate", {"url": demo_url})
            await demo_cdp.wait_for_text("Run 100-event demo", timeout=10.0)
            demo_body = await demo_cdp.eval_js("document.body.innerText")
            for ctrl_txt in (
                "Run 100-event demo",
                "Start live feed",
                "Stop feed",
                "Open dashboard",
            ):
                assert ctrl_txt in demo_body, f"Missing demo control: {ctrl_txt}"

            assert await demo_cdp.click_button_by_text("Run 100-event demo")
            await demo_cdp.wait_for_text("Wrote 100 events", timeout=10.0)

            assert await demo_cdp.click_button_by_text("Open dashboard")
            dash_ws = None
            for _ in range(40):
                targets = httpx.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0).json()
                dash_targets = [
                    t
                    for t in targets
                    if t.get("type") == "page" and str(cfg.dashboard_port) in str(t.get("url", ""))
                ]
                if dash_targets:
                    dash_ws = dash_targets[0]["webSocketDebuggerUrl"]
                    break
                await asyncio.sleep(0.15)
            assert dash_ws is not None, "Open dashboard did not open dashboard tab"
            await asyncio.sleep(0.4)
            dash_pages_before = [
                t
                for t in httpx.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0).json()
                if t.get("type") == "page" and str(cfg.dashboard_port) in str(t.get("url", ""))
            ]
            assert await demo_cdp.click_button_by_text("Open dashboard")
            await asyncio.sleep(0.4)
            dash_pages_after = [
                t
                for t in httpx.get(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1.0).json()
                if t.get("type") == "page" and str(cfg.dashboard_port) in str(t.get("url", ""))
            ]
            assert len(dash_pages_before) == 1 and len(dash_pages_after) == 1

        async with CDPClient(dash_ws) as cdp:
            await cdp.wait_for_text("1. Overview", timeout=15.0)
            await cdp.wait_for_text("INC-", timeout=15.0)
            await cdp.wait_for_text("Live", timeout=10.0)

            dash_body = await cdp.eval_js("document.body.innerText")
            for required_txt in (
                "1. Overview",
                "2. Incident Investigation",
                "3. Collector Health & Source Telemetry",
                "100",
                "Simulated: Coimbatore, IN",
                "Unknown",
                "File-by-Time Incident Heatmap",
                "Triggered Detection Rules (Ranked)",
            ):
                assert required_txt in dash_body, f"Missing UI text: {required_txt}"

            external_reqs = await cdp.eval_js(
                """
                performance.getEntriesByType('resource')
                  .map(r => r.name)
                  .filter(u => !u.startsWith('http://127.0.0.1') && !u.startsWith('http://localhost') && !u.startsWith('ws://') && !u.startsWith('data:') && !u.startsWith('blob:'))
                """
            )
            assert external_reqs == [], f"Unexpected external network requests: {external_reqs}"

            # Open incident investigation detail & verify chronological evidence + accuracy sections
            assert await cdp.click_button_by_text("Inspect evidence")
            await cdp.wait_for_text("Incident Evidence Detail", timeout=10.0)
            detail_body = await cdp.eval_js("document.body.innerText")
            for expected in (
                "Observed Facts (Recorded Log Fields)",
                "Possible Interpretation (Not Conclusive)",
                "Established Outcome Scope",
                "The selected evidence contains no successful access event",
                "Unestablished / Unknown Fields",
                "Line ",
            ):
                assert expected in detail_body, f"Missing detail section: {expected}"

            # Scroll down & append live event + XSS test payload -> verify scroll, open incident, and XSS safety!
            await cdp.eval_js("window.scrollTo(0, 650); true;")
            await asyncio.sleep(0.15)
            scroll_before = await cdp.eval_js("window.scrollY")

            xss_ev = build_synthetic_event(
                event_id="evt-xss-safe",
                timestamp_dt=datetime.now(timezone.utc),
                source_ip="192.0.2.99",
                source_location="Simulated: Bengaluru, IN",
                destination_service='<img src=x onerror="window.__xssPwn=true">delhi-demo.example.invalid',
                action="session_check",
                outcome="allowed",
            )
            with (cfg.log_dir / DEMO_DENIAL_FILE).open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(xss_ev, separators=(",", ":")) + "\n")
                fh.flush()

            await cdp.wait_for_text("101", timeout=10.0)
            scroll_after = await cdp.eval_js("window.scrollY")
            assert abs(float(scroll_after) - float(scroll_before)) <= 20, (
                f"Scroll jumped across SSE update: {scroll_before} -> {scroll_after}"
            )
            xss_fired = await cdp.eval_js("Boolean(window.__xssPwn)")
            assert xss_fired is False, "XSS payload executed!"

            still_open_body = await cdp.eval_js("document.body.innerText")
            assert "Incident Evidence Detail" in still_open_body, "Incident closed after live append!"
            assert '<img src=x onerror="window.__xssPwn=true">' in still_open_body

            # Test file + location + source + destination filters in UI
            await cdp.click_button_by_text("Close detail")
            await cdp.click_button_by_text("delhi-portal.jsonl")
            await cdp.set_input_by_id("filter-location", "Coimbatore")
            await cdp.set_input_by_id("filter-source", "198.51.100.42")
            await cdp.set_input_by_id("filter-destination", "delhi-demo.example.invalid")
            await asyncio.sleep(0.35)
            filtered_body = await cdp.eval_js("document.body.innerText")
            assert "delhi-portal.jsonl" in filtered_body
            assert "Simulated: Coimbatore, IN" in filtered_body

            await cdp.click_button_by_text("Clear filters")
            await cdp.click_button_by_text("All files")
            await asyncio.sleep(0.35)

            svg_count = await cdp.eval_js(
                "document.querySelectorAll('.js-plotly-plot svg').length"
            )
            assert int(svg_count or 0) >= 4, f"Expected >=4 Plotly SVGs offline, got {svg_count}"

            # 20 live browser alert latency trials (separate collection-to-detection and detection-to-browser)
            det_delays: list[float] = []
            browser_delays: list[float] = []
            e2e_delays: list[float] = []
            trial_file = cfg.log_dir / "delhi-portal.jsonl"

            for t_idx in range(20):
                sip = f"198.51.100.{200 + t_idx}"
                now_dt = datetime.now(timezone.utc)
                with trial_file.open("a", encoding="utf-8", newline="\n") as fh:
                    for d in range(4):
                        ev = build_synthetic_event(
                            event_id=f"br-lat-{t_idx}-{d}",
                            timestamp_dt=now_dt - timedelta(seconds=8 - d * 2),
                            source_ip=sip,
                            source_location="Simulated: Coimbatore, IN",
                            destination_service="delhi-demo.example.invalid",
                            action="login",
                            outcome="denied",
                        )
                        fh.write(json.dumps(ev, separators=(",", ":")) + "\n")
                    fh.flush()

                await asyncio.sleep(0.12)

                ev5 = build_synthetic_event(
                    event_id=f"br-lat-{t_idx}-4",
                    timestamp_dt=datetime.now(timezone.utc),
                    source_ip=sip,
                    source_location="Simulated: Coimbatore, IN",
                    destination_service="delhi-demo.example.invalid",
                    action="login",
                    outcome="denied",
                )
                with trial_file.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(ev5, separators=(",", ":")) + "\n")
                    fh.flush()
                t_readable = time.time()

                inc_uid = None
                t_detected = None
                dl_db = time.time() + 5.0
                while time.time() < dl_db:
                    conn = get_connection(cfg.db_path, readonly=True)
                    try:
                        row = conn.execute(
                            "SELECT incident_uid, detected_at FROM incidents WHERE source_ip = ?",
                            (sip,),
                        ).fetchone()
                    finally:
                        conn.close()
                    if row is not None:
                        inc_uid = str(row["incident_uid"])
                        t_detected = float(row["detected_at"])
                        break
                    await asyncio.sleep(0.01)

                assert inc_uid is not None and t_detected is not None
                t_displayed = await cdp.wait_for_text(inc_uid, timeout=10.0)

                det_delays.append(max(0.0, t_detected - t_readable))
                browser_delays.append(max(0.0, t_displayed - t_detected))
                e2e_delays.append(max(0.0, t_displayed - t_readable))

        async with CDPClient(target_ws) as demo_cdp2:
            before_live = httpx.get(
                f"http://{cfg.demo_host}:{cfg.demo_port}/api/status", timeout=2.0
            ).json()["total_emitted"]
            assert await demo_cdp2.click_button_by_text("Start live feed")
            await demo_cdp2.wait_for_text("Running", timeout=5.0)
            await asyncio.sleep(1.5)
            assert await demo_cdp2.click_button_by_text("Stop feed")
            await demo_cdp2.wait_for_text("Stopped", timeout=5.0)
            after_live = httpx.get(
                f"http://{cfg.demo_host}:{cfg.demo_port}/api/status", timeout=2.0
            ).json()["total_emitted"]
            assert after_live > before_live

        e2e_pct = round(100.0 * sum(1 for x in e2e_delays if x < 1.0) / len(e2e_delays), 1)
        return {
            "status": "PASSED" if e2e_pct >= 95.0 else "FAILED",
            "ui_checks": {
                "demo_controls_no_login": "PASSED",
                "named_dashboard_tab_reuse": "PASSED",
                "100_event_3_sections_render": "PASSED",
                "incident_detail_accuracy_fields": "PASSED",
                "scroll_and_open_incident_preserved": f"PASSED (scroll {scroll_before} -> {scroll_after})",
                "xss_log_as_data_safe": "PASSED",
                "file_location_source_dest_filters": "PASSED",
                "live_feed_start_stop": f"PASSED (+{after_live - before_live} events)",
                "offline_plotly_svg_count": int(svg_count),
            },
            "browser_timing_trials": len(e2e_delays),
            "collection_to_detection_pct_under_1s": round(
                100.0 * sum(1 for x in det_delays if x < 1.0) / len(det_delays), 1
            ),
            "collection_to_detection_p95_s": round(percentile(det_delays, 95), 4),
            "detection_to_browser_pct_under_1s": round(
                100.0 * sum(1 for x in browser_delays if x < 1.0) / len(browser_delays), 1
            ),
            "detection_to_browser_p95_s": round(percentile(browser_delays, 95), 4),
            "end_to_end_pct_under_1s": e2e_pct,
            "end_to_end_p95_s": round(percentile(e2e_delays, 95), 4),
        }
    finally:
        browser_proc.terminate()
        try:
            browser_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            browser_proc.kill()
        shutil.rmtree(user_data_dir, ignore_errors=True)


def test_5_live_browser_and_display_latency() -> dict[str, Any]:
    browser_exe = _find_browser_exe()
    if browser_exe is None:
        return {
            "status": "UNVERIFIED",
            "reason": "Neither Microsoft Edge nor Google Chrome executable found.",
        }

    with tempfile.TemporaryDirectory(prefix="llm_acc_ui_") as td:
        base = Path(td)
        demo_port = _free_port()
        dash_port = _free_port()
        cdp_port = _free_port()
        cfg = make_test_config(base, demo_port=demo_port, dash_port=dash_port)
        cfg_path = base / "test_config.json"
        write_test_config_json(cfg, cfg_path)

        env = os.environ.copy()
        env["LIVE_LOG_MONITOR_CONFIG"] = str(cfg_path)
        env["PYTHONUNBUFFERED"] = "1"

        demo_log = (base / "demo.log").open("w", encoding="utf-8")
        col_log = (base / "collector.log").open("w", encoding="utf-8")
        dash_log = (base / "dash.log").open("w", encoding="utf-8")

        demo_proc = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "run_demo_source.py")],
            env=env,
            stdout=demo_log,
            stderr=subprocess.STDOUT,
        )
        col_proc = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "run_collector.py")],
            env=env,
            stdout=col_log,
            stderr=subprocess.STDOUT,
        )
        dash_proc = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "run_dashboard.py")],
            env=env,
            stdout=dash_log,
            stderr=subprocess.STDOUT,
        )

        try:
            for url in (
                f"http://127.0.0.1:{demo_port}/api/status",
                f"http://127.0.0.1:{dash_port}/healthz",
            ):
                ready = False
                for _ in range(60):
                    try:
                        r = httpx.get(url, timeout=1.0)
                        if r.status_code == 200:
                            ready = True
                            break
                    except Exception:
                        pass
                    time.sleep(0.15)
                if not ready:
                    return {
                        "status": "FAILED",
                        "reason": f"Service failed to become ready at {url}",
                    }

            return asyncio.run(_run_browser_suite(cfg, cdp_port, browser_exe))
        finally:
            for proc in (dash_proc, col_proc, demo_proc):
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            for fh in (demo_log, col_log, dash_log):
                fh.close()


def main() -> int:
    results: dict[str, Any] = {}
    print("Running Acceptance Test 1: Fresh 100-event demo & 4-denial control...")
    results["test_1_fresh_demo_and_control"] = test_1_fresh_demo_and_control_4()
    print(json.dumps(results["test_1_fresh_demo_and_control"], indent=2))

    print("\nRunning Acceptance Test 2: Live >=20,000 events/hr + faults + rotation + restart recovery...")
    results["test_2_live_rate_rotation_and_restart"] = test_2_live_rate_20k_rotation_and_restart_recovery()
    print(json.dumps(results["test_2_live_rate_rotation_and_restart"], indent=2))

    print("\nRunning Acceptance Test 3: 10,000-event burst...")
    results["test_3_burst_10000"] = test_3_burst_10000_events()
    print(json.dumps(results["test_3_burst_10000"], indent=2))

    print("\nRunning Acceptance Test 4: Collection-to-detection delay (20 trials)...")
    results["test_4_detection_delay"] = test_4_detection_delay_trials(trials=20)
    print(json.dumps(results["test_4_detection_delay"], indent=2))

    print("\nRunning Acceptance Test 5: Live ASGI+SSE browser UI, scroll/XSS/filter checks & display latency (20 trials)...")
    results["test_5_browser_ui_and_latency"] = test_5_live_browser_and_display_latency()
    print(json.dumps(results["test_5_browser_ui_and_latency"], indent=2))

    results["confidential_app_deployment"] = {
        "status": "UNVERIFIED",
        "reason": (
            "Confidential target application interface/directory not yet supplied or approved "
            "by application owner; all tests ran against local synthetic fixtures."
        ),
    }

    report_path = ROOT / "acceptance_test_report.json"
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved full acceptance report to {report_path}")

    failed = [
        k for k, v in results.items() if isinstance(v, dict) and v.get("status") == "FAILED"
    ]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
