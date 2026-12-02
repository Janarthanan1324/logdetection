"""Unit and integration tests for collector, rule engine, and synthetic source."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.collector import LogCollector
from live_log_monitor.config import AppConfig, FieldMapping, RuleConfig
from live_log_monitor.db import get_connection, get_incident_detail
from live_log_monitor.demo_source import DemoLogGenerator
from live_log_monitor.locations import UNKNOWN_LOCATION


def _make_config(
    tmp_path: Path,
    *,
    field_mapping: FieldMapping | None = None,
    rules: tuple[RuleConfig, ...] | None = None,
) -> AppConfig:
    return AppConfig(
        app_name="Live Log Monitor Test",
        log_dir=tmp_path / "logs",
        db_path=tmp_path / "monitor.db",
        file_glob="*.jsonl",
        timezone_display="UTC",
        poll_interval_seconds=0.05,
        read_chunk_bytes=65536,
        header_fingerprint_bytes=256,
        dashboard_host="127.0.0.1",
        dashboard_port=8501,
        refresh_interval_seconds=0.35,
        files_per_page=15,
        demo_host="127.0.0.1",
        demo_port=8502,
        dashboard_url="http://127.0.0.1:8501",
        dashboard_window_name="live_log_monitor_dashboard",
        live_events_per_second=4.0,
        field_mapping=field_mapping or FieldMapping(),
        rules=rules
        or (
            RuleConfig(
                rule_id="repeated_access_denial",
                name="Repeated Access Denials",
                description="Repeated access denials within 30 seconds.",
                match_outcomes=("denied", "deny", "forbidden"),
                threshold=5,
                window_seconds=30,
                severity="High",
                group_by=("source_ip", "destination"),
                enabled=True,
            ),
        ),
    )


def test_100_event_demo_fresh_run(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    gen = DemoLogGenerator(cfg, seed=42)
    gen.run_100_event_demo(denial_count=5)

    collector = LogCollector(cfg)
    try:
        stats = collector.poll_once()
    finally:
        collector.close()

    assert stats["new_valid_events"] == 100
    assert stats["new_malformed"] == 0
    assert stats["new_incidents"] == 1

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        total_ev = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        incidents = conn.execute("SELECT id FROM incidents").fetchall()
        assert total_ev == 100
        assert len(incidents) == 1

        detail = get_incident_detail(conn, int(incidents[0]["id"]))
        assert detail is not None
        assert len(detail["evidence"]) == 5

        ev_ids = [e["event_id"] for e in detail["evidence"]]
        assert len(set(ev_ids)) == 5

        # Verify every evidence reference points to exact file and line
        for ev in detail["evidence"]:
            target_file = cfg.log_dir / ev["file_path"]
            lines = target_file.read_text(encoding="utf-8").splitlines()
            line_text = lines[ev["line_number"] - 1]
            parsed = json.loads(line_text)
            assert parsed["event_id"] == ev["event_id"]
            assert parsed["outcome"] == "denied"
            assert "scenario" not in parsed
    finally:
        conn.close()


def test_control_4_denials_zero_incidents(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    gen = DemoLogGenerator(cfg, seed=99)
    gen.run_100_event_demo(denial_count=4)

    collector = LogCollector(cfg)
    try:
        stats = collector.poll_once()
    finally:
        collector.close()

    assert stats["new_valid_events"] == 100
    assert stats["new_incidents"] == 0

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        inc_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        assert inc_count == 0
    finally:
        conn.close()


def test_window_expiry_produces_zero_incidents(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    base = datetime(2026, 11, 30, 5, 0, 0, tzinfo=timezone.utc)
    log_file = cfg.log_dir / "spread.jsonl"
    # 5 denials spaced 10s apart => 40s total span > 30s window
    with log_file.open("w", encoding="utf-8") as fh:
        for i in range(5):
            ts = (base + timedelta(seconds=i * 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
            fh.write(
                json.dumps(
                    {
                        "event_id": f"spread-{i}",
                        "timestamp": ts,
                        "source_ip": "198.51.100.42",
                        "source_location": "Simulated: Coimbatore, IN",
                        "destination_service": "delhi-demo.example.invalid",
                        "action": "login",
                        "outcome": "denied",
                    }
                )
                + "\n"
            )

    collector = LogCollector(cfg)
    try:
        stats = collector.poll_once()
    finally:
        collector.close()

    assert stats["new_valid_events"] == 5
    assert stats["new_incidents"] == 0


def test_partial_line_and_malformed_handling(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    log_file = cfg.log_dir / "partial.jsonl"

    # Write partial JSON line without trailing newline
    part1 = '{"event_id":"p-1","timestamp":"2026-11-30T05:10:00Z","source_ip":"192.0.2.10",'
    log_file.write_text(part1, encoding="utf-8")

    collector = LogCollector(cfg)
    try:
        s1 = collector.poll_once()
        assert s1["new_valid_events"] == 0
        assert s1["new_malformed"] == 0

        # Complete line + add malformed JSON + schema invalid JSON
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(
                '"source_location":null,"destination_service":"delhi-demo.example.invalid","action":"login","outcome":"allowed"}\n'
            )
            fh.write("{not valid json\n")
            fh.write('{"unexpected":"schema_without_ts_or_outcome"}\n')

        s2 = collector.poll_once()
        assert s2["new_valid_events"] == 1
        assert s2["new_malformed"] == 2
    finally:
        collector.close()

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        ev = conn.execute("SELECT source_location, is_unknown_location FROM events WHERE event_id = 'p-1'").fetchone()
        assert ev["source_location"] == UNKNOWN_LOCATION
        assert ev["is_unknown_location"] == 1

        mal = conn.execute("SELECT error_type, line_number FROM malformed_entries ORDER BY line_number").fetchall()
        assert [(m["error_type"], m["line_number"]) for m in mal] == [
            ("json_decode_error", 2),
            ("schema_validation_error", 3),
        ]
    finally:
        conn.close()


def test_replay_dedup_and_restart_recovery(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    log_file = cfg.log_dir / "restart.jsonl"
    base = datetime(2026, 11, 30, 5, 20, 0, tzinfo=timezone.utc)

    # Write first 3 denials before restart
    with log_file.open("w", encoding="utf-8") as fh:
        for i in range(3):
            fh.write(
                json.dumps(
                    {
                        "event_id": f"rst-{i}",
                        "timestamp": (base + timedelta(seconds=i * 3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "source_ip": "198.51.100.42",
                        "source_location": "Simulated: Coimbatore, IN",
                        "destination_service": "delhi-demo.example.invalid",
                        "action": "login",
                        "outcome": "denied",
                    }
                )
                + "\n"
            )

    c1 = LogCollector(cfg)
    s1 = c1.poll_once()
    c1.close()
    assert s1["new_valid_events"] == 3
    assert s1["new_incidents"] == 0

    # Simulate restart + 2 remaining denials + replay copy of first 3 events
    with log_file.open("a", encoding="utf-8") as fh:
        for i in range(3, 5):
            fh.write(
                json.dumps(
                    {
                        "event_id": f"rst-{i}",
                        "timestamp": (base + timedelta(seconds=i * 3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "source_ip": "198.51.100.42",
                        "source_location": "Simulated: Coimbatore, IN",
                        "destination_service": "delhi-demo.example.invalid",
                        "action": "login",
                        "outcome": "denied",
                    }
                )
                + "\n"
            )
    replay_file = cfg.log_dir / "replay.jsonl"
    replay_file.write_text(log_file.read_text(encoding="utf-8"), encoding="utf-8")

    c2 = LogCollector(cfg)
    s2 = c2.poll_once()
    c2.close()

    assert s2["new_valid_events"] == 2
    assert s2["new_duplicates"] == 5
    assert s2["new_incidents"] == 1

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 5
        assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1
    finally:
        conn.close()


def test_file_rotation_truncate_and_rename(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    active = cfg.log_dir / "rot.jsonl"
    base = datetime(2026, 11, 30, 5, 30, 0, tzinfo=timezone.utc)

    active.write_text(
        json.dumps(
            {
                "event_id": "rot-1",
                "timestamp": base.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source_ip": "192.0.2.1",
                "source_location": "Simulated: Pune, IN",
                "destination_service": "edge-portal.example.invalid",
                "action": "login",
                "outcome": "allowed",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    c = LogCollector(cfg)
    try:
        assert c.poll_once()["new_valid_events"] == 1

        # Case A: truncate & replace with larger file (new header hash)
        new_lines = [
            json.dumps(
                {
                    "event_id": f"rot-trunc-{i}",
                    "timestamp": (base + timedelta(seconds=i + 1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source_ip": "192.0.2.2",
                    "source_location": "Simulated: Mumbai, IN",
                    "destination_service": "edge-portal.example.invalid",
                    "action": "api_access",
                    "outcome": "allowed",
                }
            )
            for i in range(3)
        ]
        active.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        res_trunc = c.poll_once()
        assert res_trunc["new_valid_events"] == 3

        # Case B: rename active -> rotated.jsonl, create fresh active
        rotated = cfg.log_dir / "rot-archive.jsonl"
        active.rename(rotated)
        active.write_text(
            json.dumps(
                {
                    "event_id": "rot-new-after-rename",
                    "timestamp": (base + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source_ip": "192.0.2.3",
                    "source_location": "Simulated: Chennai, IN",
                    "destination_service": "edge-portal.example.invalid",
                    "action": "login",
                    "outcome": "allowed",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        res_rename = c.poll_once()
        assert res_rename["new_valid_events"] == 1
        assert res_rename["new_duplicates"] == 0
    finally:
        c.close()


def test_configurable_field_mapping_and_unknown_explanation(tmp_path: Path) -> None:
    mapping = FieldMapping(
        event_id="meta.id",
        timestamp="ts",
        source_ip="actor.ip",
        source_location="actor.geo",
        destination="target.host",
        action="verb",
        outcome="result",
    )
    rule = RuleConfig(
        rule_id="custom_denial_3",
        name="Custom 3 Denials",
        description="Configurable rule test.",
        match_outcomes=("blocked",),
        threshold=3,
        window_seconds=15,
        severity="Medium",
        group_by=("source_ip", "destination"),
        enabled=True,
    )
    cfg = _make_config(tmp_path, field_mapping=mapping, rules=(rule,))
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    log_file = cfg.log_dir / "custom.jsonl"
    base = datetime(2026, 11, 30, 5, 40, 0, tzinfo=timezone.utc)

    with log_file.open("w", encoding="utf-8") as fh:
        for i in range(3):
            fh.write(
                json.dumps(
                    {
                        "meta": {"id": f"cust-{i}"},
                        "ts": (base + timedelta(seconds=i * 2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "actor": {"ip": "203.0.113.99", "geo": None},
                        "target": {"host": "custom-service.example.invalid"},
                        "verb": "token_verify",
                        "result": "blocked",
                    }
                )
                + "\n"
            )

    c = LogCollector(cfg)
    try:
        stats = c.poll_once()
    finally:
        c.close()

    assert stats["new_valid_events"] == 3
    assert stats["new_incidents"] == 1

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        inc_id = conn.execute("SELECT id FROM incidents").fetchone()[0]
        detail = get_incident_detail(conn, int(inc_id))
        assert detail is not None
        assert detail["source_location"] == UNKNOWN_LOCATION
        assert detail["severity"] == "Medium"
        assert "Unknown" in detail["explanation"]["intent"]
        assert "no evidence of successful access" in detail["explanation"]["q3_security_concern_and_access"].lower()
    finally:
        conn.close()

