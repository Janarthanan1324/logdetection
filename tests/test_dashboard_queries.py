"""Tests verifying complete agreement across dashboard SQLite queries and filters."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.collector import LogCollector
from live_log_monitor.db import (
    DashboardFilter,
    get_activity_timeline,
    get_affected_files_ranked,
    get_connection,
    get_filtered_summary,
    get_incidents_by_location,
    get_location_breakdown,
    list_incidents,
    list_known_files,
)
from live_log_monitor.demo_source import DEMO_DENIAL_FILE, DemoLogGenerator
from tests.test_collector_and_rules import _make_config


def test_file_and_location_filter_agreement(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    gen = DemoLogGenerator(cfg, seed=7)
    gen.run_100_event_demo(denial_count=5)

    collector = LogCollector(cfg)
    try:
        collector.poll_once()
    finally:
        collector.close()

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        # 1. Global / All files check
        all_filter = DashboardFilter()
        all_summary = get_filtered_summary(conn, all_filter)
        assert all_summary["checked_events"] == 100
        assert all_summary["suspicious_incidents"] == 1
        assert all_summary["affected_files"] == 1

        # Sidebar default sort puts file with incidents first
        sidebar_files = list_known_files(conn, all_filter, sort_by="most_incidents")
        assert sidebar_files[0]["file_path"] == DEMO_DENIAL_FILE
        assert sidebar_files[0]["incident_count"] == 1

        # 2. Filter by selected file = delhi-portal.jsonl + location = "Coimbatore"
        scoped_filter = DashboardFilter(
            selected_file=DEMO_DENIAL_FILE,
            location_query="Coimbatore",
        )
        summary = get_filtered_summary(conn, scoped_filter)
        timeline = get_activity_timeline(conn, scoped_filter, bucket_seconds=60)
        loc_chart = get_incidents_by_location(conn, scoped_filter)
        aff_chart = get_affected_files_ranked(conn, scoped_filter)
        loc_table = get_location_breakdown(conn, scoped_filter)
        incidents = list_incidents(conn, scoped_filter)

        assert summary["checked_events"] == sum(b["event_count"] for b in timeline)
        assert summary["suspicious_incidents"] == sum(b["incident_count"] for b in timeline)
        assert summary["suspicious_incidents"] == sum(r["incident_count"] for r in loc_chart)
        assert summary["suspicious_incidents"] == sum(r["incident_count"] for r in aff_chart)
        assert summary["checked_events"] == sum(r["event_count"] for r in loc_table)
        assert summary["suspicious_incidents"] == sum(r["incident_count"] for r in loc_table)
        assert summary["suspicious_incidents"] == len(incidents) == 1
        assert all(r["file_path"] == DEMO_DENIAL_FILE for r in loc_table)
        assert all("Coimbatore" in r["source_location"] for r in loc_table)

        # 3. Unknown location filter includes missing-location events
        unk_filter = DashboardFilter(unknown_location_only=True)
        unk_summary = get_filtered_summary(conn, unk_filter)
        unk_table = get_location_breakdown(conn, unk_filter)
        assert unk_summary["checked_events"] > 0
        assert unk_summary["checked_events"] == sum(r["event_count"] for r in unk_table)
        assert all(r["source_location"] == "Unknown" for r in unk_table)

        # 4. Non-matching file + Coimbatore -> explicit zero agreement across all widgets
        empty_filter = DashboardFilter(
            selected_file="auth-gateway.jsonl",
            location_query="Coimbatore",
        )
        empty_summary = get_filtered_summary(conn, empty_filter)
        assert empty_summary["checked_events"] == 0
        assert empty_summary["suspicious_incidents"] == 0
        assert get_activity_timeline(conn, empty_filter) == []
        assert get_incidents_by_location(conn, empty_filter) == []
        assert get_affected_files_ranked(conn, empty_filter) == []
        assert get_location_breakdown(conn, empty_filter) == []
        assert list_incidents(conn, empty_filter) == []
    finally:
        conn.close()


def test_severity_rule_and_sidebar_sorting_and_search(tmp_path: Path) -> None:
    import json
    from datetime import datetime, timedelta, timezone

    cfg = _make_config(tmp_path)
    cfg.log_dir.mkdir(parents=True, exist_ok=True)
    base = datetime(2026, 11, 30, 5, 0, 0, tzinfo=timezone.utc)

    # Create 20 files with different event counts, timestamps, and 1 incident file
    for f_idx in range(20):
        fp = cfg.log_dir / f"svc-{f_idx:02d}.jsonl"
        lines = []
        ev_cnt = 2 if f_idx != 5 else 6
        for i in range(ev_cnt):
            is_inc = f_idx == 12 and i < 5
            ts = base + timedelta(seconds=f_idx * 30 + i)
            lines.append(
                json.dumps(
                    {
                        "event_id": f"f{f_idx}-{i}",
                        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "source_ip": "198.51.100.77" if is_inc else f"192.0.2.{f_idx + 1}",
                        "source_location": "Simulated: Chennai, IN",
                        "destination_service": "chennai-api.example.invalid",
                        "action": "login",
                        "outcome": "denied" if f_idx == 12 else "allowed",
                    }
                )
            )
        # Put 5 denials into svc-12
        if f_idx == 12:
            for d in range(2, 5):
                ts = base + timedelta(seconds=f_idx * 30 + d)
                lines.append(
                    json.dumps(
                        {
                            "event_id": f"f12-extra-{d}",
                            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "source_ip": "198.51.100.77",
                            "source_location": "Simulated: Chennai, IN",
                            "destination_service": "chennai-api.example.invalid",
                            "action": "login",
                            "outcome": "denied",
                        }
                    )
                )
        fp.write_text("\n".join(lines) + "\n", encoding="utf-8")

    collector = LogCollector(cfg)
    try:
        collector.poll_once()
    finally:
        collector.close()

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        all_f = DashboardFilter()
        by_inc = list_known_files(conn, all_f, sort_by="most_incidents")
        assert len(by_inc) == 20
        assert by_inc[0]["file_path"] == "svc-12.jsonl"

        by_ev = list_known_files(conn, all_f, sort_by="most_events")
        assert by_ev[0]["file_path"] == "svc-05.jsonl"

        by_rec = list_known_files(conn, all_f, sort_by="most_recent")
        assert by_rec[0]["file_path"] == "svc-19.jsonl"

        searched = list_known_files(conn, all_f, file_search="svc-12")
        assert [r["file_path"] for r in searched] == ["svc-12.jsonl"]

        # Filter by rule and severity
        rule_filter = DashboardFilter(
            severities=("High",),
            rule_ids=("repeated_access_denial",),
        )
        r_sum = get_filtered_summary(conn, rule_filter)
        assert r_sum["suspicious_incidents"] == 1
        assert r_sum["checked_events"] == 5

        none_filter = DashboardFilter(severities=("Low",))
        n_sum = get_filtered_summary(conn, none_filter)
        assert n_sum["suspicious_incidents"] == 0
        assert n_sum["checked_events"] == 0
    finally:
        conn.close()

