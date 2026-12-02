"""Production-readiness tests for connectors, JSON arrays, backend API, pagination, and security."""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.collector import LogCollector
from live_log_monitor.config import AppConfig, FieldMapping, RuleConfig, SourceConfig
from live_log_monitor.connectors import (
    ApprovedApiFeedConnector,
    JsonDirectoryConnector,
    RawRecord,
    SourcePollResult,
)
from live_log_monitor.dashboard import create_app
from live_log_monitor.db import get_connection, get_incident_detail, list_source_health
from live_log_monitor.demo_source import DemoLogGenerator
from live_log_monitor.locations import UNKNOWN_LOCATION


def _make_multi_config(
    tmp_path: Path,
    *,
    sources: tuple[SourceConfig, ...],
    rules: tuple[RuleConfig, ...] | None = None,
    trusted_proxy_headers: bool = False,
    incidents_per_page: int = 20,
) -> AppConfig:
    return AppConfig(
        app_name="Live Log Monitor Prod Test",
        log_dir=tmp_path / "logs",
        db_path=tmp_path / "monitor.db",
        file_glob="*.jsonl",
        timezone_display="UTC",
        poll_interval_seconds=0.05,
        read_chunk_bytes=65536,
        header_fingerprint_bytes=256,
        dashboard_host="127.0.0.1",
        dashboard_port=8501,
        refresh_interval_seconds=0.1,
        files_per_page=10,
        demo_host="127.0.0.1",
        demo_port=8502,
        dashboard_url="http://127.0.0.1:8501",
        dashboard_window_name="live_log_monitor_dashboard",
        live_events_per_second=4.0,
        field_mapping=FieldMapping(),
        rules=rules
        or (
            RuleConfig(
                rule_id="repeated_access_denial",
                name="Repeated Access Denials",
                version="1.2.0",
                description="5 denials within 30s.",
                match_outcomes=("denied", "deny", "forbidden", "unauthorized", "rejected"),
                threshold=5,
                window_seconds=30,
                severity="High",
                group_by=("source_ip", "destination"),
                enabled=True,
            ),
        ),
        sources=sources,
        incidents_per_page=incidents_per_page,
        trusted_proxy_headers=trusted_proxy_headers,
    )


def test_json_array_mode_partial_invalid_replay_and_rotation(tmp_path: Path) -> None:
    arr_dir = tmp_path / "arrays"
    arr_dir.mkdir(parents=True, exist_ok=True)
    src = SourceConfig(
        source_id="batch-arrays",
        name="Batch JSON Arrays",
        connector_type="json_directory",
        input_mode="json_array",
        path=arr_dir,
        file_glob="*.json",
        partial_grace_seconds=0.25,
    )
    cfg = _make_multi_config(tmp_path, sources=(src,))
    base = datetime(2026, 12, 2, 1, 0, 0, tzinfo=timezone.utc)

    # 1. Partial JSON array write (missing closing ']') -> pending, 0 malformed
    partial_file = arr_dir / "batch-01.json"
    partial_records = [
        {
            "event_id": f"arr-{i}",
            "timestamp": (base + timedelta(seconds=i * 2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_ip": "198.51.100.77",
            "source_location": "Simulated: Chennai, IN",
            "destination_service": "chennai-api.example.invalid",
            "action": "login",
            "outcome": "denied",
        }
        for i in range(5)
    ]
    partial_text = json.dumps(partial_records)[:-15]  # Truncated before closing
    partial_file.write_text(partial_text, encoding="utf-8")

    col = LogCollector(cfg)
    try:
        s1 = col.poll_once()
        assert s1["new_valid_events"] == 0
        assert s1["new_malformed"] == 0
        assert s1["pending_records"] == 1
        assert s1["backlog_bytes"] > 0

        # 2. Complete JSON array file (plus 1 invalid element at index 5)
        mixed = partial_records + [{"unexpected": "missing_ts_outcome"}]
        partial_file.write_text(json.dumps(mixed), encoding="utf-8")
        s2 = col.poll_once()
        assert s2["new_valid_events"] == 5
        assert s2["new_malformed"] == 1
        assert s2["new_incidents"] == 1
        assert s2["pending_records"] == 0

        # 3. Duplicate replay copy -> 5 duplicates skipped, 0 new incidents
        replay_file = arr_dir / "batch-01-copy.json"
        replay_file.write_text(json.dumps(partial_records), encoding="utf-8")
        s3 = col.poll_once()
        assert s3["new_valid_events"] == 0
        assert s3["new_duplicates"] == 5
        assert s3["new_incidents"] == 0

        # 4. Non-array JSON & invalid JSON syntax
        (arr_dir / "bad-obj.json").write_text('{"not":"an_array"}', encoding="utf-8")
        (arr_dir / "broken.json").write_text("[{broken_json}]", encoding="utf-8")
        s4 = col.poll_once()
        assert s4["new_malformed"] == 2

        # 5. Overwrite/replace existing completed array file with new event
        replaced = [
            {
                "event_id": "arr-replaced-1",
                "timestamp": (base + timedelta(seconds=50)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source_ip": "192.0.2.55",
                "destination_service": "chennai-api.example.invalid",
                "action": "api_access",
                "outcome": "allowed",
            }
        ]
        partial_file.write_text(json.dumps(replaced), encoding="utf-8")
        s5 = col.poll_once()
        assert s5["new_valid_events"] == 1

        # 6. Permanent truncated array exceeding grace period -> flagged invalid
        stuck = arr_dir / "stuck-partial.json"
        stuck.write_text('[{"event_id":"stuck"', encoding="utf-8")
        assert col.poll_once()["new_malformed"] == 0
        time.sleep(0.3)
        s6 = col.poll_once()
        assert s6["new_malformed"] == 1
    finally:
        col.close()

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        inc_id = conn.execute("SELECT id, rule_version FROM incidents").fetchone()
        assert inc_id["rule_version"] == "1.2.0"
        detail = get_incident_detail(conn, int(inc_id["id"]))
        assert detail is not None
        assert [e["record_index"] for e in detail["evidence"]] == [0, 1, 2, 3, 4]
        assert all(e["line_number"] is None for e in detail["evidence"])
        assert all(e["input_mode"] == "json_array" for e in detail["evidence"])

        mal_rows = conn.execute(
            "SELECT file_path, record_index, error_type FROM malformed_entries ORDER BY id"
        ).fetchall()
        assert any(r["file_path"] == "batch-01.json" and r["record_index"] == 5 for r in mal_rows)
        assert any(r["file_path"] == "bad-obj.json" and r["error_type"] == "schema_validation_error" for r in mal_rows)
        assert any(r["file_path"] == "broken.json" and r["error_type"] == "json_decode_error" for r in mal_rows)
        assert any(r["file_path"] == "stuck-partial.json" and r["error_type"] == "json_decode_error" for r in mal_rows)
    finally:
        conn.close()


def test_decoupled_api_feed_and_unavailable_source_health(tmp_path: Path) -> None:
    missing_dir = tmp_path / "missing_logs"
    unavail_src = SourceConfig(
        source_id="missing-dir",
        name="Missing Directory Source",
        connector_type="json_directory",
        input_mode="jsonl",
        path=missing_dir,
        file_glob="*.jsonl",
    )
    api_src = SourceConfig(
        source_id="approved-api",
        name="Synthetic Approved API Feed",
        connector_type="api_feed",
        input_mode="api_feed",
        feed_contract={"endpoint_url": "https://feed.example.invalid/events"},
    )
    base = datetime(2026, 12, 2, 2, 0, 0, tzinfo=timezone.utc)

    def mock_feed_fetch(src_cfg: SourceConfig, _cp: dict, now: float) -> SourcePollResult:
        recs = [
            RawRecord(
                source_id=src_cfg.source_id,
                input_mode="api_feed",
                file_path="api-stream-1",
                line_number=None,
                record_index=i,
                byte_offset=0,
                raw_text="",
                parsed_payload={
                    "event_id": f"api-{i}",
                    "timestamp": (base + timedelta(seconds=i * 2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source_ip": "203.0.113.44",
                    "source_location": "Remote Office",
                    "latitude": 12.9716,
                    "longitude": 77.5946,
                    "destination_service": "api-vault.example.invalid",
                    "action": "token_verify",
                    "outcome": "denied",
                },
            )
            for i in range(5)
        ]
        for r in recs:
            object.__setattr__(r, "raw_text", json.dumps(r.parsed_payload))
        return SourcePollResult(
            source_id=src_cfg.source_id,
            source_name=src_cfg.name,
            connector_type="api_feed",
            input_mode="api_feed",
            location_label="https://feed.example.invalid/events",
            status="healthy",
            status_detail="Fetched 5 events from mock contract",
            discovered_files=1,
            records=recs,
            last_successful_read=now,
        )

    cfg = _make_multi_config(tmp_path, sources=(unavail_src, api_src))
    col = LogCollector(
        cfg,
        connectors=[
            JsonDirectoryConnector(unavail_src),
            ApprovedApiFeedConnector(api_src, fetch_fn=mock_feed_fetch),
        ],
    )
    try:
        stats = col.poll_once()
        assert stats["new_valid_events"] == 5
        assert stats["new_incidents"] == 1
    finally:
        col.close()

    conn = get_connection(cfg.db_path, readonly=True)
    try:
        sh = {r["source_id"]: r for r in list_source_health(conn)}
        assert sh["missing-dir"]["status"] == "unavailable"
        assert sh["missing-dir"]["last_successful_read"] is None
        assert sh["approved-api"]["status"] == "healthy"
        assert sh["approved-api"]["processed_records"] == 5
        assert sh["approved-api"]["last_successful_read"] is not None

        # Verify explicit coordinates from API feed were saved
        coords = conn.execute("SELECT latitude, longitude FROM events LIMIT 1").fetchone()
        assert abs(coords["latitude"] - 12.9716) < 1e-4
        assert abs(coords["longitude"] - 77.5946) < 1e-4
    finally:
        conn.close()

    # Verify partial-source-unavailable banner and reverse-proxy base_path routing
    sub_cfg = AppConfig(
        **{
            **cfg.__dict__,
            "dashboard_base_path": "/security-dashboard",
        }
    )
    sub_client = TestClient(create_app(sub_cfg))
    redir = sub_client.get("/security-dashboard", follow_redirects=False)
    assert redir.status_code == 307
    assert redir.headers["location"] == "/security-dashboard/"
    assert sub_client.get("/security-dashboard/").status_code == 200
    sub_snap = sub_client.get("/security-dashboard/api/snapshot?time_range=All+time").json()
    assert sub_snap["empty_state"]["kind"] == "source_unavailable"
    assert "Partial Source Unavailable" in sub_snap["empty_state"]["title"]
    assert len(sub_snap["overview"]["map_points"]) == 1


def test_dashboard_api_filters_heatmap_rules_pagination_xss_and_states(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    src = SourceConfig(
        source_id="jsonl-main",
        name="Primary JSONL",
        connector_type="json_directory",
        input_mode="jsonl",
        path=log_dir,
        file_glob="*.jsonl",
    )
    cfg = _make_multi_config(
        tmp_path,
        sources=(src,),
        trusted_proxy_headers=True,
        incidents_per_page=5,
    )

    now = datetime.now(timezone.utc)
    # Create 12 distinct incidents across 2 files + Unknown-only file + XSS payload test
    with (log_dir / "portal-a.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for inc_i in range(7):
            for d in range(5):
                fh.write(
                    json.dumps(
                        {
                            "event_id": f"pa-{inc_i}-{d}",
                            "timestamp": (now - timedelta(seconds=120 - inc_i * 10 - d)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "source_ip": f"198.51.100.{10 + inc_i}",
                            "source_location": "Simulated: Coimbatore, IN",
                            "destination_service": "portal-a.example.invalid",
                            "action": "login",
                            "outcome": "denied",
                        }
                    )
                    + "\n"
                )

    with (log_dir / "unknown-only.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for inc_i in range(5):
            for d in range(5):
                fh.write(
                    json.dumps(
                        {
                            "event_id": f"unk-{inc_i}-{d}",
                            "timestamp": (now - timedelta(seconds=60 - inc_i * 5 - d)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "source_ip": f"203.0.113.{50 + inc_i}",
                            "source_location": None,
                            "destination_service": "<script>alert(1)</script>billing.example.invalid",
                            "action": "api_access",
                            "outcome": "denied",
                        }
                    )
                    + "\n"
                )

    col = LogCollector(cfg)
    try:
        s = col.poll_once()
        assert s["new_valid_events"] == 60
        assert s["new_incidents"] == 12
    finally:
        col.close()

    app = create_app(cfg)
    client = TestClient(app)

    # Security headers & offline assets
    idx = client.get("/")
    assert idx.status_code == 200
    assert "content-security-policy" in {k.lower() for k in idx.headers.keys()}
    assert idx.headers.get("x-content-type-options") == "nosniff"
    assert client.get("/static/plotly.min.js").status_code == 200
    assert client.get("/healthz").json()["status"] == "ok"

    # Trusted proxy header check
    snap_all = client.get(
        "/api/snapshot?time_range=Last+15+minutes&tz=Asia/Kolkata",
        headers={"X-Auth-Request-User": "sec.reviewer@example.invalid"},
    ).json()
    assert snap_all["auth_user"] == "sec.reviewer@example.invalid"
    assert snap_all["timezone"] == "Asia/Kolkata"
    assert "IST" in snap_all["overview"]["summary"]["last_update_formatted"]

    # Backend pagination check: 12 incidents -> 3 pages (5, 5, 2)
    assert snap_all["incidents"]["total_items"] == 12
    assert snap_all["incidents"]["total_pages"] == 3
    assert len(snap_all["incidents"]["items"]) == 5

    snap_p3 = client.get("/api/snapshot?time_range=Last+15+minutes&incident_page=3").json()
    assert len(snap_p3["incidents"]["items"]) == 2

    # Heatmap & ranked rules checks
    assert len(snap_all["overview"]["heatmap"]["files"]) == 2
    assert snap_all["overview"]["rules_ranked"][0]["rule_id"] == "repeated_access_denial"
    assert snap_all["overview"]["rules_ranked"][0]["rule_version"] == "1.2.0"
    assert snap_all["overview"]["rules_ranked"][0]["incident_count"] == 12

    # Filter by source_query + destination_query + selected_file agreement
    snap_unk = client.get(
        "/api/snapshot?time_range=Last+15+minutes&selected_file=unknown-only.jsonl&source_query=203.0.113.51&destination_query=billing.example.invalid"
    ).json()
    assert snap_unk["overview"]["summary"]["checked_events"] == 5
    assert snap_unk["overview"]["summary"]["suspicious_incidents"] == 1
    assert snap_unk["incidents"]["total_items"] == 1
    # Unknown-only records have NO supported coordinates -> map_points MUST be empty, location_table has Unknown!
    assert snap_unk["overview"]["map_points"] == []
    assert snap_unk["overview"]["location_table"][0]["source_location"] == UNKNOWN_LOCATION
    assert "<script>alert(1)</script>" in snap_unk["overview"]["location_table"][0]["destination"]

    # Zero-incident state vs Source Unavailable state
    cfg_zero = _make_multi_config(
        tmp_path / "zero",
        sources=(
            SourceConfig(
                source_id="zero-src",
                name="Zero Dir",
                connector_type="json_directory",
                input_mode="jsonl",
                path=tmp_path / "zero" / "logs",
            ),
        ),
    )
    DemoLogGenerator(cfg_zero, seed=11).run_100_event_demo(denial_count=4)
    cz = LogCollector(cfg_zero)
    cz.poll_once()
    cz.close()
    cz_snap = TestClient(create_app(cfg_zero)).get("/api/snapshot?time_range=Last+15+minutes").json()
    assert cz_snap["overview"]["summary"]["checked_events"] == 100
    assert cz_snap["overview"]["summary"]["suspicious_incidents"] == 0
    assert cz_snap["empty_state"]["kind"] == "zero_incidents"

    # Unavailable source state
    cfg_unav = _make_multi_config(
        tmp_path / "unav",
        sources=(
            SourceConfig(
                source_id="unav-src",
                name="Missing Folder",
                connector_type="json_directory",
                input_mode="jsonl",
                path=tmp_path / "unav" / "does_not_exist",
            ),
        ),
    )
    cu = LogCollector(cfg_unav)
    cu.poll_once()
    cu.close()
    unav_client = TestClient(create_app(cfg_unav))
    cu_snap = unav_client.get("/api/snapshot?time_range=Last+15+minutes").json()
    assert cu_snap["empty_state"]["kind"] == "source_unavailable"
    assert cu_snap["allow_browser_import"] is False
    assert unav_client.post("/api/import", json={"files": [{"name": "a.jsonl", "content": "{}"}]}).status_code == 403
    assert unav_client.post("/api/demo/reset", json={}).status_code == 403


def test_vercel_serverless_entrypoint_import_reset_and_gzip(tmp_path: Path, monkeypatch) -> None:
    import importlib

    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("LLM_VERCEL_TMP_DIR", str(tmp_path / "vercel_tmp"))
    monkeypatch.delenv("LLM_DB_PATH", raising=False)
    monkeypatch.delenv("LLM_LOG_DIR", raising=False)

    import app as vercel_entry

    importlib.reload(vercel_entry)
    client = TestClient(vercel_entry.app)

    assert client.get("/").status_code == 200
    snap = client.get("/api/snapshot?time_range=Last+15+minutes").json()
    assert snap["deployment_mode"] == "serverless"
    assert snap["allow_browser_import"] is True
    assert snap["feed_status"]["label"] == "Cloud Server Active"
    assert snap["overview"]["summary"]["checked_events"] == 100
    assert snap["overview"]["summary"]["suspicious_incidents"] == 1

    # GZip compression keeps plotly.min.js well below Vercel's 4.5MB response cap
    js_res = client.get("/static/plotly.min.js", headers={"Accept-Encoding": "gzip"})
    assert js_res.status_code == 200
    assert js_res.headers.get("content-encoding") == "gzip"

    # SSE stream returns cleanly in serverless mode instead of timing out
    sse_res = client.get("/api/stream")
    assert sse_res.status_code == 200
    assert "event: update" in sse_res.text

    # Import completed JSON array + JSONL with path traversal sanitization
    now = datetime.now(timezone.utc)
    arr_payload = [
        {
            "event_id": f"imp-arr-{i}",
            "timestamp": (now - timedelta(seconds=10 - i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_ip": "203.0.113.77",
            "source_location": "Simulated: Chennai, IN",
            "destination_service": "partner-api.example.invalid",
            "action": "login",
            "outcome": "denied",
        }
        for i in range(5)
    ] + [{"bad": "record"}]
    jsonl_payload = json.dumps(
        {
            "event_id": "imp-jsonl-1",
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_ip": "192.0.2.99",
            "destination_service": "edge.example.invalid",
            "action": "api_access",
            "outcome": "allowed",
        }
    )

    imp_res = client.post(
        "/api/import",
        json={
            "files": [
                {"name": "../../batch-import.json", "content": json.dumps(arr_payload), "mode": "auto"},
                {"name": "extra-stream.jsonl", "content": jsonl_payload, "mode": "auto"},
            ],
            "replace": False,
            "params": {"time_range": "Last 15 minutes"},
        },
    )
    assert imp_res.status_code == 200
    imp_data = imp_res.json()
    assert imp_data["ok"] is True
    assert imp_data["stats"]["new_valid_events"] == 6
    assert imp_data["stats"]["new_incidents"] == 1
    assert imp_data["stats"]["new_malformed"] == 1
    assert "batch-import.json" in imp_data["snapshot"]["all_source_files"]
    assert "extra-stream.jsonl" in imp_data["snapshot"]["all_source_files"]
    assert imp_data["snapshot"]["overview"]["summary"]["checked_events"] == 106
    assert imp_data["snapshot"]["overview"]["summary"]["suspicious_incidents"] == 2

    # Reset back to clean 100-event synthetic demo
    rst = client.post("/api/demo/reset", json={"params": {"time_range": "Last 15 minutes"}})
    assert rst.status_code == 200
    rst_snap = rst.json()["snapshot"]
    assert rst_snap["overview"]["summary"]["checked_events"] == 100
    assert rst_snap["overview"]["summary"]["suspicious_incidents"] == 1

    # Verify Page 1 (/demo), demo.js, /api/demo/100, and /api/demo/tick (live run + burst)
    demo_page_res = client.get("/demo")
    assert demo_page_res.status_code == 200
    assert "Run 100-event demo" in demo_page_res.text
    assert client.get("/static/demo.js").status_code == 200

    d100 = client.post("/api/demo/100", json={"params": {"time_range": "Last 15 minutes"}})
    assert d100.status_code == 200
    assert d100.json()["snapshot"]["overview"]["summary"]["checked_events"] == 200
    assert d100.json()["snapshot"]["overview"]["summary"]["suspicious_incidents"] == 2

    t_ord = client.post(
        "/api/demo/tick",
        json={"tick": 1, "ordinary_count": 3, "burst": False, "params": {"time_range": "Last 15 minutes"}},
    )
    assert t_ord.status_code == 200
    assert t_ord.json()["emitted"] == 3
    assert t_ord.json()["snapshot"]["overview"]["summary"]["checked_events"] == 203

    t_burst = client.post(
        "/api/demo/tick",
        json={"tick": 16, "ordinary_count": 2, "burst": True, "burst_idx": 0, "params": {"time_range": "Last 15 minutes"}},
    )
    assert t_burst.status_code == 200
    assert t_burst.json()["emitted"] == 5
    assert t_burst.json()["snapshot"]["overview"]["summary"]["checked_events"] == 208
    assert t_burst.json()["snapshot"]["overview"]["summary"]["suspicious_incidents"] == 3
