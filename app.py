"""ASGI entrypoint for Vercel Python runtime and ASGI servers (uvicorn app:app)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from live_log_monitor.collector import LogCollector
from live_log_monitor.config import AppConfig, SourceConfig, load_config
from live_log_monitor.dashboard import create_app
from live_log_monitor.db import get_connection, init_db
from live_log_monitor.demo_source import DemoLogGenerator


def _build_runtime_config() -> AppConfig:
    cfg = load_config()
    if os.environ.get("VERCEL"):
        tmp_root = (
            Path(os.environ.get("LLM_VERCEL_TMP_DIR", tempfile.gettempdir()))
            / "live_log_monitor"
        )
        log_dir = Path(os.environ.get("LLM_LOG_DIR", str(tmp_root / "logs")))
        db_path = Path(os.environ.get("LLM_DB_PATH", str(tmp_root / "monitor.db")))
        cfg = AppConfig(
            app_name=cfg.app_name,
            log_dir=log_dir,
            db_path=db_path,
            file_glob=cfg.file_glob,
            timezone_display=cfg.timezone_display,
            poll_interval_seconds=cfg.poll_interval_seconds,
            read_chunk_bytes=cfg.read_chunk_bytes,
            header_fingerprint_bytes=cfg.header_fingerprint_bytes,
            dashboard_host=cfg.dashboard_host,
            dashboard_port=cfg.dashboard_port,
            refresh_interval_seconds=cfg.refresh_interval_seconds,
            files_per_page=cfg.files_per_page,
            demo_host=cfg.demo_host,
            demo_port=cfg.demo_port,
            dashboard_url=cfg.dashboard_url,
            dashboard_window_name=cfg.dashboard_window_name,
            live_events_per_second=cfg.live_events_per_second,
            field_mapping=cfg.field_mapping,
            rules=cfg.rules,
            sources=(
                SourceConfig(
                    source_id="vercel-jsonl",
                    name="Cloud JSONL Log Directory",
                    connector_type="json_directory",
                    input_mode="jsonl",
                    path=log_dir,
                    file_glob="*.jsonl",
                    enabled=True,
                ),
                SourceConfig(
                    source_id="vercel-json-arrays",
                    name="Cloud Completed JSON Arrays",
                    connector_type="json_directory",
                    input_mode="json_array",
                    path=log_dir,
                    file_glob="*.json",
                    partial_grace_seconds=0.5,
                    enabled=True,
                ),
            ),
            incidents_per_page=cfg.incidents_per_page,
            freshness_live_seconds=cfg.freshness_live_seconds,
            freshness_delayed_seconds=cfg.freshness_delayed_seconds,
            dashboard_base_path=cfg.dashboard_base_path,
            trusted_proxy_headers=cfg.trusted_proxy_headers,
            allow_browser_import=True,
        )
        _ensure_ephemeral_preview_seeded(cfg)
    return cfg


def _ensure_ephemeral_preview_seeded(cfg: AppConfig) -> None:
    """Seed /tmp ephemeral synthetic fixture once per serverless container cold start."""
    init_db(cfg.db_path)
    conn = get_connection(cfg.db_path, readonly=True)
    try:
        ev_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
    finally:
        conn.close()
    if ev_count > 0:
        return

    gen = DemoLogGenerator(cfg, seed=20261202)
    gen.run_100_event_demo(denial_count=5)
    col = LogCollector(cfg)
    try:
        col.poll_once()
    finally:
        col.close()


app = create_app(_build_runtime_config())
