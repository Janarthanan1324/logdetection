"""Production-ready ASGI Security Dashboard (Starlette + Uvicorn + SSE + Offline Plotly)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import plotly
import uvicorn
from starlette.applications import Starlette
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from live_log_monitor.collector import LogCollector
from live_log_monitor.config import AppConfig, load_config, validate_timezone_name
from live_log_monitor.db import (
    DashboardFilter,
    epoch_to_iso,
    format_timestamp,
    get_activity_timeline,
    get_collector_health,
    get_connection,
    get_data_version,
    get_file_time_heatmap,
    get_filter_options,
    get_filtered_summary,
    get_incident_detail,
    get_location_breakdown,
    get_map_points,
    get_rules_ranked,
    init_db,
    list_incidents_paginated,
    list_known_files_paginated,
    list_malformed_entries_paginated,
    list_source_health,
    utc_now_epoch,
)
from live_log_monitor.demo_source import DemoLogGenerator
from live_log_monitor.locations import (
    OFFLINE_REGION_OUTLINE_LAT,
    OFFLINE_REGION_OUTLINE_LON,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
PLOTLY_JS_PATH = Path(plotly.__file__).resolve().parent / "package_data" / "plotly.min.js"

TIME_PRESETS = (
    "Last 5 minutes",
    "Last 15 minutes",
    "Last hour",
    "Last 24 hours",
    "All time",
    "Custom range",
)


def _security_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'self'"
        ),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }


def _parse_custom_dt(raw_val: str | None, tz_name: str) -> float | None:
    if not raw_val:
        return None
    text = raw_val.strip()
    if not text:
        return None
    try:
        tz = ZoneInfo(tz_name) if tz_name.upper() != "UTC" else timezone.utc
    except ZoneInfoNotFoundError:
        tz = timezone.utc
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=tz)
            return dt.astimezone(timezone.utc).timestamp()
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
        return dt.astimezone(timezone.utc).timestamp()
    except ValueError:
        return None


def _resolve_time_bounds(
    preset: str,
    custom_start: str | None,
    custom_end: str | None,
    tz_name: str,
) -> tuple[float | None, float | None, int]:
    now_epoch = utc_now_epoch()
    if preset == "Last 5 minutes":
        return now_epoch - 300.0, now_epoch + 5.0, 5
    if preset == "Last 15 minutes":
        return now_epoch - 900.0, now_epoch + 5.0, 15
    if preset == "Last hour":
        return now_epoch - 3600.0, now_epoch + 5.0, 60
    if preset == "Last 24 hours":
        return now_epoch - 86400.0, now_epoch + 5.0, 900
    if preset == "All time":
        return None, None, 60

    start_ep = _parse_custom_dt(custom_start, tz_name) or (now_epoch - 3600.0)
    end_ep = _parse_custom_dt(custom_end, tz_name) or (now_epoch + 5.0)
    if end_ep < start_ep:
        end_ep = start_ep + 60.0
    span = max(60.0, end_ep - start_ep)
    bucket = max(5, int(span // 40))
    return start_ep, end_ep, bucket


def _is_serverless() -> bool:
    return bool(os.environ.get("VERCEL"))


def _compute_feed_status(
    health: dict[str, Any],
    sources: list[dict[str, Any]],
    config: AppConfig,
) -> dict[str, Any]:
    now = utc_now_epoch()
    raw_status = str(health.get("status", "idle")).lower()
    hb = health.get("last_heartbeat")
    hb_age = (now - float(hb)) if hb is not None else None
    backlog = int(health.get("backlog_bytes", 0) or 0)
    pending = int(health.get("pending_records", 0) or 0)

    unavailable_sources = [
        s["source_name"]
        for s in sources
        if str(s.get("status", "")).lower() in ("unavailable", "error")
    ]
    reading_sources = [
        s["source_name"]
        for s in sources
        if str(s.get("status", "")).lower() == "reading"
    ]

    if _is_serverless():
        return {
            "state": "live",
            "label": "Cloud Server Active",
            "detail": "Serverless engine ready · Supports .jsonl & .json log imports",
            "heartbeat_age_seconds": round(hb_age, 2) if hb_age is not None else None,
            "unavailable_sources": unavailable_sources,
            "reading_sources": reading_sources,
            "pending_records": pending,
            "backlog_bytes": backlog,
        }

    if raw_status == "stopped" or hb is None or (hb_age is not None and hb_age > config.freshness_delayed_seconds):
        feed_state = "disconnected"
        feed_label = "Disconnected"
        feed_detail = (
            "Collector stopped cleanly"
            if raw_status == "stopped"
            else (
                "Collector has not reported a heartbeat yet"
                if hb is None
                else f"Collector heartbeat stale ({hb_age:.1f}s ago)"
            )
        )
    elif (
        (hb_age is not None and hb_age > config.freshness_live_seconds)
        or backlog > 0
        or pending > 0
        or reading_sources
    ):
        feed_state = "delayed"
        feed_label = "Delayed"
        feed_detail = (
            f"Processing pending backlog ({pending} record(s), {backlog} B)"
            if (backlog > 0 or pending > 0)
            else f"Collector heartbeat age {hb_age:.1f}s"
        )
    else:
        feed_state = "live"
        feed_label = "Live"
        feed_detail = f"Collector active (heartbeat {hb_age:.1f}s ago)" if hb_age is not None else "Collector active"

    return {
        "state": feed_state,
        "label": feed_label,
        "detail": feed_detail,
        "heartbeat_age_seconds": round(hb_age, 2) if hb_age is not None else None,
        "unavailable_sources": unavailable_sources,
        "reading_sources": reading_sources,
        "pending_records": pending,
        "backlog_bytes": backlog,
    }


def _compute_empty_state(
    summary: dict[str, Any],
    feed_status: dict[str, Any],
    sources: list[dict[str, Any]],
) -> dict[str, Any]:
    checked = int(summary["checked_events"])
    incidents = int(summary["suspicious_incidents"])
    unavail = feed_status["unavailable_sources"]
    pending = int(feed_status["pending_records"])
    backlog = int(feed_status["backlog_bytes"])

    if unavail and incidents == 0:
        return {
            "kind": "source_unavailable",
            "title": "Source Unavailable",
            "message": (
                f"Configured source(s) unavailable: {', '.join(unavail)}. "
                "Cannot confirm zero new incidents until source connectivity is restored."
            ),
        }
    if unavail and incidents > 0:
        return {
            "kind": "source_unavailable",
            "title": "Partial Source Unavailable",
            "message": (
                f"Configured source(s) unavailable: {', '.join(unavail)}. "
                "Showing incidents from healthy sources; unavailable sources may have unreported activity."
            ),
        }
    if (pending > 0 or backlog > 0 or feed_status["reading_sources"]) and incidents == 0:
        return {
            "kind": "still_processing",
            "title": "Still Processing",
            "message": (
                f"Collector is actively processing {pending} pending record(s) "
                f"({backlog:,} bytes remaining in backlog)."
            ),
        }
    if incidents == 0 and checked > 0:
        return {
            "kind": "zero_incidents",
            "title": "Zero Incidents Detected",
            "message": (
                f"{checked:,} valid log events checked in the active scope; "
                "zero entries crossed configured rule thresholds."
            ),
        }
    if incidents == 0 and checked == 0:
        if not sources:
            return {
                "kind": "source_unavailable",
                "title": "No Active Sources Configured",
                "message": "No enabled input sources found in configuration.",
            }
        return {
            "kind": "no_matching_events",
            "title": "No Matching Events in Scope",
            "message": (
                "Sources are healthy with zero backlog, and zero events match the selected file, "
                "time range, and filter criteria."
            ),
        }
    return {"kind": "ok", "title": "", "message": ""}


def _parse_int_param(val: str | None, default: int, minimum: int = 1) -> int:
    try:
        parsed = int(val) if val is not None else default
        return max(minimum, parsed)
    except ValueError:
        return default


def _parse_csv_param(val: str | None) -> tuple[str, ...]:
    if not val:
        return ()
    return tuple(item.strip() for item in val.split(",") if item.strip())


def build_snapshot_payload(
    config: AppConfig,
    params: dict[str, str],
    auth_user: str | None = None,
) -> dict[str, Any]:
    """Execute all filtered backend SQLite queries and assemble a cohesive snapshot."""
    tz_name = validate_timezone_name(params.get("tz") or config.timezone_display)
    preset = params.get("time_range") or "Last 15 minutes"
    if preset not in TIME_PRESETS:
        preset = "Last 15 minutes"

    t_start, t_end, bucket_sec = _resolve_time_bounds(
        preset,
        params.get("custom_start"),
        params.get("custom_end"),
        tz_name,
    )

    active_filter = DashboardFilter(
        time_start=t_start,
        time_end=t_end,
        selected_file=params.get("selected_file") or None,
        location_query=params.get("location_query", ""),
        unknown_location_only=(params.get("unknown_only") == "1"),
        source_query=params.get("source_query", ""),
        destination_query=params.get("destination_query", ""),
        severities=_parse_csv_param(params.get("severities")),
        rule_ids=_parse_csv_param(params.get("rules")),
    )

    file_search = params.get("file_search", "")
    file_sort = params.get("file_sort", "most_incidents")
    file_page = _parse_int_param(params.get("file_page"), 1)
    inc_search = params.get("incident_search", "")
    inc_page = _parse_int_param(params.get("incident_page"), 1)
    mal_page = _parse_int_param(params.get("malformed_page"), 1)
    ev_page = _parse_int_param(params.get("evidence_page"), 1)
    sel_inc_raw = params.get("selected_incident_id")
    selected_incident_id = int(sel_inc_raw) if sel_inc_raw and sel_inc_raw.isdigit() else None

    conn = get_connection(config.db_path, readonly=True)
    try:
        health = get_collector_health(conn)
        sources = list_source_health(conn)
        filter_opts = get_filter_options(conn)
        sidebar = list_known_files_paginated(
            conn,
            active_filter,
            file_search=file_search,
            sort_by=file_sort,
            page=file_page,
            page_size=config.files_per_page,
        )
        summary = get_filtered_summary(conn, active_filter)
        timeline = get_activity_timeline(
            conn, active_filter, bucket_seconds=bucket_sec, tz_name=tz_name
        )
        heatmap = get_file_time_heatmap(
            conn, active_filter, bucket_seconds=bucket_sec, max_files=15, tz_name=tz_name
        )
        rules_ranked = get_rules_ranked(conn, active_filter)
        map_points = get_map_points(conn, active_filter)
        location_table = get_location_breakdown(conn, active_filter)
        incidents_page = list_incidents_paginated(
            conn,
            active_filter,
            search_text=inc_search,
            page=inc_page,
            page_size=config.incidents_per_page,
        )
        malformed_page = list_malformed_entries_paginated(
            conn,
            selected_file=active_filter.selected_file,
            page=mal_page,
            page_size=20,
        )
        open_incident = (
            get_incident_detail(
                conn,
                selected_incident_id,
                evidence_page=ev_page,
                evidence_page_size=50,
            )
            if selected_incident_id is not None
            else None
        )
        data_ver = get_data_version(conn)
        all_source_files = [
            str(r[0])
            for r in conn.execute(
                "SELECT DISTINCT file_path FROM file_offsets ORDER BY file_path ASC"
            ).fetchall()
        ]
    finally:
        conn.close()

    # Format timestamps in active display timezone
    for row in sidebar["items"]:
        row["last_activity_formatted"] = (
            format_timestamp(row["last_activity_ts"], tz_name)
            if row["last_activity_ts"] > 0
            else "No activity"
        )

    for inc in incidents_page["items"]:
        inc["first_seen_formatted"] = format_timestamp(inc["first_seen"], tz_name)
        inc["last_seen_formatted"] = format_timestamp(inc["last_seen"], tz_name)
        inc["detected_at_formatted"] = format_timestamp(inc["detected_at"], tz_name)

    if open_incident is not None:
        open_incident["first_seen_formatted"] = format_timestamp(open_incident["first_seen"], tz_name)
        open_incident["last_seen_formatted"] = format_timestamp(open_incident["last_seen"], tz_name)
        open_incident["detected_at_formatted"] = format_timestamp(open_incident["detected_at"], tz_name)
        for ev in open_incident["evidence"]:
            ev["event_ts_formatted"] = format_timestamp(ev["event_ts"], tz_name)

    for mal in malformed_page["items"]:
        mal["detected_at_formatted"] = format_timestamp(mal["detected_at"], tz_name)

    for src in sources:
        src["last_successful_read_formatted"] = format_timestamp(
            src.get("last_successful_read"), tz_name
        )
        src["last_event_at_formatted"] = format_timestamp(
            src.get("last_event_at"), tz_name
        )

    feed_status = _compute_feed_status(health, sources, config)
    empty_state = _compute_empty_state(summary, feed_status, sources)

    configured_rules = [
        {"rule_id": r.rule_id, "rule_name": r.name, "version": r.version, "severity": r.severity}
        for r in config.rules
    ]
    seen_rids = {r["rule_id"] for r in configured_rules}
    for rid, rname in filter_opts["rules"]:
        if rid not in seen_rids:
            configured_rules.append({"rule_id": rid, "rule_name": rname, "version": "1.0.0", "severity": "High"})

    severities = sorted({"Critical", "High", "Medium", "Low", *filter_opts["severities"]})

    return {
        "app_name": config.app_name,
        "deployment_mode": "serverless" if _is_serverless() else "persistent",
        "allow_browser_import": bool(config.allow_browser_import),
        "all_source_files": all_source_files,
        "timezone": tz_name,
        "available_timezones": sorted({"UTC", config.timezone_display, "Asia/Kolkata", "America/New_York", "Europe/London"}),
        "base_path": config.dashboard_base_path,
        "auth_user": auth_user,
        "data_version": data_ver[0],
        "server_time_formatted": format_timestamp(utc_now_epoch(), tz_name),
        "feed_status": feed_status,
        "empty_state": empty_state,
        "scope": {
            "selected_file": active_filter.selected_file,
            "time_preset": preset,
            "bucket_seconds": bucket_sec,
        },
        "filter_options": {
            "rules": configured_rules,
            "severities": severities,
            "destinations": filter_opts["destinations"],
            "sources": filter_opts["sources"],
        },
        "sidebar": sidebar,
        "overview": {
            "summary": {
                **summary,
                "last_update_formatted": format_timestamp(summary["last_update_ts"], tz_name),
            },
            "timeline": timeline,
            "heatmap": heatmap,
            "rules_ranked": rules_ranked,
            "map_points": map_points,
            "offline_region_outline": {
                "lon": list(OFFLINE_REGION_OUTLINE_LON),
                "lat": list(OFFLINE_REGION_OUTLINE_LAT),
            },
            "location_table": location_table,
        },
        "incidents": {
            **incidents_page,
            "open_incident": open_incident,
        },
        "health": {
            "collector": {
                **health,
                "last_heartbeat_formatted": format_timestamp(health.get("last_heartbeat"), tz_name),
                "last_event_at_formatted": format_timestamp(health.get("last_event_at"), tz_name),
            },
            "sources": sources,
            "malformed": malformed_page,
        },
    }


def _extract_proxy_user(request: Request, config: AppConfig) -> str | None:
    if not config.trusted_proxy_headers:
        return None
    for hdr in ("x-forwarded-user", "x-auth-request-user", "remote-user"):
        val = request.headers.get(hdr)
        if val and val.strip():
            return val.strip()
    return None


def _sanitize_import_filename(raw_name: str, mode: str, content: str) -> tuple[str, str]:
    base = Path(raw_name or "imported-log").name
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base).strip("._") or "imported-log"
    stem = Path(cleaned).stem or "imported-log"

    chosen_mode = str(mode or "auto").strip().lower()
    if chosen_mode not in ("auto", "jsonl", "json_array"):
        chosen_mode = "auto"

    if chosen_mode == "auto":
        if cleaned.lower().endswith(".json") and not cleaned.lower().endswith(".jsonl"):
            chosen_mode = "json_array"
        elif content.lstrip().startswith("["):
            chosen_mode = "json_array"
        else:
            chosen_mode = "jsonl"

    ext = ".json" if chosen_mode == "json_array" else ".jsonl"
    return f"{stem}{ext}", chosen_mode


def _resolve_target_dir_for_mode(config: AppConfig, input_mode: str) -> Path:
    for src in config.effective_sources():
        if src.enabled and src.connector_type == "json_directory" and src.input_mode == input_mode and src.path:
            return src.path
    return config.log_dir


def _clear_workspace_logs_and_db(config: AppConfig) -> None:
    for src in config.effective_sources():
        if src.connector_type == "json_directory" and src.path and src.path.exists():
            for pat in ("*.jsonl", "*.json"):
                for p in src.path.rglob(pat):
                    if p.is_file():
                        try:
                            p.unlink()
                        except OSError:
                            pass
    if config.log_dir.exists():
        for pat in ("*.jsonl", "*.json"):
            for p in config.log_dir.rglob(pat):
                if p.is_file():
                    try:
                        p.unlink()
                    except OSError:
                        pass

    init_db(config.db_path)
    conn = get_connection(config.db_path, readonly=False)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for tbl in (
            "incident_evidence",
            "incidents",
            "events",
            "malformed_entries",
            "file_offsets",
            "source_health",
        ):
            conn.execute(f"DELETE FROM {tbl}")
        now = utc_now_epoch()
        conn.execute(
            """
            UPDATE collector_health
            SET total_valid_events = 0,
                total_incidents = 0,
                total_malformed_entries = 0,
                total_duplicate_events = 0,
                pending_records = 0,
                backlog_bytes = 0,
                watched_files_count = 0,
                last_event_at = NULL,
                last_event_at_iso = NULL,
                data_version = data_version + 1,
                last_heartbeat = ?,
                last_heartbeat_iso = ?
            WHERE id = 1
            """,
            (now, epoch_to_iso(now)),
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def _ingest_browser_import(
    config: AppConfig,
    files: list[dict[str, Any]],
    replace: bool,
) -> dict[str, Any]:
    if replace:
        _clear_workspace_logs_and_db(config)

    conn_chk = get_connection(config.db_path, readonly=True)
    try:
        before_ver = get_data_version(conn_chk)
    finally:
        conn_chk.close()

    imported_meta: list[dict[str, str]] = []
    written_names: list[str] = []
    for item in files:
        raw_name = str(item.get("name") or "imported-log.jsonl")
        raw_content = str(item.get("content") or "")
        raw_mode = str(item.get("mode") or "auto")
        safe_name, resolved_mode = _sanitize_import_filename(raw_name, raw_mode, raw_content)

        target_dir = _resolve_target_dir_for_mode(config, resolved_mode)
        target_dir.mkdir(parents=True, exist_ok=True)
        target_path = target_dir / safe_name

        payload_text = raw_content
        if resolved_mode == "jsonl" and payload_text.strip() and not payload_text.endswith("\n"):
            payload_text += "\n"

        target_path.write_text(payload_text, encoding="utf-8", newline="\n")
        written_names.append(safe_name)
        imported_meta.append({"file_path": safe_name, "input_mode": resolved_mode})

    stats = _sync_or_poll(config, before_ver)

    c_range = get_connection(config.db_path, readonly=True)
    try:
        ph = ", ".join("?" for _ in written_names)
        ts_row = c_range.execute(
            f"SELECT MIN(event_ts) AS min_ts, MAX(event_ts) AS max_ts, COUNT(*) AS cnt FROM events WHERE file_path IN ({ph})",
            tuple(written_names),
        ).fetchone()
    finally:
        c_range.close()

    return {
        "imported_files": imported_meta,
        "stats": stats,
        "imported_events_in_db": int(ts_row["cnt"] or 0) if ts_row else 0,
        "imported_min_ts": ts_row["min_ts"] if ts_row else None,
        "imported_max_ts": ts_row["max_ts"] if ts_row else None,
    }


def _sync_or_poll(config: AppConfig, before_ver: tuple[Any, ...]) -> dict[str, Any]:
    """Wait briefly for active background collector, else run one in-process poll."""
    conn_chk = get_connection(config.db_path, readonly=True)
    try:
        health_before = get_collector_health(conn_chk)
    finally:
        conn_chk.close()

    hb = health_before.get("last_heartbeat")
    external_collector_active = (
        not _is_serverless()
        and str(health_before.get("status", "")).lower() == "running"
        and hb is not None
        and (utc_now_epoch() - float(hb)) <= 2.5
    )

    if external_collector_active:
        deadline = time.time() + 0.8
        while time.time() < deadline:
            c_poll = get_connection(config.db_path, readonly=True)
            try:
                cur_ver = get_data_version(c_poll)
            finally:
                c_poll.close()
            if cur_ver[0] != before_ver[0] and cur_ver[6] == 0:
                break
            time.sleep(0.025)
        c_after = get_connection(config.db_path, readonly=True)
        try:
            after_ver = get_data_version(c_after)
        finally:
            c_after.close()
        return {
            "new_valid_events": max(0, int(after_ver[1]) - int(before_ver[1])),
            "new_incidents": max(0, int(after_ver[2]) - int(before_ver[2])),
            "new_malformed": max(0, int(after_ver[3]) - int(before_ver[3])),
            "new_duplicates": max(0, int(after_ver[4]) - int(before_ver[4])),
        }

    col = LogCollector(config)
    try:
        return col.poll_once()
    finally:
        col.close()


def _reset_demo_workspace(config: AppConfig) -> dict[str, Any]:
    _clear_workspace_logs_and_db(config)
    c_before = get_connection(config.db_path, readonly=True)
    try:
        before_ver = get_data_version(c_before)
    finally:
        c_before.close()
    gen = DemoLogGenerator(config, seed=20261202)
    gen_res = gen.run_100_event_demo(denial_count=5)
    _sync_or_poll(config, before_ver)
    return gen_res


def _run_demo_100_batch(config: AppConfig) -> dict[str, Any]:
    c_before = get_connection(config.db_path, readonly=True)
    try:
        before_ver = get_data_version(c_before)
    finally:
        c_before.close()

    pre_sizes: dict[str, int] = {}
    if config.log_dir.exists():
        for p in config.log_dir.glob("*.jsonl"):
            pre_sizes[p.name] = p.stat().st_size

    gen = DemoLogGenerator(config)
    gen_res = gen.run_100_event_demo(denial_count=5)
    _sync_or_poll(config, before_ver)

    files_delta: list[dict[str, str]] = []
    for fname in gen_res["files"]:
        fp = config.log_dir / fname
        if fp.exists():
            start_pos = pre_sizes.get(fname, 0)
            with fp.open("r", encoding="utf-8") as fh:
                fh.seek(start_pos)
                delta = fh.read()
            if delta:
                files_delta.append({"name": fname, "content": delta, "mode": "jsonl"})

    return {"result": gen_res, "files": files_delta}


def _run_demo_live_tick(
    config: AppConfig,
    *,
    tick: int = 0,
    ordinary_count: int = 2,
    burst: bool = False,
    burst_idx: int = 0,
) -> dict[str, Any]:
    c_before = get_connection(config.db_path, readonly=True)
    try:
        before_ver = get_data_version(c_before)
    finally:
        c_before.close()

    gen = DemoLogGenerator(config)
    grouped, msg = gen.emit_live_batch(
        tick=tick,
        ordinary_count=ordinary_count,
        burst=burst,
        burst_idx=burst_idx,
    )
    _sync_or_poll(config, before_ver)

    files_delta = [
        {
            "name": fname,
            "content": "".join(json.dumps(ev, separators=(",", ":")) + "\n" for ev in evs),
            "mode": "jsonl",
        }
        for fname, evs in grouped.items()
        if evs
    ]
    return {
        "emitted": sum(len(v) for v in grouped.values()),
        "files": files_delta,
        "message": msg,
    }


def create_app(config: AppConfig | None = None) -> Starlette:
    """Create the read-only Starlette ASGI security dashboard application."""
    cfg = config or load_config()
    init_db(cfg.db_path)

    async def index(_request: Request) -> Response:
        resp = FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")
        for k, v in _security_headers().items():
            resp.headers[k] = v
        return resp

    async def demo_page(_request: Request) -> Response:
        resp = FileResponse(STATIC_DIR / "demo.html", media_type="text/html; charset=utf-8")
        for k, v in _security_headers().items():
            resp.headers[k] = v
        return resp

    async def static_asset(request: Request) -> Response:
        name = str(request.path_params["asset"])
        if name == "plotly.min.js":
            if not PLOTLY_JS_PATH.exists():
                return JSONResponse({"error": "Offline Plotly bundle not found"}, status_code=404)
            resp = FileResponse(PLOTLY_JS_PATH, media_type="application/javascript; charset=utf-8")
            resp.headers["Cache-Control"] = "public, max-age=86400"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            return resp
        if name in ("app.css", "app.js", "demo.js"):
            target = STATIC_DIR / name
            media = "text/css; charset=utf-8" if name.endswith(".css") else "application/javascript; charset=utf-8"
            resp = FileResponse(target, media_type=media)
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["X-Content-Type-Options"] = "nosniff"
            return resp
        return JSONResponse({"error": "Asset not found"}, status_code=404)

    async def healthz(_request: Request) -> JSONResponse:
        conn = get_connection(cfg.db_path, readonly=True)
        try:
            health = get_collector_health(conn)
            sources = list_source_health(conn)
        finally:
            conn.close()
        feed = _compute_feed_status(health, sources, cfg)
        return JSONResponse(
            {
                "status": "ok",
                "feed_state": feed["state"],
                "collector_status": health.get("status"),
                "total_valid_events": health.get("total_valid_events", 0),
                "total_incidents": health.get("total_incidents", 0),
            },
            headers=_security_headers(),
        )

    async def api_snapshot(request: Request) -> JSONResponse:
        auth_user = _extract_proxy_user(request, cfg)
        payload = await asyncio.to_thread(
            build_snapshot_payload, cfg, dict(request.query_params), auth_user
        )
        return JSONResponse(payload, headers=_security_headers())

    async def api_incident_detail(request: Request) -> JSONResponse:
        inc_id = int(request.path_params["incident_id"])
        tz_name = validate_timezone_name(request.query_params.get("tz") or cfg.timezone_display)
        ev_page = _parse_int_param(request.query_params.get("evidence_page"), 1)

        def _fetch() -> dict[str, Any] | None:
            conn = get_connection(cfg.db_path, readonly=True)
            try:
                d = get_incident_detail(conn, inc_id, evidence_page=ev_page, evidence_page_size=50)
            finally:
                conn.close()
            if d is None:
                return None
            d["first_seen_formatted"] = format_timestamp(d["first_seen"], tz_name)
            d["last_seen_formatted"] = format_timestamp(d["last_seen"], tz_name)
            d["detected_at_formatted"] = format_timestamp(d["detected_at"], tz_name)
            for ev in d["evidence"]:
                ev["event_ts_formatted"] = format_timestamp(ev["event_ts"], tz_name)
            return d

        detail = await asyncio.to_thread(_fetch)
        if detail is None:
            return JSONResponse({"error": "Incident not found"}, status_code=404, headers=_security_headers())
        return JSONResponse(detail, headers=_security_headers())

    async def api_stream(request: Request) -> StreamingResponse:
        """Push Server-Sent Events immediately whenever collector commits new state."""

        def _read_ver() -> tuple[Any, ...]:
            conn = get_connection(cfg.db_path, readonly=True)
            try:
                return get_data_version(conn)
            finally:
                conn.close()

        async def event_gen():
            if _is_serverless():
                cur_ver = await asyncio.to_thread(_read_ver)
                msg = json.dumps({"data_version": cur_ver[0], "events": cur_ver[1], "incidents": cur_ver[2]})
                yield f"retry: 15000\nevent: update\ndata: {msg}\n\n"
                return
            last_ver: tuple[Any, ...] | None = None
            last_ping = 0.0
            while True:
                if await request.is_disconnected():
                    break
                cur_ver = await asyncio.to_thread(_read_ver)
                now = asyncio.get_running_loop().time()
                if last_ver is None or cur_ver[:7] != last_ver[:7] or cur_ver[7] != last_ver[7]:
                    last_ver = cur_ver
                    last_ping = now
                    msg = json.dumps({"data_version": cur_ver[0], "events": cur_ver[1], "incidents": cur_ver[2]})
                    yield f"event: update\ndata: {msg}\n\n"
                elif (now - last_ping) >= 1.0:
                    last_ver = cur_ver
                    last_ping = now
                    msg = json.dumps({"data_version": cur_ver[0], "status": cur_ver[7]})
                    yield f"event: heartbeat\ndata: {msg}\n\n"
                await asyncio.sleep(0.05)

        headers = {
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        }
        return StreamingResponse(event_gen(), media_type="text/event-stream", headers=headers)

    async def api_import(request: Request) -> JSONResponse:
        if not cfg.allow_browser_import:
            return JSONResponse(
                {"error": "Browser log import is disabled in this configuration."},
                status_code=403,
                headers=_security_headers(),
            )
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                {"error": "Invalid JSON request body."},
                status_code=400,
                headers=_security_headers(),
            )
        files = body.get("files") if isinstance(body, dict) else None
        if not isinstance(files, list) or not files:
            return JSONResponse(
                {"error": "Provide at least one log file in 'files'."},
                status_code=400,
                headers=_security_headers(),
            )
        if len(files) > 20:
            return JSONResponse(
                {"error": "Maximum 20 files per import request."},
                status_code=400,
                headers=_security_headers(),
            )
        total_bytes = sum(len(str(f.get("content") or "")) for f in files if isinstance(f, dict))
        if total_bytes > 6 * 1024 * 1024:
            return JSONResponse(
                {"error": "Total import payload exceeds 6 MB limit."},
                status_code=413,
                headers=_security_headers(),
            )

        replace = bool(body.get("replace", False))
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        str_params = {str(k): str(v) for k, v in params.items() if v is not None}
        auth_user = _extract_proxy_user(request, cfg)

        result = await asyncio.to_thread(_ingest_browser_import, cfg, files, replace)
        snapshot = await asyncio.to_thread(build_snapshot_payload, cfg, str_params, auth_user)
        return JSONResponse(
            {"ok": True, **result, "snapshot": snapshot},
            headers=_security_headers(),
        )

    async def api_demo_reset(request: Request) -> JSONResponse:
        if not cfg.allow_browser_import:
            return JSONResponse(
                {"error": "Browser demo reset is disabled in this configuration."},
                status_code=403,
                headers=_security_headers(),
            )
        params: dict[str, str] = {}
        try:
            body = await request.json()
            if isinstance(body, dict) and isinstance(body.get("params"), dict):
                params = {str(k): str(v) for k, v in body["params"].items() if v is not None}
        except Exception:
            pass
        auth_user = _extract_proxy_user(request, cfg)
        res = await asyncio.to_thread(_reset_demo_workspace, cfg)
        snapshot = await asyncio.to_thread(build_snapshot_payload, cfg, params, auth_user)
        return JSONResponse(
            {"ok": True, "demo": res, "snapshot": snapshot},
            headers=_security_headers(),
        )

    async def api_demo_100(request: Request) -> JSONResponse:
        if not cfg.allow_browser_import:
            return JSONResponse(
                {"error": "Demo generator endpoint is disabled in this configuration."},
                status_code=403,
                headers=_security_headers(),
            )
        params: dict[str, str] = {}
        try:
            body = await request.json()
            if isinstance(body, dict) and isinstance(body.get("params"), dict):
                params = {str(k): str(v) for k, v in body["params"].items() if v is not None}
        except Exception:
            pass
        auth_user = _extract_proxy_user(request, cfg)
        res = await asyncio.to_thread(_run_demo_100_batch, cfg)
        snapshot = await asyncio.to_thread(build_snapshot_payload, cfg, params, auth_user)
        return JSONResponse(
            {"ok": True, **res, "snapshot": snapshot},
            headers=_security_headers(),
        )

    async def api_demo_tick(request: Request) -> JSONResponse:
        if not cfg.allow_browser_import:
            return JSONResponse(
                {"error": "Live demo feed endpoint is disabled in this configuration."},
                status_code=403,
                headers=_security_headers(),
            )
        tick = 0
        ordinary_count = 2
        burst = False
        burst_idx = 0
        params: dict[str, str] = {}
        try:
            body = await request.json()
            if isinstance(body, dict):
                tick = max(0, int(body.get("tick", 0)))
                ordinary_count = min(10, max(1, int(body.get("ordinary_count", 2))))
                burst = bool(body.get("burst", False))
                burst_idx = max(0, int(body.get("burst_idx", 0)))
                if isinstance(body.get("params"), dict):
                    params = {str(k): str(v) for k, v in body["params"].items() if v is not None}
        except Exception:
            pass
        auth_user = _extract_proxy_user(request, cfg)
        res = await asyncio.to_thread(
            _run_demo_live_tick,
            cfg,
            tick=tick,
            ordinary_count=ordinary_count,
            burst=burst,
            burst_idx=burst_idx,
        )
        snapshot = await asyncio.to_thread(build_snapshot_payload, cfg, params, auth_user)
        return JSONResponse(
            {"ok": True, **res, "snapshot": snapshot},
            headers=_security_headers(),
        )

    from starlette.responses import RedirectResponse

    async def redirect_prefix(_request: Request) -> Response:
        return RedirectResponse(url=f"{prefix}/", status_code=307)

    prefix = cfg.dashboard_base_path
    routes = [
        Route(f"{prefix}/" if prefix else "/", index, methods=["GET"]),
        Route(f"{prefix}/demo", demo_page, methods=["GET"]),
        Route(f"{prefix}/static/{{asset:str}}", static_asset, methods=["GET"]),
        Route(f"{prefix}/healthz", healthz, methods=["GET"]),
        Route(f"{prefix}/api/snapshot", api_snapshot, methods=["GET"]),
        Route(f"{prefix}/api/incidents/{{incident_id:int}}", api_incident_detail, methods=["GET"]),
        Route(f"{prefix}/api/stream", api_stream, methods=["GET"]),
        Route(f"{prefix}/api/import", api_import, methods=["POST"]),
        Route(f"{prefix}/api/demo/reset", api_demo_reset, methods=["POST"]),
        Route(f"{prefix}/api/demo/100", api_demo_100, methods=["POST"]),
        Route(f"{prefix}/api/demo/tick", api_demo_tick, methods=["POST"]),
    ]
    if prefix:
        routes.append(Route(prefix, redirect_prefix, methods=["GET"]))

    app = Starlette(debug=False, routes=routes)
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    return app


def run_dashboard(config: AppConfig | None = None) -> None:
    """Run the production-ready ASGI dashboard server."""
    cfg = config or load_config()
    app = create_app(cfg)
    uvicorn.run(
        app,
        host=cfg.dashboard_host,
        port=cfg.dashboard_port,
        log_level="warning",
        access_log=False,
    )


if __name__ == "__main__":
    run_dashboard()
