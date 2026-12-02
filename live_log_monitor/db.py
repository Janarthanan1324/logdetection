"""SQLite persistence, schema migration, and read-only backend query layer."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from live_log_monitor.locations import get_simulated_coordinates


def utc_now_epoch() -> float:
    """Return current UTC timestamp as epoch seconds."""
    return datetime.now(timezone.utc).timestamp()


def epoch_to_iso(epoch_ts: float) -> str:
    """Convert UTC epoch seconds to ISO-8601 UTC string."""
    return datetime.fromtimestamp(epoch_ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )


def format_readable_utc(epoch_ts: float | None) -> str:
    """Format UTC epoch seconds as human-readable string with UTC suffix."""
    if epoch_ts is None:
        return "Never"
    return datetime.fromtimestamp(epoch_ts, tz=timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )


def format_timestamp(epoch_ts: float | None, tz_name: str = "UTC") -> str:
    """Format epoch seconds in the configured display timezone with explicit zone label."""
    if epoch_ts is None:
        return "Never"
    tz_clean = str(tz_name or "UTC").strip()
    if not tz_clean or tz_clean.upper() == "UTC":
        return format_readable_utc(epoch_ts)
    try:
        tz = ZoneInfo(tz_clean)
        dt = datetime.fromtimestamp(epoch_ts, tz=timezone.utc).astimezone(tz)
        return dt.strftime("%Y-%m-%d %H:%M:%S %Z")
    except ZoneInfoNotFoundError:
        return format_readable_utc(epoch_ts)


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_ts REAL NOT NULL,
    event_ts_iso TEXT NOT NULL,
    source_id TEXT NOT NULL DEFAULT 'default-jsonl',
    input_mode TEXT NOT NULL DEFAULT 'jsonl',
    source_ip TEXT NOT NULL,
    source_location TEXT NOT NULL,
    is_unknown_location INTEGER NOT NULL DEFAULT 0,
    latitude REAL,
    longitude REAL,
    destination TEXT NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line_number INTEGER,
    record_index INTEGER,
    raw_json TEXT NOT NULL,
    ingested_at REAL NOT NULL,
    ingested_at_iso TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(event_ts);
CREATE INDEX IF NOT EXISTS idx_events_file_ts ON events(file_path, event_ts);
CREATE INDEX IF NOT EXISTS idx_events_group ON events(source_ip, destination, outcome, event_ts);
CREATE INDEX IF NOT EXISTS idx_events_location ON events(source_location);
CREATE INDEX IF NOT EXISTS idx_events_dest ON events(destination);
CREATE INDEX IF NOT EXISTS idx_events_source_id ON events(source_id);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_uid TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    rule_version TEXT NOT NULL DEFAULT '1.0.0',
    severity TEXT NOT NULL,
    threshold INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL,
    observed_count INTEGER NOT NULL,
    source_ip TEXT NOT NULL,
    source_location TEXT NOT NULL,
    is_unknown_location INTEGER NOT NULL DEFAULT 0,
    destination TEXT NOT NULL,
    primary_file_path TEXT NOT NULL,
    file_paths_json TEXT NOT NULL,
    source_ids_json TEXT NOT NULL DEFAULT '[]',
    first_seen REAL NOT NULL,
    first_seen_iso TEXT NOT NULL,
    last_seen REAL NOT NULL,
    last_seen_iso TEXT NOT NULL,
    detected_at REAL NOT NULL,
    detected_at_iso TEXT NOT NULL,
    summary TEXT NOT NULL,
    explanation_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen);
CREATE INDEX IF NOT EXISTS idx_incidents_rule_sev ON incidents(rule_id, severity);
CREATE INDEX IF NOT EXISTS idx_incidents_location ON incidents(source_location);
CREATE INDEX IF NOT EXISTS idx_incidents_dest ON incidents(destination);
CREATE INDEX IF NOT EXISTS idx_incidents_source_ip ON incidents(source_ip);

CREATE TABLE IF NOT EXISTS incident_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    event_row_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL,
    seq_order INTEGER NOT NULL,
    source_id TEXT NOT NULL DEFAULT 'default-jsonl',
    input_mode TEXT NOT NULL DEFAULT 'jsonl',
    file_path TEXT NOT NULL,
    line_number INTEGER,
    record_index INTEGER,
    event_ts REAL NOT NULL,
    UNIQUE(rule_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_ie_incident ON incident_evidence(incident_id, seq_order);
CREATE INDEX IF NOT EXISTS idx_ie_file ON incident_evidence(file_path, incident_id);

CREATE TABLE IF NOT EXISTS malformed_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT NOT NULL DEFAULT 'default-jsonl',
    input_mode TEXT NOT NULL DEFAULT 'jsonl',
    file_path TEXT NOT NULL,
    line_number INTEGER,
    record_index INTEGER,
    position_key TEXT NOT NULL DEFAULT 'file',
    byte_offset INTEGER NOT NULL DEFAULT 0,
    raw_hash TEXT NOT NULL,
    error_type TEXT NOT NULL,
    error_detail TEXT NOT NULL,
    raw_line TEXT NOT NULL,
    detected_at REAL NOT NULL,
    detected_at_iso TEXT NOT NULL,
    UNIQUE(source_id, file_path, position_key, raw_hash)
);

CREATE INDEX IF NOT EXISTS idx_malformed_file ON malformed_entries(file_path, id DESC);

CREATE TABLE IF NOT EXISTS file_offsets (
    source_id TEXT NOT NULL DEFAULT 'default-jsonl',
    file_path TEXT NOT NULL,
    input_mode TEXT NOT NULL DEFAULT 'jsonl',
    file_uid TEXT NOT NULL,
    header_hash TEXT NOT NULL,
    content_sha256 TEXT NOT NULL DEFAULT '',
    byte_offset INTEGER NOT NULL DEFAULT 0,
    line_number INTEGER NOT NULL DEFAULT 0,
    record_index INTEGER NOT NULL DEFAULT 0,
    last_file_size INTEGER NOT NULL DEFAULT 0,
    last_mtime_ns INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    first_partial_at REAL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (source_id, file_path)
);

CREATE TABLE IF NOT EXISTS source_health (
    source_id TEXT PRIMARY KEY,
    source_name TEXT NOT NULL,
    connector_type TEXT NOT NULL,
    input_mode TEXT NOT NULL,
    location_label TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'idle',
    status_detail TEXT NOT NULL DEFAULT '',
    last_successful_read REAL,
    last_successful_read_iso TEXT,
    last_event_at REAL,
    last_event_at_iso TEXT,
    discovered_files INTEGER NOT NULL DEFAULT 0,
    processed_records INTEGER NOT NULL DEFAULT 0,
    invalid_records INTEGER NOT NULL DEFAULT 0,
    duplicate_records INTEGER NOT NULL DEFAULT 0,
    pending_records INTEGER NOT NULL DEFAULT 0,
    backlog_bytes INTEGER NOT NULL DEFAULT 0,
    last_poll_ms REAL,
    recent_ingest_latency_ms REAL,
    updated_at REAL
);

CREATE TABLE IF NOT EXISTS collector_health (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    status TEXT NOT NULL DEFAULT 'idle',
    pid INTEGER,
    started_at REAL,
    last_heartbeat REAL,
    last_heartbeat_iso TEXT,
    last_event_at REAL,
    last_event_at_iso TEXT,
    watched_files_count INTEGER NOT NULL DEFAULT 0,
    total_valid_events INTEGER NOT NULL DEFAULT 0,
    total_incidents INTEGER NOT NULL DEFAULT 0,
    total_malformed_entries INTEGER NOT NULL DEFAULT 0,
    total_duplicate_events INTEGER NOT NULL DEFAULT 0,
    pending_records INTEGER NOT NULL DEFAULT 0,
    backlog_bytes INTEGER NOT NULL DEFAULT 0,
    last_poll_duration_ms REAL,
    recent_ingest_latency_ms REAL,
    data_version INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO collector_health (id, status) VALUES (1, 'idle');
"""


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r["name"]) for r in rows}


def _migrate_existing_schema(conn: sqlite3.Connection) -> None:
    """Upgrade legacy v1 SQLite databases in-place if present."""
    alter_specs: list[tuple[str, str, str]] = [
        ("events", "source_id", "TEXT NOT NULL DEFAULT 'default-jsonl'"),
        ("events", "input_mode", "TEXT NOT NULL DEFAULT 'jsonl'"),
        ("events", "latitude", "REAL"),
        ("events", "longitude", "REAL"),
        ("events", "record_index", "INTEGER"),
        ("incidents", "rule_version", "TEXT NOT NULL DEFAULT '1.0.0'"),
        ("incidents", "source_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("incident_evidence", "source_id", "TEXT NOT NULL DEFAULT 'default-jsonl'"),
        ("incident_evidence", "input_mode", "TEXT NOT NULL DEFAULT 'jsonl'"),
        ("incident_evidence", "record_index", "INTEGER"),
        ("collector_health", "pending_records", "INTEGER NOT NULL DEFAULT 0"),
        ("collector_health", "last_poll_duration_ms", "REAL"),
        ("collector_health", "recent_ingest_latency_ms", "REAL"),
    ]
    for table, col, decl in alter_specs:
        cols = _table_columns(conn, table)
        if cols and col not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")

    fo_cols = _table_columns(conn, "file_offsets")
    if fo_cols and "source_id" not in fo_cols:
        conn.executescript(
            """
            ALTER TABLE file_offsets RENAME TO file_offsets_legacy;
            CREATE TABLE file_offsets (
                source_id TEXT NOT NULL DEFAULT 'default-jsonl',
                file_path TEXT NOT NULL,
                input_mode TEXT NOT NULL DEFAULT 'jsonl',
                file_uid TEXT NOT NULL,
                header_hash TEXT NOT NULL,
                content_sha256 TEXT NOT NULL DEFAULT '',
                byte_offset INTEGER NOT NULL DEFAULT 0,
                line_number INTEGER NOT NULL DEFAULT 0,
                record_index INTEGER NOT NULL DEFAULT 0,
                last_file_size INTEGER NOT NULL DEFAULT 0,
                last_mtime_ns INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'active',
                first_partial_at REAL,
                updated_at REAL NOT NULL,
                PRIMARY KEY (source_id, file_path)
            );
            INSERT INTO file_offsets (
                source_id, file_path, input_mode, file_uid, header_hash,
                byte_offset, line_number, last_file_size, last_mtime_ns, updated_at
            )
            SELECT 'default-jsonl', file_path, 'jsonl', file_uid, header_hash,
                   byte_offset, line_number, last_file_size, last_mtime_ns, updated_at
            FROM file_offsets_legacy;
            DROP TABLE file_offsets_legacy;
            """
        )

    mal_cols = _table_columns(conn, "malformed_entries")
    if mal_cols and "position_key" not in mal_cols:
        conn.executescript(
            """
            ALTER TABLE malformed_entries RENAME TO malformed_entries_legacy;
            CREATE TABLE malformed_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_id TEXT NOT NULL DEFAULT 'default-jsonl',
                input_mode TEXT NOT NULL DEFAULT 'jsonl',
                file_path TEXT NOT NULL,
                line_number INTEGER,
                record_index INTEGER,
                position_key TEXT NOT NULL DEFAULT 'file',
                byte_offset INTEGER NOT NULL DEFAULT 0,
                raw_hash TEXT NOT NULL,
                error_type TEXT NOT NULL,
                error_detail TEXT NOT NULL,
                raw_line TEXT NOT NULL,
                detected_at REAL NOT NULL,
                detected_at_iso TEXT NOT NULL,
                UNIQUE(source_id, file_path, position_key, raw_hash)
            );
            INSERT OR IGNORE INTO malformed_entries (
                id, source_id, input_mode, file_path, line_number, position_key,
                byte_offset, raw_hash, error_type, error_detail, raw_line,
                detected_at, detected_at_iso
            )
            SELECT id, 'default-jsonl', 'jsonl', file_path, line_number,
                   'line:' || COALESCE(line_number, 0),
                   byte_offset, raw_hash, error_type, error_detail, raw_line,
                   detected_at, detected_at_iso
            FROM malformed_entries_legacy;
            DROP TABLE malformed_entries_legacy;
            """
        )


def get_connection(db_path: Path, readonly: bool = False) -> sqlite3.Connection:
    """Open a configured SQLite connection with row factory enabled."""
    if readonly and db_path.exists():
        uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=10.0, check_same_thread=False)
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(db_path), timeout=15.0, isolation_level=None, check_same_thread=False
        )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000;")
    if not readonly:
        conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path) -> None:
    """Ensure SQLite database schema and migrations are applied cleanly."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_connection(db_path, readonly=False)
    try:
        _migrate_existing_schema(conn)
        conn.executescript(SCHEMA_SQL)
    finally:
        conn.close()


@dataclass(frozen=True)
class DashboardFilter:
    """Unified filter specification applied identically across all dashboard views."""

    time_start: float | None = None
    time_end: float | None = None
    selected_file: str | None = None
    location_query: str = ""
    unknown_location_only: bool = False
    source_query: str = ""
    destination_query: str = ""
    severities: tuple[str, ...] = ()
    rule_ids: tuple[str, ...] = ()


def _build_location_clause(
    alias: str, f: DashboardFilter, params: dict[str, Any]
) -> str | None:
    q = f.location_query.strip()
    if f.unknown_location_only and not q:
        return f"{alias}.is_unknown_location = 1"
    if f.unknown_location_only and q:
        params["loc_q"] = q.lower()
        return f"({alias}.is_unknown_location = 1 OR LOWER({alias}.source_location) LIKE '%' || :loc_q || '%')"
    if q:
        params["loc_q"] = q.lower()
        return f"LOWER({alias}.source_location) LIKE '%' || :loc_q || '%'"
    return None


def _build_incident_where(
    f: DashboardFilter, include_file: bool = True
) -> tuple[str, dict[str, Any]]:
    clauses: list[str] = []
    params: dict[str, Any] = {}

    if f.time_start is not None:
        params["t_start"] = f.time_start
        clauses.append("i.last_seen >= :t_start")
    if f.time_end is not None:
        params["t_end"] = f.time_end
        clauses.append("i.first_seen <= :t_end")

    if include_file and f.selected_file:
        params["sel_file"] = f.selected_file
        clauses.append(
            "EXISTS (SELECT 1 FROM incident_evidence ie_f WHERE ie_f.incident_id = i.id AND ie_f.file_path = :sel_file)"
        )

    loc_clause = _build_location_clause("i", f, params)
    if loc_clause:
        clauses.append(loc_clause)

    src_q = f.source_query.strip().lower()
    if src_q:
        params["src_q"] = src_q
        clauses.append(
            "(LOWER(i.source_ip) LIKE '%' || :src_q || '%' OR LOWER(i.source_ids_json) LIKE '%' || :src_q || '%')"
        )

    dst_q = f.destination_query.strip().lower()
    if dst_q:
        params["dst_q"] = dst_q
        clauses.append("LOWER(i.destination) LIKE '%' || :dst_q || '%'")

    if f.severities:
        placeholders = ", ".join(f":sev_{idx}" for idx in range(len(f.severities)))
        for idx, sev in enumerate(f.severities):
            params[f"sev_{idx}"] = sev
        clauses.append(f"i.severity IN ({placeholders})")

    if f.rule_ids:
        placeholders = ", ".join(f":rule_{idx}" for idx in range(len(f.rule_ids)))
        for idx, rid in enumerate(f.rule_ids):
            params[f"rule_{idx}"] = rid
        clauses.append(f"i.rule_id IN ({placeholders})")

    where_sql = " WHERE " + " AND ".join(clauses) if clauses else ""
    return where_sql, params


def _build_event_where(
    f: DashboardFilter, include_file: bool = True
) -> tuple[str, dict[str, Any]]:
    clauses: list[str] = []
    params: dict[str, Any] = {}

    if f.time_start is not None:
        params["t_start"] = f.time_start
        clauses.append("e.event_ts >= :t_start")
    if f.time_end is not None:
        params["t_end"] = f.time_end
        clauses.append("e.event_ts <= :t_end")

    if include_file and f.selected_file:
        params["sel_file"] = f.selected_file
        clauses.append("e.file_path = :sel_file")

    loc_clause = _build_location_clause("e", f, params)
    if loc_clause:
        clauses.append(loc_clause)

    src_q = f.source_query.strip().lower()
    if src_q:
        params["src_q"] = src_q
        clauses.append(
            "(LOWER(e.source_ip) LIKE '%' || :src_q || '%' OR LOWER(e.source_id) LIKE '%' || :src_q || '%')"
        )

    dst_q = f.destination_query.strip().lower()
    if dst_q:
        params["dst_q"] = dst_q
        clauses.append("LOWER(e.destination) LIKE '%' || :dst_q || '%'")

    if f.severities or f.rule_ids:
        sub_clauses: list[str] = ["ie.event_row_id = e.id"]
        if f.severities:
            placeholders = ", ".join(f":sev_{idx}" for idx in range(len(f.severities)))
            for idx, sev in enumerate(f.severities):
                params[f"sev_{idx}"] = sev
            sub_clauses.append(f"inc.severity IN ({placeholders})")
        if f.rule_ids:
            placeholders = ", ".join(f":rule_{idx}" for idx in range(len(f.rule_ids)))
            for idx, rid in enumerate(f.rule_ids):
                params[f"rule_{idx}"] = rid
            sub_clauses.append(f"inc.rule_id IN ({placeholders})")
        clauses.append(
            "EXISTS (SELECT 1 FROM incident_evidence ie "
            "JOIN incidents inc ON inc.id = ie.incident_id "
            f"WHERE {' AND '.join(sub_clauses)})"
        )

    where_sql = " WHERE " + " AND ".join(clauses) if clauses else ""
    return where_sql, params


def get_collector_health(conn: sqlite3.Connection) -> dict[str, Any]:
    """Fetch global collector health row."""
    row = conn.execute("SELECT * FROM collector_health WHERE id = 1").fetchone()
    if row is None:
        return {
            "status": "idle",
            "pid": None,
            "started_at": None,
            "last_heartbeat": None,
            "last_heartbeat_iso": None,
            "last_event_at": None,
            "last_event_at_iso": None,
            "watched_files_count": 0,
            "total_valid_events": 0,
            "total_incidents": 0,
            "total_malformed_entries": 0,
            "total_duplicate_events": 0,
            "pending_records": 0,
            "backlog_bytes": 0,
            "last_poll_duration_ms": None,
            "recent_ingest_latency_ms": None,
            "data_version": 0,
        }
    return dict(row)


def list_source_health(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Fetch per-source health telemetry ordered by source_id."""
    rows = conn.execute(
        "SELECT * FROM source_health ORDER BY source_id ASC"
    ).fetchall()
    return [dict(r) for r in rows]


def get_data_version(conn: sqlite3.Connection) -> tuple[Any, ...]:
    """Return lightweight snapshot tuple for live SSE change detection."""
    row = conn.execute(
        "SELECT data_version, total_valid_events, total_incidents, "
        "total_malformed_entries, total_duplicate_events, pending_records, "
        "backlog_bytes, status, ROUND(COALESCE(last_heartbeat, 0), 1) AS hb "
        "FROM collector_health WHERE id = 1"
    ).fetchone()
    if row is None:
        return (0, 0, 0, 0, 0, 0, 0, "idle", 0.0)
    return (
        int(row["data_version"]),
        int(row["total_valid_events"]),
        int(row["total_incidents"]),
        int(row["total_malformed_entries"]),
        int(row["total_duplicate_events"]),
        int(row["pending_records"]),
        int(row["backlog_bytes"]),
        str(row["status"]),
        float(row["hb"] or 0.0),
    )


def get_filter_options(conn: sqlite3.Connection) -> dict[str, Any]:
    """Return distinct rules, severities, destinations, and sources for filter dropdowns."""
    rules = conn.execute(
        "SELECT DISTINCT rule_id, rule_name FROM incidents ORDER BY rule_name ASC"
    ).fetchall()
    sevs = conn.execute(
        "SELECT DISTINCT severity FROM incidents ORDER BY severity ASC"
    ).fetchall()
    dests = conn.execute(
        "SELECT DISTINCT destination FROM events ORDER BY destination ASC LIMIT 100"
    ).fetchall()
    sources = conn.execute(
        "SELECT DISTINCT source_ip FROM events ORDER BY source_ip ASC LIMIT 100"
    ).fetchall()
    return {
        "rules": [(r["rule_id"], r["rule_name"]) for r in rules],
        "severities": [s["severity"] for s in sevs],
        "destinations": [d["destination"] for d in dests],
        "sources": [s["source_ip"] for s in sources],
    }


def list_known_files(
    conn: sqlite3.Connection,
    f: DashboardFilter,
    file_search: str = "",
    sort_by: str = "most_incidents",
) -> list[dict[str, Any]]:
    """List files with matching event and incident counts under active non-file filters."""
    ev_where, ev_params = _build_event_where(f, include_file=False)
    inc_where, inc_params = _build_incident_where(f, include_file=False)

    ev_rows = conn.execute(
        f"""
        SELECT e.file_path,
               COUNT(*) AS event_count,
               MAX(e.event_ts) AS last_event_ts,
               MIN(e.source_id) AS source_id,
               MIN(e.input_mode) AS input_mode
        FROM events e
        {ev_where}
        GROUP BY e.file_path
        """,
        ev_params,
    ).fetchall()

    inc_rows = conn.execute(
        f"""
        SELECT ie.file_path, COUNT(DISTINCT i.id) AS incident_count, MAX(i.last_seen) AS last_inc_ts
        FROM incidents i
        JOIN incident_evidence ie ON ie.incident_id = i.id
        {inc_where}
        GROUP BY ie.file_path
        """,
        inc_params,
    ).fetchall()

    known_offsets = conn.execute(
        "SELECT file_path, source_id, input_mode, status, updated_at FROM file_offsets"
    ).fetchall()

    merged: dict[str, dict[str, Any]] = {}
    for r in known_offsets:
        fp = r["file_path"]
        merged[fp] = {
            "file_path": fp,
            "source_id": r["source_id"],
            "input_mode": r["input_mode"],
            "file_status": r["status"],
            "event_count": 0,
            "incident_count": 0,
            "last_activity_ts": 0.0,
        }
    for r in ev_rows:
        fp = r["file_path"]
        entry = merged.setdefault(
            fp,
            {
                "file_path": fp,
                "source_id": r["source_id"],
                "input_mode": r["input_mode"],
                "file_status": "active",
                "event_count": 0,
                "incident_count": 0,
                "last_activity_ts": 0.0,
            },
        )
        entry["event_count"] = int(r["event_count"])
        entry["last_activity_ts"] = max(
            entry["last_activity_ts"], float(r["last_event_ts"] or 0.0)
        )
    for r in inc_rows:
        fp = r["file_path"]
        entry = merged.setdefault(
            fp,
            {
                "file_path": fp,
                "source_id": "default-jsonl",
                "input_mode": "jsonl",
                "file_status": "active",
                "event_count": 0,
                "incident_count": 0,
                "last_activity_ts": 0.0,
            },
        )
        entry["incident_count"] = int(r["incident_count"])
        entry["last_activity_ts"] = max(
            entry["last_activity_ts"], float(r["last_inc_ts"] or 0.0)
        )

    rows = list(merged.values())
    q = file_search.strip().lower()
    if q:
        rows = [r for r in rows if q in r["file_path"].lower() or q in str(r.get("source_id", "")).lower()]

    if sort_by == "most_events":
        rows.sort(
            key=lambda r: (
                -r["event_count"],
                -r["incident_count"],
                -r["last_activity_ts"],
                r["file_path"],
            )
        )
    elif sort_by == "most_recent":
        rows.sort(
            key=lambda r: (
                -r["last_activity_ts"],
                -r["incident_count"],
                -r["event_count"],
                r["file_path"],
            )
        )
    else:
        rows.sort(
            key=lambda r: (
                -r["incident_count"],
                -r["event_count"],
                -r["last_activity_ts"],
                r["file_path"],
            )
        )
    return rows


def list_known_files_paginated(
    conn: sqlite3.Connection,
    f: DashboardFilter,
    file_search: str = "",
    sort_by: str = "most_incidents",
    page: int = 1,
    page_size: int = 15,
) -> dict[str, Any]:
    """Return paginated file sidebar rows plus unfiltered-by-file summary counts."""
    all_rows = list_known_files(conn, f, file_search=file_search, sort_by=sort_by)
    total_items = len(all_rows)
    ps = max(1, int(page_size))
    total_pages = max(1, (total_items + ps - 1) // ps)
    cur_page = min(max(1, int(page)), total_pages)
    start = (cur_page - 1) * ps
    all_scope = DashboardFilter(
        time_start=f.time_start,
        time_end=f.time_end,
        selected_file=None,
        location_query=f.location_query,
        unknown_location_only=f.unknown_location_only,
        source_query=f.source_query,
        destination_query=f.destination_query,
        severities=f.severities,
        rule_ids=f.rule_ids,
    )
    all_summary = get_filtered_summary(conn, all_scope)
    return {
        "items": all_rows[start : start + ps],
        "page": cur_page,
        "page_size": ps,
        "total_items": total_items,
        "total_pages": total_pages,
        "all_files_events": all_summary["checked_events"],
        "all_files_incidents": all_summary["suspicious_incidents"],
    }


def get_filtered_summary(conn: sqlite3.Connection, f: DashboardFilter) -> dict[str, Any]:
    """Compute filtered KPI summary metrics with distinct event and incident counts."""
    ev_where, ev_params = _build_event_where(f, include_file=True)
    inc_where, inc_params = _build_incident_where(f, include_file=True)

    ev_row = conn.execute(
        f"""
        SELECT
            COUNT(*) AS checked_events,
            COUNT(DISTINCT e.file_path) AS files_with_events,
            MAX(e.event_ts) AS last_event_ts,
            MAX(e.ingested_at) AS last_ingested_at
        FROM events e
        {ev_where}
        """,
        ev_params,
    ).fetchone()

    inc_row = conn.execute(
        f"""
        SELECT
            COUNT(DISTINCT i.id) AS suspicious_incidents,
            MAX(i.last_seen) AS last_incident_ts
        FROM incidents i
        {inc_where}
        """,
        inc_params,
    ).fetchone()

    if f.selected_file:
        affected_sql = f"""
            SELECT COUNT(DISTINCT ie.file_path) AS affected_files
            FROM incidents i
            JOIN incident_evidence ie ON ie.incident_id = i.id
            {inc_where} {"AND" if inc_where else "WHERE"} ie.file_path = :sel_file_count
        """
        aff_params = dict(inc_params)
        aff_params["sel_file_count"] = f.selected_file
    else:
        affected_sql = f"""
            SELECT COUNT(DISTINCT ie.file_path) AS affected_files
            FROM incidents i
            JOIN incident_evidence ie ON ie.incident_id = i.id
            {inc_where}
        """
        aff_params = inc_params

    aff_row = conn.execute(affected_sql, aff_params).fetchone()

    last_event_ts = ev_row["last_event_ts"]
    last_ingested_ts = ev_row["last_ingested_at"]
    last_inc_ts = inc_row["last_incident_ts"]
    candidates = [t for t in (last_event_ts, last_ingested_ts, last_inc_ts) if t is not None]
    last_update_ts = max(candidates) if candidates else None

    return {
        "checked_events": int(ev_row["checked_events"] or 0),
        "files_with_events": int(ev_row["files_with_events"] or 0),
        "suspicious_incidents": int(inc_row["suspicious_incidents"] or 0),
        "affected_files": int(aff_row["affected_files"] or 0),
        "last_update_ts": last_update_ts,
        "last_event_ts": last_event_ts,
        "last_incident_ts": last_inc_ts,
    }


def get_activity_timeline(
    conn: sqlite3.Connection,
    f: DashboardFilter,
    bucket_seconds: int = 10,
    tz_name: str = "UTC",
) -> list[dict[str, Any]]:
    """Return time-bucketed event counts and incident counts."""
    ev_where, ev_params = _build_event_where(f, include_file=True)
    inc_where, inc_params = _build_incident_where(f, include_file=True)
    b = max(1, int(bucket_seconds))

    ev_rows = conn.execute(
        f"""
        SELECT CAST(e.event_ts / :bucket AS INTEGER) * :bucket AS bucket_ts,
               COUNT(*) AS event_count
        FROM events e
        {ev_where}
        GROUP BY bucket_ts
        ORDER BY bucket_ts ASC
        """,
        {**ev_params, "bucket": b},
    ).fetchall()

    inc_rows = conn.execute(
        f"""
        SELECT CAST(i.last_seen / :bucket AS INTEGER) * :bucket AS bucket_ts,
               COUNT(*) AS incident_count
        FROM incidents i
        {inc_where}
        GROUP BY bucket_ts
        ORDER BY bucket_ts ASC
        """,
        {**inc_params, "bucket": b},
    ).fetchall()

    buckets: dict[int, dict[str, Any]] = {}
    for r in ev_rows:
        bt = int(r["bucket_ts"])
        buckets[bt] = {
            "bucket_ts": bt,
            "bucket_time": format_timestamp(float(bt), tz_name),
            "bucket_time_utc": format_readable_utc(float(bt)),
            "event_count": int(r["event_count"]),
            "incident_count": 0,
        }
    for r in inc_rows:
        bt = int(r["bucket_ts"])
        entry = buckets.setdefault(
            bt,
            {
                "bucket_ts": bt,
                "bucket_time": format_timestamp(float(bt), tz_name),
                "bucket_time_utc": format_readable_utc(float(bt)),
                "event_count": 0,
                "incident_count": 0,
            },
        )
        entry["incident_count"] = int(r["incident_count"])

    return [buckets[k] for k in sorted(buckets)]


def get_file_time_heatmap(
    conn: sqlite3.Connection,
    f: DashboardFilter,
    bucket_seconds: int = 10,
    max_files: int = 15,
    tz_name: str = "UTC",
) -> dict[str, Any]:
    """Compute a file-by-time incident count heatmap from filtered incidents."""
    inc_where, inc_params = _build_incident_where(f, include_file=True)
    b = max(1, int(bucket_seconds))

    extra_file = ""
    if f.selected_file:
        extra_file = (" AND " if inc_where else " WHERE ") + "ie.file_path = :sel_file_hm"
        inc_params["sel_file_hm"] = f.selected_file

    rows = conn.execute(
        f"""
        SELECT ie.file_path,
               CAST(i.last_seen / :bucket AS INTEGER) * :bucket AS bucket_ts,
               COUNT(DISTINCT i.id) AS incident_count
        FROM incidents i
        JOIN incident_evidence ie ON ie.incident_id = i.id
        {inc_where}{extra_file}
        GROUP BY ie.file_path, bucket_ts
        ORDER BY bucket_ts ASC, ie.file_path ASC
        """,
        {**inc_params, "bucket": b},
    ).fetchall()

    if not rows:
        return {"files": [], "buckets": [], "bucket_labels": [], "z": []}

    file_totals: dict[str, int] = {}
    bucket_set: set[int] = set()
    counts: dict[tuple[str, int], int] = {}
    for r in rows:
        fp = str(r["file_path"])
        bt = int(r["bucket_ts"])
        cnt = int(r["incident_count"])
        file_totals[fp] = file_totals.get(fp, 0) + cnt
        bucket_set.add(bt)
        counts[(fp, bt)] = cnt

    top_files = [
        fp
        for fp, _ in sorted(
            file_totals.items(), key=lambda kv: (-kv[1], kv[0])
        )[:max_files]
    ]
    ordered_buckets = sorted(bucket_set)
    bucket_labels = [format_timestamp(float(bt), tz_name) for bt in ordered_buckets]
    z_matrix = [
        [counts.get((fp, bt), 0) for bt in ordered_buckets]
        for fp in reversed(top_files)
    ]

    return {
        "files": list(reversed(top_files)),
        "buckets": ordered_buckets,
        "bucket_labels": bucket_labels,
        "z": z_matrix,
    }


def get_rules_ranked(
    conn: sqlite3.Connection, f: DashboardFilter
) -> list[dict[str, Any]]:
    """Return rules ranked by triggered incident count under active filters."""
    inc_where, inc_params = _build_incident_where(f, include_file=True)
    rows = conn.execute(
        f"""
        SELECT i.rule_id,
               i.rule_name,
               i.rule_version,
               i.severity,
               COUNT(*) AS incident_count,
               SUM(i.observed_count) AS flagged_event_count
        FROM incidents i
        {inc_where}
        GROUP BY i.rule_id, i.rule_name, i.rule_version, i.severity
        ORDER BY incident_count DESC, flagged_event_count DESC, i.rule_name ASC
        """,
        inc_params,
    ).fetchall()
    return [dict(r) for r in rows]


def get_incidents_by_location(
    conn: sqlite3.Connection, f: DashboardFilter
) -> list[dict[str, Any]]:
    """Return incident counts grouped by source location."""
    inc_where, inc_params = _build_incident_where(f, include_file=True)
    rows = conn.execute(
        f"""
        SELECT i.source_location,
               i.is_unknown_location,
               COUNT(*) AS incident_count,
               SUM(i.observed_count) AS flagged_event_count
        FROM incidents i
        {inc_where}
        GROUP BY i.source_location, i.is_unknown_location
        ORDER BY incident_count DESC, i.source_location ASC
        """,
        inc_params,
    ).fetchall()
    return [dict(r) for r in rows]


def get_affected_files_ranked(
    conn: sqlite3.Connection, f: DashboardFilter
) -> list[dict[str, Any]]:
    """Return files ranked by suspicious incident count, plus matching event count."""
    inc_where, inc_params = _build_incident_where(f, include_file=True)
    ev_where, ev_params = _build_event_where(f, include_file=True)

    extra_file_clause = ""
    if f.selected_file:
        extra_file_clause = (
            (" AND " if inc_where else " WHERE ") + "ie.file_path = :sel_file_aff"
        )
        inc_params["sel_file_aff"] = f.selected_file

    inc_rows = conn.execute(
        f"""
        SELECT ie.file_path, COUNT(DISTINCT i.id) AS incident_count
        FROM incidents i
        JOIN incident_evidence ie ON ie.incident_id = i.id
        {inc_where}{extra_file_clause}
        GROUP BY ie.file_path
        ORDER BY incident_count DESC, ie.file_path ASC
        """,
        inc_params,
    ).fetchall()

    ev_rows = conn.execute(
        f"""
        SELECT e.file_path, COUNT(*) AS event_count
        FROM events e
        {ev_where}
        GROUP BY e.file_path
        """,
        ev_params,
    ).fetchall()
    ev_map = {r["file_path"]: int(r["event_count"]) for r in ev_rows}

    return [
        {
            "file_path": r["file_path"],
            "incident_count": int(r["incident_count"]),
            "event_count": ev_map.get(r["file_path"], 0),
        }
        for r in inc_rows
    ]


def get_location_breakdown(
    conn: sqlite3.Connection, f: DashboardFilter
) -> list[dict[str, Any]]:
    """Return location breakdown with source location, destination, and file path separate."""
    ev_where, ev_params = _build_event_where(f, include_file=True)
    inc_where, inc_params = _build_incident_where(f, include_file=True)

    ev_rows = conn.execute(
        f"""
        SELECT e.source_location,
               e.is_unknown_location,
               e.destination,
               e.file_path,
               COUNT(*) AS event_count,
               COUNT(DISTINCT e.source_ip) AS distinct_source_ips,
               SUM(CASE WHEN e.outcome IN ('denied','deny','forbidden','unauthorized','rejected') THEN 1 ELSE 0 END) AS denial_count,
               AVG(e.latitude) AS avg_lat,
               AVG(e.longitude) AS avg_lon
        FROM events e
        {ev_where}
        GROUP BY e.source_location, e.is_unknown_location, e.destination, e.file_path
        """,
        ev_params,
    ).fetchall()

    extra_file_clause = ""
    if f.selected_file:
        extra_file_clause = (
            (" AND " if inc_where else " WHERE ") + "ie.file_path = :sel_file_loc"
        )
        inc_params["sel_file_loc"] = f.selected_file

    inc_rows = conn.execute(
        f"""
        SELECT i.source_location,
               i.is_unknown_location,
               i.destination,
               ie.file_path,
               COUNT(DISTINCT i.id) AS incident_count
        FROM incidents i
        JOIN incident_evidence ie ON ie.incident_id = i.id
        {inc_where}{extra_file_clause}
        GROUP BY i.source_location, i.is_unknown_location, i.destination, ie.file_path
        """,
        inc_params,
    ).fetchall()

    table: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in ev_rows:
        key = (r["source_location"], r["destination"], r["file_path"])
        table[key] = {
            "source_location": r["source_location"],
            "is_unknown_location": bool(r["is_unknown_location"]),
            "destination": r["destination"],
            "file_path": r["file_path"],
            "event_count": int(r["event_count"]),
            "denial_count": int(r["denial_count"] or 0),
            "incident_count": 0,
            "distinct_source_ips": int(r["distinct_source_ips"]),
            "latitude": float(r["avg_lat"]) if r["avg_lat"] is not None else None,
            "longitude": float(r["avg_lon"]) if r["avg_lon"] is not None else None,
        }

    for r in inc_rows:
        key = (r["source_location"], r["destination"], r["file_path"])
        entry = table.setdefault(
            key,
            {
                "source_location": r["source_location"],
                "is_unknown_location": bool(r["is_unknown_location"]),
                "destination": r["destination"],
                "file_path": r["file_path"],
                "event_count": 0,
                "denial_count": 0,
                "incident_count": 0,
                "distinct_source_ips": 0,
                "latitude": None,
                "longitude": None,
            },
        )
        entry["incident_count"] = int(r["incident_count"])

    rows = list(table.values())
    rows.sort(
        key=lambda x: (
            -x["incident_count"],
            -x["event_count"],
            x["source_location"],
            x["destination"],
            x["file_path"],
        )
    )
    return rows


def get_map_points(
    conn: sqlite3.Connection, f: DashboardFilter
) -> list[dict[str, Any]]:
    """Aggregate mappable points strictly for records with supported coordinates."""
    breakdown = get_location_breakdown(conn, f)
    by_loc: dict[str, dict[str, Any]] = {}

    for row in breakdown:
        loc_label = row["source_location"]
        lat = row.get("latitude")
        lon = row.get("longitude")
        city = loc_label
        region = "Log Coordinates"

        if lat is None or lon is None:
            sim_coord = get_simulated_coordinates(loc_label)
            if sim_coord is None:
                continue
            lat = sim_coord.lat
            lon = sim_coord.lon
            city = sim_coord.city
            region = sim_coord.region

        entry = by_loc.setdefault(
            loc_label,
            {
                "label": loc_label,
                "city": city,
                "region": region,
                "lat": float(lat),
                "lon": float(lon),
                "events": 0,
                "incidents": 0,
                "destinations": set(),
                "files": set(),
            },
        )
        entry["events"] += row["event_count"]
        entry["incidents"] += row["incident_count"]
        entry["destinations"].add(row["destination"])
        entry["files"].add(row["file_path"])

    pts = []
    for p in by_loc.values():
        pts.append(
            {
                "label": p["label"],
                "city": p["city"],
                "region": p["region"],
                "lat": p["lat"],
                "lon": p["lon"],
                "events": p["events"],
                "incidents": p["incidents"],
                "destinations": sorted(p["destinations"]),
                "files": sorted(p["files"]),
            }
        )
    pts.sort(key=lambda x: (-x["incidents"], -x["events"], x["label"]))
    return pts


def _incident_search_clause(search_text: str, params: dict[str, Any]) -> str | None:
    q = search_text.strip().lower()
    if not q:
        return None
    params["inc_search_q"] = q
    return (
        "("
        "LOWER(i.incident_uid) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.rule_name) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.rule_id) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.severity) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.source_ip) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.source_location) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.destination) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.primary_file_path) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.file_paths_json) LIKE '%' || :inc_search_q || '%' OR "
        "LOWER(i.summary) LIKE '%' || :inc_search_q || '%'"
        ")"
    )


def list_incidents(
    conn: sqlite3.Connection, f: DashboardFilter, search_text: str = ""
) -> list[dict[str, Any]]:
    """List incidents matching active filters and optional incident search text."""
    inc_where, inc_params = _build_incident_where(f, include_file=True)
    s_clause = _incident_search_clause(search_text, inc_params)
    if s_clause:
        inc_where = (inc_where + " AND " + s_clause) if inc_where else (" WHERE " + s_clause)

    rows = conn.execute(
        f"""
        SELECT i.*
        FROM incidents i
        {inc_where}
        ORDER BY i.last_seen DESC, i.id DESC
        """,
        inc_params,
    ).fetchall()
    return [dict(r) for r in rows]


def list_incidents_paginated(
    conn: sqlite3.Connection,
    f: DashboardFilter,
    search_text: str = "",
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """Query and paginate incidents at the SQLite backend."""
    inc_where, inc_params = _build_incident_where(f, include_file=True)
    s_clause = _incident_search_clause(search_text, inc_params)
    if s_clause:
        inc_where = (inc_where + " AND " + s_clause) if inc_where else (" WHERE " + s_clause)

    total_items = int(
        conn.execute(
            f"SELECT COUNT(*) FROM incidents i {inc_where}", inc_params
        ).fetchone()[0]
    )
    ps = max(1, int(page_size))
    total_pages = max(1, (total_items + ps - 1) // ps)
    cur_page = min(max(1, int(page)), total_pages)
    offset = (cur_page - 1) * ps

    rows = conn.execute(
        f"""
        SELECT i.*
        FROM incidents i
        {inc_where}
        ORDER BY i.last_seen DESC, i.id DESC
        LIMIT :lim OFFSET :off
        """,
        {**inc_params, "lim": ps, "off": offset},
    ).fetchall()

    return {
        "items": [dict(r) for r in rows],
        "page": cur_page,
        "page_size": ps,
        "total_items": total_items,
        "total_pages": total_pages,
    }


def get_incident_detail(
    conn: sqlite3.Connection,
    incident_id: int,
    evidence_page: int = 1,
    evidence_page_size: int = 100,
) -> dict[str, Any] | None:
    """Fetch a single incident, its parsed explanation, and chronological evidence."""
    row = conn.execute(
        "SELECT * FROM incidents WHERE id = ?", (incident_id,)
    ).fetchone()
    if row is None:
        return None
    detail = dict(row)
    detail["file_paths"] = json.loads(detail["file_paths_json"])
    detail["source_ids"] = json.loads(detail.get("source_ids_json") or "[]")
    detail["explanation"] = json.loads(detail["explanation_json"])

    total_ev = int(
        conn.execute(
            "SELECT COUNT(*) FROM incident_evidence WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()[0]
    )
    ps = max(1, int(evidence_page_size))
    total_pages = max(1, (total_ev + ps - 1) // ps)
    cur_page = min(max(1, int(evidence_page)), total_pages)
    offset = (cur_page - 1) * ps

    ev_rows = conn.execute(
        """
        SELECT ie.seq_order,
               e.id AS event_row_id,
               e.event_id,
               e.event_ts,
               e.event_ts_iso,
               e.source_id,
               e.input_mode,
               e.source_ip,
               e.source_location,
               e.is_unknown_location,
               e.destination,
               e.action,
               e.outcome,
               e.file_path,
               e.line_number,
               e.record_index,
               e.raw_json
        FROM incident_evidence ie
        JOIN events e ON e.id = ie.event_row_id
        WHERE ie.incident_id = ?
        ORDER BY ie.seq_order ASC, e.event_ts ASC, e.id ASC
        LIMIT ? OFFSET ?
        """,
        (incident_id, ps, offset),
    ).fetchall()
    detail["evidence"] = [dict(r) for r in ev_rows]
    detail["evidence_total"] = total_ev
    detail["evidence_page"] = cur_page
    detail["evidence_page_size"] = ps
    detail["evidence_total_pages"] = total_pages

    allowed_row = conn.execute(
        """
        SELECT COUNT(*) AS allowed_count,
               MIN(event_ts_iso) AS first_allowed_iso,
               MAX(event_ts_iso) AS last_allowed_iso
        FROM events
        WHERE source_ip = ?
          AND destination = ?
          AND outcome IN ('allowed', 'allow', 'success', 'succeeded', 'ok', '200')
          AND event_ts >= ?
        """,
        (detail["source_ip"], detail["destination"], detail["first_seen"]),
    ).fetchone()
    detail["subsequent_allowed_count"] = int(allowed_row["allowed_count"] or 0)
    detail["subsequent_allowed_range"] = (
        (allowed_row["first_allowed_iso"], allowed_row["last_allowed_iso"])
        if detail["subsequent_allowed_count"] > 0
        else None
    )
    return detail


def list_malformed_entries(
    conn: sqlite3.Connection, selected_file: str | None = None, limit: int = 100
) -> list[dict[str, Any]]:
    """Fetch recent malformed/invalid log entries for diagnostic inspection."""
    if selected_file:
        rows = conn.execute(
            """
            SELECT * FROM malformed_entries
            WHERE file_path = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (selected_file, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT * FROM malformed_entries
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def list_malformed_entries_paginated(
    conn: sqlite3.Connection,
    selected_file: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """Query and paginate malformed/invalid log entries at the backend."""
    where_sql = "WHERE file_path = ?" if selected_file else ""
    params: tuple[Any, ...] = (selected_file,) if selected_file else ()
    total_items = int(
        conn.execute(
            f"SELECT COUNT(*) FROM malformed_entries {where_sql}", params
        ).fetchone()[0]
    )
    ps = max(1, int(page_size))
    total_pages = max(1, (total_items + ps - 1) // ps)
    cur_page = min(max(1, int(page)), total_pages)
    offset = (cur_page - 1) * ps

    rows = conn.execute(
        f"""
        SELECT * FROM malformed_entries
        {where_sql}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
        """,
        (*params, ps, offset),
    ).fetchall()
    return {
        "items": [dict(r) for r in rows],
        "page": cur_page,
        "page_size": ps,
        "total_items": total_items,
        "total_pages": total_pages,
    }


def get_distinct_rules_and_severities(
    conn: sqlite3.Connection,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Return available rule (id, name) pairs and severities seen in incidents."""
    rules = conn.execute(
        "SELECT DISTINCT rule_id, rule_name FROM incidents ORDER BY rule_name ASC"
    ).fetchall()
    sevs = conn.execute(
        "SELECT DISTINCT severity FROM incidents ORDER BY severity ASC"
    ).fetchall()
    return (
        [(r["rule_id"], r["rule_name"]) for r in rules],
        [s["severity"] for s in sevs],
    )
