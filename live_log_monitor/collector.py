"""Read-only monitoring collector orchestrating connectors, normalization, persistence, and rule detection."""

from __future__ import annotations

import os
import sqlite3
import time
from typing import Any

from live_log_monitor.config import AppConfig
from live_log_monitor.connectors import (
    BaseLogConnector,
    FileCheckpoint,
    JsonDirectoryConnector,
    build_connectors,
    sha256_bytes,
)
from live_log_monitor.db import (
    epoch_to_iso,
    get_connection,
    init_db,
    utc_now_epoch,
)
from live_log_monitor.detector import evaluate_rules_for_groups, group_values_for_event
from live_log_monitor.normalizer import normalize_raw_record, parse_utc_timestamp

__all__ = ["LogCollector", "parse_utc_timestamp"]


class LogCollector:
    """Incremental, read-only log collector orchestrating decoupled connectors and rule evaluation."""

    def __init__(
        self,
        config: AppConfig,
        connectors: list[BaseLogConnector] | None = None,
    ) -> None:
        self.config = config
        init_db(self.config.db_path)
        self.conn = get_connection(self.config.db_path, readonly=False)
        self.connectors: list[BaseLogConnector] = (
            list(connectors) if connectors is not None else build_connectors(config)
        )
        self._startup_recovered = False

    def close(self) -> None:
        """Mark collector stopped cleanly and close SQLite connection."""
        try:
            now = utc_now_epoch()
            self.conn.execute(
                "UPDATE collector_health SET status = 'stopped', last_heartbeat = ?, last_heartbeat_iso = ? WHERE id = 1",
                (now, epoch_to_iso(now)),
            )
        except sqlite3.Error:
            pass
        finally:
            self.conn.close()

    def _load_checkpoints_by_source(self) -> dict[str, dict[str, FileCheckpoint]]:
        rows = self.conn.execute("SELECT * FROM file_offsets").fetchall()
        grouped: dict[str, dict[str, FileCheckpoint]] = {}
        for r in rows:
            cp = FileCheckpoint(
                source_id=str(r["source_id"]),
                file_path=str(r["file_path"]),
                input_mode=str(r["input_mode"]),
                file_uid=str(r["file_uid"]),
                header_hash=str(r["header_hash"]),
                content_sha256=str(r["content_sha256"] or ""),
                byte_offset=int(r["byte_offset"]),
                line_number=int(r["line_number"] or 0),
                record_index=int(r["record_index"] or 0),
                last_file_size=int(r["last_file_size"]),
                last_mtime_ns=int(r["last_mtime_ns"]),
                status=str(r["status"] or "active"),
                first_partial_at=float(r["first_partial_at"])
                if r["first_partial_at"] is not None
                else None,
                updated_at=float(r["updated_at"]),
            )
            grouped.setdefault(cp.source_id, {})[cp.file_path] = cp
        return grouped

    def poll_once(self, max_bytes_per_file: int = 4 * 1024 * 1024) -> dict[str, Any]:
        """Poll all configured connectors incrementally and run versioned rule detection."""
        t_start = time.perf_counter()
        checkpoints_by_source = self._load_checkpoints_by_source()
        now = utc_now_epoch()
        now_iso = epoch_to_iso(now)

        poll_results = []
        for connector in self.connectors:
            if isinstance(connector, JsonDirectoryConnector):
                connector.max_bytes_per_file = max_bytes_per_file
            src_cp = checkpoints_by_source.get(connector.source.source_id, {})
            poll_results.append(connector.poll(src_cp, now))

        new_valid_events = 0
        new_malformed = 0
        new_duplicates = 0
        new_incidents = 0
        total_backlog_bytes = 0
        total_pending_records = 0
        total_watched_files = 0
        global_last_event_epoch: float | None = None
        live_lag_samples_ms: list[float] = []

        candidate_groups: dict[str, set[tuple[str, ...]]] = {}
        active_rules_by_outcome: dict[str, list[Any]] = {}
        for r in self.config.rules:
            if r.enabled and r.match_outcomes:
                for outc in r.match_outcomes:
                    active_rules_by_outcome.setdefault(outc, []).append(r)

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            if not self._startup_recovered:
                recovered = evaluate_rules_for_groups(
                    self.conn, self.config.rules, candidate_groups=None
                )
                new_incidents += len(recovered)
                self._startup_recovered = True

            for res in poll_results:
                src_valid = 0
                src_malformed = 0
                src_duplicates = 0
                src_last_event_ts: float | None = None
                src_lag_samples_ms: list[float] = []

                total_backlog_bytes += int(res.backlog_bytes)
                total_pending_records += int(res.pending_records)
                total_watched_files += int(res.discovered_files)

                for rec in res.records:
                    parsed_ev, err = normalize_raw_record(
                        rec, self.config.field_mapping
                    )
                    if err is not None:
                        err_type, err_detail = err
                        raw_hash = sha256_bytes(rec.raw_text.encode("utf-8"))
                        cur = self.conn.execute(
                            """
                            INSERT OR IGNORE INTO malformed_entries (
                                source_id, input_mode, file_path, line_number, record_index,
                                position_key, byte_offset, raw_hash, error_type,
                                error_detail, raw_line, detected_at, detected_at_iso
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rec.source_id,
                                rec.input_mode,
                                rec.file_path,
                                rec.line_number,
                                rec.record_index,
                                rec.position_key,
                                rec.byte_offset,
                                raw_hash,
                                err_type,
                                err_detail,
                                rec.raw_text[:4000],
                                now,
                                now_iso,
                            ),
                        )
                        if cur.rowcount > 0:
                            src_malformed += 1
                            new_malformed += 1
                        continue

                    assert parsed_ev is not None
                    cur = self.conn.execute(
                        """
                        INSERT OR IGNORE INTO events (
                            event_id, event_ts, event_ts_iso, source_id, input_mode,
                            source_ip, source_location, is_unknown_location,
                            latitude, longitude, destination, action, outcome,
                            file_path, line_number, record_index, raw_json,
                            ingested_at, ingested_at_iso
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            parsed_ev["event_id"],
                            parsed_ev["event_ts"],
                            parsed_ev["event_ts_iso"],
                            parsed_ev["source_id"],
                            parsed_ev["input_mode"],
                            parsed_ev["source_ip"],
                            parsed_ev["source_location"],
                            parsed_ev["is_unknown_location"],
                            parsed_ev["latitude"],
                            parsed_ev["longitude"],
                            parsed_ev["destination"],
                            parsed_ev["action"],
                            parsed_ev["outcome"],
                            parsed_ev["file_path"],
                            parsed_ev["line_number"],
                            parsed_ev["record_index"],
                            parsed_ev["raw_json"],
                            now,
                            now_iso,
                        ),
                    )
                    if cur.rowcount == 0:
                        src_duplicates += 1
                        new_duplicates += 1
                    else:
                        src_valid += 1
                        new_valid_events += 1
                        ev_ts = float(parsed_ev["event_ts"])
                        if src_last_event_ts is None or ev_ts > src_last_event_ts:
                            src_last_event_ts = ev_ts
                        if global_last_event_epoch is None or ev_ts > global_last_event_epoch:
                            global_last_event_epoch = ev_ts
                        lag_sec = now - ev_ts
                        if 0.0 <= lag_sec <= 60.0:
                            lag_ms = round(lag_sec * 1000.0, 2)
                            src_lag_samples_ms.append(lag_ms)
                            live_lag_samples_ms.append(lag_ms)

                        matching_rules = active_rules_by_outcome.get(
                            parsed_ev["outcome"], ()
                        )
                        for r in matching_rules:
                            candidate_groups.setdefault(r.rule_id, set()).add(
                                group_values_for_event(r, parsed_ev)
                            )

                for cp in res.updated_checkpoints:
                    self.conn.execute(
                        """
                        INSERT INTO file_offsets (
                            source_id, file_path, input_mode, file_uid, header_hash,
                            content_sha256, byte_offset, line_number, record_index,
                            last_file_size, last_mtime_ns, status, first_partial_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(source_id, file_path) DO UPDATE SET
                            input_mode = excluded.input_mode,
                            file_uid = excluded.file_uid,
                            header_hash = excluded.header_hash,
                            content_sha256 = excluded.content_sha256,
                            byte_offset = excluded.byte_offset,
                            line_number = excluded.line_number,
                            record_index = excluded.record_index,
                            last_file_size = excluded.last_file_size,
                            last_mtime_ns = excluded.last_mtime_ns,
                            status = excluded.status,
                            first_partial_at = excluded.first_partial_at,
                            updated_at = excluded.updated_at
                        """,
                        (
                            cp.source_id,
                            cp.file_path,
                            cp.input_mode,
                            cp.file_uid,
                            cp.header_hash,
                            cp.content_sha256,
                            cp.byte_offset,
                            cp.line_number,
                            cp.record_index,
                            cp.last_file_size,
                            cp.last_mtime_ns,
                            cp.status,
                            cp.first_partial_at,
                            cp.updated_at,
                        ),
                    )

                src_processed_total = int(
                    self.conn.execute(
                        "SELECT COUNT(*) FROM events WHERE source_id = ?",
                        (res.source_id,),
                    ).fetchone()[0]
                )
                src_invalid_total = int(
                    self.conn.execute(
                        "SELECT COUNT(*) FROM malformed_entries WHERE source_id = ?",
                        (res.source_id,),
                    ).fetchone()[0]
                )
                src_avg_lag = (
                    round(sum(src_lag_samples_ms) / len(src_lag_samples_ms), 2)
                    if src_lag_samples_ms
                    else None
                )
                self.conn.execute(
                    """
                    INSERT INTO source_health (
                        source_id, source_name, connector_type, input_mode, location_label,
                        status, status_detail, last_successful_read, last_successful_read_iso,
                        last_event_at, last_event_at_iso, discovered_files,
                        processed_records, invalid_records, duplicate_records,
                        pending_records, backlog_bytes, last_poll_ms,
                        recent_ingest_latency_ms, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(source_id) DO UPDATE SET
                        source_name = excluded.source_name,
                        connector_type = excluded.connector_type,
                        input_mode = excluded.input_mode,
                        location_label = excluded.location_label,
                        status = excluded.status,
                        status_detail = excluded.status_detail,
                        last_successful_read = COALESCE(excluded.last_successful_read, source_health.last_successful_read),
                        last_successful_read_iso = COALESCE(excluded.last_successful_read_iso, source_health.last_successful_read_iso),
                        last_event_at = COALESCE(excluded.last_event_at, source_health.last_event_at),
                        last_event_at_iso = COALESCE(excluded.last_event_at_iso, source_health.last_event_at_iso),
                        discovered_files = excluded.discovered_files,
                        processed_records = excluded.processed_records,
                        invalid_records = excluded.invalid_records,
                        duplicate_records = source_health.duplicate_records + excluded.duplicate_records,
                        pending_records = excluded.pending_records,
                        backlog_bytes = excluded.backlog_bytes,
                        last_poll_ms = excluded.last_poll_ms,
                        recent_ingest_latency_ms = COALESCE(excluded.recent_ingest_latency_ms, source_health.recent_ingest_latency_ms),
                        updated_at = excluded.updated_at
                    """,
                    (
                        res.source_id,
                        res.source_name,
                        res.connector_type,
                        res.input_mode,
                        res.location_label,
                        res.status,
                        res.status_detail,
                        res.last_successful_read,
                        epoch_to_iso(res.last_successful_read)
                        if res.last_successful_read
                        else None,
                        src_last_event_ts,
                        epoch_to_iso(src_last_event_ts) if src_last_event_ts else None,
                        res.discovered_files,
                        src_processed_total,
                        src_invalid_total,
                        src_duplicates,
                        res.pending_records,
                        res.backlog_bytes,
                        res.poll_duration_ms,
                        src_avg_lag,
                        now,
                    ),
                )

            if candidate_groups:
                created = evaluate_rules_for_groups(
                    self.conn, self.config.rules, candidate_groups=candidate_groups
                )
                new_incidents += len(created)

            poll_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            global_avg_lag = (
                round(sum(live_lag_samples_ms) / len(live_lag_samples_ms), 2)
                if live_lag_samples_ms
                else None
            )

            changed = (new_valid_events + new_malformed + new_incidents) > 0
            total_valid = int(
                self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            )
            total_inc = int(
                self.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            )
            total_mal = int(
                self.conn.execute("SELECT COUNT(*) FROM malformed_entries").fetchone()[0]
            )

            self.conn.execute(
                """
                UPDATE collector_health
                SET status = 'running',
                    pid = ?,
                    started_at = COALESCE(started_at, ?),
                    last_heartbeat = ?,
                    last_heartbeat_iso = ?,
                    last_event_at = COALESCE(?, last_event_at),
                    last_event_at_iso = COALESCE(?, last_event_at_iso),
                    watched_files_count = ?,
                    total_valid_events = ?,
                    total_incidents = ?,
                    total_malformed_entries = ?,
                    total_duplicate_events = total_duplicate_events + ?,
                    pending_records = ?,
                    backlog_bytes = ?,
                    last_poll_duration_ms = ?,
                    recent_ingest_latency_ms = COALESCE(?, recent_ingest_latency_ms),
                    data_version = data_version + ?
                WHERE id = 1
                """,
                (
                    os.getpid(),
                    now,
                    now,
                    now_iso,
                    global_last_event_epoch,
                    epoch_to_iso(global_last_event_epoch)
                    if global_last_event_epoch
                    else None,
                    total_watched_files,
                    total_valid,
                    total_inc,
                    total_mal,
                    new_duplicates,
                    total_pending_records,
                    total_backlog_bytes,
                    poll_ms,
                    global_avg_lag,
                    1 if changed else 0,
                ),
            )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

        return {
            "new_valid_events": new_valid_events,
            "new_malformed": new_malformed,
            "new_duplicates": new_duplicates,
            "new_incidents": new_incidents,
            "backlog_bytes": total_backlog_bytes,
            "pending_records": total_pending_records,
            "poll_duration_ms": poll_ms,
        }

    def run_forever(self, stop_event: Any | None = None) -> None:
        """Continuously poll configured sources until stop_event is set or KeyboardInterrupt."""
        poll_interval = max(0.02, self.config.poll_interval_seconds)
        try:
            while stop_event is None or not stop_event.is_set():
                stats = self.poll_once()
                if stats["backlog_bytes"] > 0:
                    continue
                time.sleep(poll_interval)
        except KeyboardInterrupt:
            pass
        finally:
            self.close()
