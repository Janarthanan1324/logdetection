"""Configuration management, source definitions, and configurable JSON field mapping."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config.json"

VALID_INPUT_MODES = ("jsonl", "json_array", "api_feed")


@dataclass(frozen=True)
class RuleConfig:
    """Versioned detection rule definition loaded from configuration."""

    rule_id: str
    name: str
    description: str
    match_outcomes: tuple[str, ...]
    threshold: int = 5
    window_seconds: int = 30
    severity: str = "High"
    group_by: tuple[str, ...] = ("source_ip", "destination")
    enabled: bool = True
    version: str = "1.0.0"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "RuleConfig":
        outcomes = raw.get("match_outcomes") or ["denied"]
        group_by = raw.get("group_by") or ["source_ip", "destination"]
        return cls(
            rule_id=str(raw["rule_id"]),
            name=str(raw.get("name") or raw["rule_id"]),
            description=str(raw.get("description") or ""),
            match_outcomes=tuple(str(v).strip().lower() for v in outcomes),
            threshold=max(1, int(raw.get("threshold", 5))),
            window_seconds=max(1, int(raw.get("window_seconds", 30))),
            severity=str(raw.get("severity") or "High"),
            group_by=tuple(str(g) for g in group_by),
            enabled=bool(raw.get("enabled", True)),
            version=str(raw.get("version") or "1.0.0"),
        )


@dataclass(frozen=True)
class FieldMapping:
    """Configurable mapping from canonical event fields to source JSON keys/paths."""

    event_id: str = "event_id"
    timestamp: str = "timestamp"
    source_ip: str = "source_ip"
    source_location: str = "source_location"
    destination: str = "destination_service"
    action: str = "action"
    outcome: str = "outcome"
    latitude: str = "latitude"
    longitude: str = "longitude"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "FieldMapping":
        return cls(
            event_id=str(raw.get("event_id", "event_id")),
            timestamp=str(raw.get("timestamp", "timestamp")),
            source_ip=str(raw.get("source_ip", "source_ip")),
            source_location=str(raw.get("source_location", "source_location")),
            destination=str(raw.get("destination", "destination_service")),
            action=str(raw.get("action", "action")),
            outcome=str(raw.get("outcome", "outcome")),
            latitude=str(raw.get("latitude", "latitude")),
            longitude=str(raw.get("longitude", "longitude")),
        )


@dataclass(frozen=True)
class SourceConfig:
    """Explicitly configured log ingestion source."""

    source_id: str
    name: str
    connector_type: str = "json_directory"
    input_mode: str = "jsonl"
    path: Path | None = None
    file_glob: str = "*.jsonl"
    enabled: bool = True
    partial_grace_seconds: float = 2.0
    max_file_bytes: int = 32 * 1024 * 1024
    feed_contract: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any], base_dir: Path) -> "SourceConfig":
        connector_type = str(raw.get("connector_type", "json_directory")).strip().lower()
        input_mode = str(
            raw.get("input_mode", "api_feed" if connector_type == "api_feed" else "jsonl")
        ).strip().lower()
        if input_mode not in VALID_INPUT_MODES:
            raise ValueError(
                f"Unsupported input_mode '{input_mode}'. Expected one of {VALID_INPUT_MODES}."
            )
        default_glob = "*.json" if input_mode == "json_array" else "*.jsonl"
        raw_path = raw.get("path") or raw.get("log_dir")
        resolved_path = resolve_path(raw_path, base_dir) if raw_path else None
        return cls(
            source_id=str(raw["source_id"]).strip(),
            name=str(raw.get("name") or raw["source_id"]).strip(),
            connector_type=connector_type,
            input_mode=input_mode,
            path=resolved_path,
            file_glob=str(raw.get("file_glob") or default_glob),
            enabled=bool(raw.get("enabled", True)),
            partial_grace_seconds=max(0.1, float(raw.get("partial_grace_seconds", 2.0))),
            max_file_bytes=max(1024, int(raw.get("max_file_bytes", 32 * 1024 * 1024))),
            feed_contract=dict(raw.get("feed_contract") or {}),
        )


@dataclass(frozen=True)
class AppConfig:
    """Full configuration for Live Log Monitor components."""

    app_name: str
    log_dir: Path
    db_path: Path
    file_glob: str
    timezone_display: str
    poll_interval_seconds: float
    read_chunk_bytes: int
    header_fingerprint_bytes: int
    dashboard_host: str
    dashboard_port: int
    refresh_interval_seconds: float
    files_per_page: int
    demo_host: str
    demo_port: int
    dashboard_url: str
    dashboard_window_name: str
    live_events_per_second: float
    field_mapping: FieldMapping
    rules: tuple[RuleConfig, ...] = field(default_factory=tuple)
    sources: tuple[SourceConfig, ...] = field(default_factory=tuple)
    incidents_per_page: int = 20
    freshness_live_seconds: float = 3.0
    freshness_delayed_seconds: float = 12.0
    dashboard_base_path: str = ""
    trusted_proxy_headers: bool = False
    allow_browser_import: bool = False

    def effective_sources(self) -> tuple[SourceConfig, ...]:
        """Return explicit sources or synthesize the default JSONL directory source."""
        if self.sources:
            return self.sources
        return (
            SourceConfig(
                source_id="default-jsonl",
                name="Local JSONL Directory",
                connector_type="json_directory",
                input_mode="jsonl",
                path=self.log_dir,
                file_glob=self.file_glob,
                enabled=True,
            ),
        )


def resolve_path(path_value: str | Path, base_dir: Path) -> Path:
    """Resolve relative paths relative to base_dir."""
    p = Path(path_value)
    return p if p.is_absolute() else (base_dir / p).resolve()


def validate_timezone_name(tz_name: str) -> str:
    """Validate an IANA timezone name or UTC; fall back to UTC if invalid."""
    cleaned = str(tz_name or "UTC").strip()
    if not cleaned or cleaned.upper() == "UTC":
        return "UTC"
    try:
        ZoneInfo(cleaned)
        return cleaned
    except ZoneInfoNotFoundError:
        return "UTC"


def extract_field(payload: dict[str, Any], path_expr: str) -> Any:
    """Extract a field from a parsed JSON object using dot-separated path lookup."""
    if not path_expr:
        return None
    if path_expr in payload:
        return payload[path_expr]
    current: Any = payload
    for part in path_expr.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def normalize_optional_str(value: Any) -> str | None:
    """Normalize optional string fields; blank or None becomes None."""
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def load_config(config_path: str | Path | None = None) -> AppConfig:
    """Load configuration from JSON file with optional environment overrides."""
    env_cfg = os.environ.get("LIVE_LOG_MONITOR_CONFIG")
    chosen_path = Path(config_path or env_cfg or DEFAULT_CONFIG_PATH).resolve()
    base_dir = chosen_path.parent if chosen_path.exists() else PROJECT_ROOT

    raw: dict[str, Any] = {}
    if chosen_path.exists():
        raw = json.loads(chosen_path.read_text(encoding="utf-8"))

    env_log_dir = os.environ.get("LLM_LOG_DIR")
    log_dir_raw = env_log_dir or raw.get("log_dir", "data/logs")
    db_path_raw = os.environ.get("LLM_DB_PATH") or raw.get("db_path", "data/monitor.db")
    resolved_log_dir = resolve_path(log_dir_raw, base_dir)
    file_glob = str(raw.get("file_glob", "*.jsonl"))

    collector_raw = raw.get("collector", {})
    dashboard_raw = raw.get("dashboard", {})
    demo_raw = raw.get("demo_source", {})

    rules_raw = raw.get("rules") or [
        {
            "rule_id": "repeated_access_denial",
            "name": "Repeated Access Denials",
            "version": "1.0.0",
            "description": (
                "Flags repeated denied access requests from the same source "
                "against the same destination service within a short time window."
            ),
            "match_outcomes": ["denied", "deny", "forbidden", "unauthorized", "rejected"],
            "threshold": 5,
            "window_seconds": 30,
            "severity": "High",
            "group_by": ["source_ip", "destination"],
            "enabled": True,
        }
    ]

    sources_list: list[SourceConfig] = []
    if raw.get("sources"):
        for s_raw in raw["sources"]:
            sc = SourceConfig.from_dict(s_raw, base_dir)
            if env_log_dir and sc.connector_type == "json_directory" and not sources_list:
                sc = SourceConfig(
                    source_id=sc.source_id,
                    name=sc.name,
                    connector_type=sc.connector_type,
                    input_mode=sc.input_mode,
                    path=resolved_log_dir,
                    file_glob=sc.file_glob,
                    enabled=sc.enabled,
                    partial_grace_seconds=sc.partial_grace_seconds,
                    max_file_bytes=sc.max_file_bytes,
                    feed_contract=sc.feed_contract,
                )
            sources_list.append(sc)
    else:
        sources_list.append(
            SourceConfig(
                source_id="default-jsonl",
                name="Local JSONL Directory",
                connector_type="json_directory",
                input_mode=str(raw.get("input_mode", "jsonl")).strip().lower(),
                path=resolved_log_dir,
                file_glob=file_glob,
                enabled=True,
            )
        )

    base_path = str(dashboard_raw.get("base_path", "")).strip()
    if base_path and not base_path.startswith("/"):
        base_path = "/" + base_path
    base_path = base_path.rstrip("/")

    return AppConfig(
        app_name=str(raw.get("app_name", "Live Log Monitor")),
        log_dir=resolved_log_dir,
        db_path=resolve_path(db_path_raw, base_dir),
        file_glob=file_glob,
        timezone_display=validate_timezone_name(raw.get("timezone_display", "UTC")),
        poll_interval_seconds=float(collector_raw.get("poll_interval_seconds", 0.1)),
        read_chunk_bytes=int(collector_raw.get("read_chunk_bytes", 65536)),
        header_fingerprint_bytes=int(collector_raw.get("header_fingerprint_bytes", 256)),
        dashboard_host=str(dashboard_raw.get("host", "127.0.0.1")),
        dashboard_port=int(dashboard_raw.get("port", 8501)),
        refresh_interval_seconds=float(dashboard_raw.get("refresh_interval_seconds", 0.15)),
        files_per_page=max(5, int(dashboard_raw.get("files_per_page", 15))),
        demo_host=str(demo_raw.get("host", "127.0.0.1")),
        demo_port=int(demo_raw.get("port", 8502)),
        dashboard_url=str(demo_raw.get("dashboard_url", "http://127.0.0.1:8501")),
        dashboard_window_name=str(
            demo_raw.get("dashboard_window_name", "live_log_monitor_dashboard")
        ),
        live_events_per_second=float(demo_raw.get("live_events_per_second", 4.0)),
        field_mapping=FieldMapping.from_dict(raw.get("field_mapping", {})),
        rules=tuple(RuleConfig.from_dict(r) for r in rules_raw),
        sources=tuple(sources_list),
        incidents_per_page=max(5, int(dashboard_raw.get("incidents_per_page", 20))),
        freshness_live_seconds=max(0.5, float(dashboard_raw.get("freshness_live_seconds", 3.0))),
        freshness_delayed_seconds=max(
            2.0, float(dashboard_raw.get("freshness_delayed_seconds", 12.0))
        ),
        dashboard_base_path=base_path,
        trusted_proxy_headers=bool(dashboard_raw.get("trusted_proxy_headers", False)),
        allow_browser_import=bool(dashboard_raw.get("allow_browser_import", False)),
    )
