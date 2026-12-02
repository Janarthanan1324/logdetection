"""Schema normalization separating raw connector records from detection rules."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from live_log_monitor.config import FieldMapping, extract_field, normalize_optional_str
from live_log_monitor.connectors import RawRecord
from live_log_monitor.locations import (
    UNKNOWN_LOCATION,
    normalize_location_label,
    parse_valid_coordinates,
)


def epoch_to_iso(epoch_ts: float) -> str:
    """Convert UTC epoch seconds to ISO-8601 UTC string."""
    return datetime.fromtimestamp(epoch_ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )


def parse_utc_timestamp(raw_ts: Any) -> tuple[float, str] | None:
    """Parse ISO-8601 or numeric UTC timestamp into (epoch_float, iso_utc_str)."""
    if raw_ts is None:
        return None
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        ts_val = float(raw_ts)
        if ts_val <= 0:
            return None
        return ts_val, epoch_to_iso(ts_val)
    text = str(raw_ts).strip()
    if not text:
        return None
    try:
        text_norm = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(text_norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        epoch = dt.timestamp()
        return epoch, epoch_to_iso(epoch)
    except ValueError:
        return None


def normalize_raw_record(
    record: RawRecord,
    field_mapping: FieldMapping,
) -> tuple[dict[str, Any] | None, tuple[str, str] | None]:
    """Validate and normalize one RawRecord into a canonical event dictionary."""
    if record.decode_error is not None:
        return None, record.decode_error

    payload = record.parsed_payload
    if payload is None:
        try:
            decoded = json.loads(record.raw_text)
        except json.JSONDecodeError as exc:
            return None, ("json_decode_error", f"{exc.msg} (pos {exc.pos})")
        if not isinstance(decoded, dict):
            return None, (
                "schema_validation_error",
                f"Expected JSON object, got {type(decoded).__name__}",
            )
        payload = decoded

    raw_ts = extract_field(payload, field_mapping.timestamp)
    parsed_ts = parse_utc_timestamp(raw_ts)
    if parsed_ts is None:
        return None, (
            "schema_validation_error",
            f"Missing or invalid timestamp field '{field_mapping.timestamp}'",
        )
    event_ts, event_ts_iso = parsed_ts

    raw_outcome = normalize_optional_str(extract_field(payload, field_mapping.outcome))
    if raw_outcome is None:
        return None, (
            "schema_validation_error",
            f"Missing required outcome field '{field_mapping.outcome}'",
        )

    raw_event_id = normalize_optional_str(extract_field(payload, field_mapping.event_id))
    if raw_event_id is None:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        raw_event_id = "auto-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]

    source_ip = (
        normalize_optional_str(extract_field(payload, field_mapping.source_ip))
        or UNKNOWN_LOCATION
    )
    raw_loc = normalize_optional_str(
        extract_field(payload, field_mapping.source_location)
    )
    source_location = normalize_location_label(raw_loc)
    is_unknown_loc = 1 if source_location == UNKNOWN_LOCATION else 0

    coords = parse_valid_coordinates(
        extract_field(payload, field_mapping.latitude),
        extract_field(payload, field_mapping.longitude),
    )
    latitude = coords[0] if coords is not None else None
    longitude = coords[1] if coords is not None else None

    destination = (
        normalize_optional_str(extract_field(payload, field_mapping.destination))
        or UNKNOWN_LOCATION
    )
    action = (
        normalize_optional_str(extract_field(payload, field_mapping.action))
        or UNKNOWN_LOCATION
    )

    return (
        {
            "event_id": raw_event_id,
            "event_ts": event_ts,
            "event_ts_iso": event_ts_iso,
            "source_id": record.source_id,
            "input_mode": record.input_mode,
            "source_ip": source_ip,
            "source_location": source_location,
            "is_unknown_location": is_unknown_loc,
            "latitude": latitude,
            "longitude": longitude,
            "destination": destination,
            "action": action,
            "outcome": raw_outcome.lower(),
            "file_path": record.file_path,
            "line_number": record.line_number,
            "record_index": record.record_index,
            "raw_json": record.raw_text,
        },
        None,
    )
