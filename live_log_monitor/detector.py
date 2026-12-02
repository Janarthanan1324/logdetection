"""Versioned rule engine and evidence-accurate incident explanation generator."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from live_log_monitor.config import RuleConfig
from live_log_monitor.db import epoch_to_iso, format_readable_utc, utc_now_epoch
from live_log_monitor.locations import UNKNOWN_LOCATION

_NUMBER_WORDS = {
    1: "One",
    2: "Two",
    3: "Three",
    4: "Four",
    5: "Five",
    6: "Six",
    7: "Seven",
    8: "Eight",
    9: "Nine",
    10: "Ten",
}


def _count_word(n: int) -> str:
    return _NUMBER_WORDS.get(n, str(n))


def _format_source_phrase(source_location: str, source_ip: str) -> str:
    if source_location == UNKNOWN_LOCATION:
        return (
            f"an Unknown source location "
            f"(IP {source_ip}; location missing in logs and not inferred from IP)"
        )
    cleaned = source_location
    if cleaned.lower().startswith("simulated:"):
        cleaned = cleaned[len("simulated:") :].strip()
        return f"the simulated {cleaned} source ({source_ip})"
    return f"the {cleaned} source ({source_ip})"


def format_evidence_ref(ev: dict[str, Any]) -> str:
    """Return exact verifiable file + line/record position reference."""
    fp = str(ev["file_path"])
    if ev.get("line_number") is not None:
        return f"{fp}:line {int(ev['line_number'])}"
    if ev.get("record_index") is not None:
        return f"{fp}:record #{int(ev['record_index'])}"
    return fp


def build_incident_explanation(
    rule: RuleConfig,
    window_events: list[dict[str, Any]],
) -> tuple[str, dict[str, str]]:
    """Build factual summary and structured explanation from observed fields and rule version."""
    observed = len(window_events)
    count_title = _count_word(observed)
    count_lower = count_title.lower()

    first_ev = window_events[0]
    last_ev = window_events[-1]

    source_ip = str(first_ev["source_ip"])
    source_loc = str(first_ev["source_location"])
    destination = str(first_ev["destination"])
    first_ts = float(first_ev["event_ts"])
    last_ts = float(last_ev["event_ts"])
    span_seconds = max(0.0, last_ts - first_ts)

    distinct_files = sorted({str(ev["file_path"]) for ev in window_events})
    file_refs = ", ".join(format_evidence_ref(ev) for ev in window_events)

    actions_known = sorted(
        {
            str(ev["action"])
            for ev in window_events
            if ev.get("action") and str(ev["action"]).lower() != "unknown"
        }
    )
    actions_str = ", ".join(actions_known) if actions_known else UNKNOWN_LOCATION

    outcomes = sorted({str(ev["outcome"]).lower() for ev in window_events})
    outcomes_str = ", ".join(outcomes)

    source_phrase = _format_source_phrase(source_loc, source_ip)
    first_readable = format_readable_utc(first_ts)
    last_readable = format_readable_utc(last_ts)

    summary = (
        f"{count_title} access denials were recorded from {source_phrase} "
        f"to {destination} within {span_seconds:.1f}s."
    )

    observed_facts = (
        f"{count_title} access denials (recorded outcome(s): {outcomes_str}) were recorded "
        f"from {source_phrase} to {destination} between {first_readable} and {last_readable} "
        f"(elapsed span: {span_seconds:.1f}s)."
    )

    possible_interpretation = (
        "This pattern may indicate repeated attempts to access a restricted service, "
        "automated credential/token probing, or a misconfigured client retrying failed requests."
    )

    outcome_established = (
        f"The selected evidence contains no successful access event "
        f"(all {count_lower} recorded entries had outcome: {outcomes_str}; "
        f"no evidence of successful access)."
    )

    q1 = (
        f"Origin: {source_phrase}. "
        f"Destination service: {destination}. "
        f"Evidence file(s): {', '.join(distinct_files)} ({file_refs})."
    )

    q2 = (
        f"{observed_facts} "
        f"Rule '{rule.name}' ({rule.rule_id} v{rule.version}) triggered because "
        f"{observed} qualifying events grouped by {', '.join(rule.group_by)} "
        f"met the configured threshold of {rule.threshold} within {rule.window_seconds} seconds. "
        f"Observed actions in chronological order: {', '.join(str(e['action']) for e in window_events)}."
    )

    missing_parts = [
        "request payload or target path parameters",
        "authentication credential/mechanism details",
        "client software or user-agent context",
    ]
    if source_loc == UNKNOWN_LOCATION:
        missing_parts.append("source geographic location label")
    if not actions_known:
        missing_parts.append("specific request action")

    q3 = (
        f"Possible interpretation: {possible_interpretation} "
        f"Intent: {UNKNOWN_LOCATION} — logs contain only event header fields and lack {', '.join(missing_parts)}. "
        f"Method beyond logged action ({actions_str}): {UNKNOWN_LOCATION}. "
        f"Recorded outcome scope: {outcome_established}"
    )

    return summary, {
        "observed_facts": observed_facts,
        "possible_interpretation": possible_interpretation,
        "outcome_established": outcome_established,
        "rule_reference": (
            f"{rule.name} ({rule.rule_id} v{rule.version}) — "
            f"threshold {rule.threshold} within {rule.window_seconds}s"
        ),
        "q1_origin_target_evidence": q1,
        "q2_sequence_and_detection": q2,
        "q3_security_concern_and_access": q3,
        "intent": f"{UNKNOWN_LOCATION} (no payload, user intent, or session rationale in logs)",
        "method": (
            f"{UNKNOWN_LOCATION} beyond logged action(s): {actions_str} "
            "(authentication mechanism and client details missing)"
        ),
    }


def _compute_incident_uid(rule_id: str, event_ids: list[str]) -> str:
    joined = "|".join([rule_id, *event_ids])
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:12].upper()
    return f"INC-{digest}"


def group_values_for_event(rule: RuleConfig, ev: dict[str, Any]) -> tuple[str, ...]:
    """Compute grouping key tuple for an event under the given rule."""
    vals: list[str] = []
    for field in rule.group_by:
        if field in ("source", "source_ip"):
            sip = str(ev.get("source_ip") or UNKNOWN_LOCATION)
            if sip == UNKNOWN_LOCATION:
                sloc = str(ev.get("source_location") or UNKNOWN_LOCATION)
                vals.append(f"loc:{sloc}" if sloc != UNKNOWN_LOCATION else UNKNOWN_LOCATION)
            else:
                vals.append(sip)
        else:
            vals.append(str(ev.get(field) or UNKNOWN_LOCATION))
    return tuple(vals)


def evaluate_rules_for_groups(
    conn: sqlite3.Connection,
    rules: tuple[RuleConfig, ...],
    candidate_groups: dict[str, set[tuple[str, ...]]] | None = None,
) -> list[dict[str, Any]]:
    """Evaluate configured versioned rules on unconsumed qualifying events."""
    created_incidents: list[dict[str, Any]] = []

    for rule in rules:
        if not rule.enabled or not rule.match_outcomes:
            continue

        outcomes_ph = ", ".join("?" for _ in rule.match_outcomes)
        rows = conn.execute(
            f"""
            SELECT e.*
            FROM events e
            WHERE LOWER(e.outcome) IN ({outcomes_ph})
              AND NOT EXISTS (
                  SELECT 1 FROM incident_evidence ie
                  WHERE ie.rule_id = ? AND ie.event_id = e.event_id
              )
            ORDER BY e.event_ts ASC, e.id ASC
            """,
            (*rule.match_outcomes, rule.rule_id),
        ).fetchall()

        if not rows:
            continue

        grouped: dict[tuple[str, ...], list[dict[str, Any]]] = {}
        allowed_groups = candidate_groups.get(rule.rule_id) if candidate_groups else None

        for r in rows:
            ev = dict(r)
            gkey = group_values_for_event(rule, ev)
            if (
                UNKNOWN_LOCATION in gkey
                and ev.get("source_ip") == UNKNOWN_LOCATION
                and ev.get("source_location") == UNKNOWN_LOCATION
            ):
                continue
            if allowed_groups is not None and gkey not in allowed_groups:
                continue
            grouped.setdefault(gkey, []).append(ev)

        for _gkey, evs in grouped.items():
            idx = 0
            n = len(evs)
            while idx + rule.threshold <= n:
                window = evs[idx : idx + rule.threshold]
                span = float(window[-1]["event_ts"]) - float(window[0]["event_ts"])
                if span <= float(rule.window_seconds):
                    created = _create_incident_record(conn, rule, window)
                    if created is not None:
                        created_incidents.append(created)
                    idx += rule.threshold
                else:
                    idx += 1

    return created_incidents


def _create_incident_record(
    conn: sqlite3.Connection,
    rule: RuleConfig,
    window_events: list[dict[str, Any]],
) -> dict[str, Any] | None:
    event_ids = [str(ev["event_id"]) for ev in window_events]
    incident_uid = _compute_incident_uid(rule.rule_id, event_ids)

    existing = conn.execute(
        "SELECT id FROM incidents WHERE incident_uid = ?", (incident_uid,)
    ).fetchone()
    if existing is not None:
        return None

    first_ev = window_events[0]
    last_ev = window_events[-1]
    detected_at = utc_now_epoch()
    detected_at_iso = epoch_to_iso(detected_at)

    distinct_files = sorted({str(ev["file_path"]) for ev in window_events})
    distinct_sources = sorted({str(ev.get("source_id") or "default-jsonl") for ev in window_events})
    primary_file = str(last_ev["file_path"])
    summary, explanation = build_incident_explanation(rule, window_events)

    cur = conn.execute(
        """
        INSERT INTO incidents (
            incident_uid, rule_id, rule_name, rule_version, severity,
            threshold, window_seconds, observed_count,
            source_ip, source_location, is_unknown_location,
            destination, primary_file_path, file_paths_json, source_ids_json,
            first_seen, first_seen_iso, last_seen, last_seen_iso,
            detected_at, detected_at_iso, summary, explanation_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident_uid,
            rule.rule_id,
            rule.name,
            rule.version,
            rule.severity,
            rule.threshold,
            rule.window_seconds,
            len(window_events),
            str(first_ev["source_ip"]),
            str(first_ev["source_location"]),
            int(first_ev["is_unknown_location"]),
            str(first_ev["destination"]),
            primary_file,
            json.dumps(distinct_files),
            json.dumps(distinct_sources),
            float(first_ev["event_ts"]),
            str(first_ev["event_ts_iso"]),
            float(last_ev["event_ts"]),
            str(last_ev["event_ts_iso"]),
            detected_at,
            detected_at_iso,
            summary,
            json.dumps(explanation),
        ),
    )
    incident_row_id = int(cur.lastrowid)

    for order_idx, ev in enumerate(window_events, start=1):
        conn.execute(
            """
            INSERT INTO incident_evidence (
                incident_id, rule_id, event_row_id, event_id,
                seq_order, source_id, input_mode, file_path,
                line_number, record_index, event_ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_row_id,
                rule.rule_id,
                int(ev["id"]),
                str(ev["event_id"]),
                order_idx,
                str(ev.get("source_id") or "default-jsonl"),
                str(ev.get("input_mode") or "jsonl"),
                str(ev["file_path"]),
                ev.get("line_number"),
                ev.get("record_index"),
                float(ev["event_ts"]),
            ),
        )

    return {
        "id": incident_row_id,
        "incident_uid": incident_uid,
        "rule_id": rule.rule_id,
        "rule_version": rule.version,
        "detected_at": detected_at,
        "last_seen": float(last_ev["event_ts"]),
        "observed_count": len(window_events),
    }
