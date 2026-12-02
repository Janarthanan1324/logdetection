"""Read-only input connectors separating source I/O from normalization and rule detection."""

from __future__ import annotations

import hashlib
import json
import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable

from live_log_monitor.config import AppConfig, SourceConfig

if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _KERNEL32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    _KERNEL32.CreateFileW.restype = wintypes.HANDLE
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
else:  # pragma: no cover
    _KERNEL32 = None
    _INVALID_HANDLE_VALUE = None


def open_readonly_shared(file_path: Path) -> BinaryIO:
    """Open a file read-only with FILE_SHARE_DELETE on Windows so log rotation never hits WinError 32."""
    if os.name == "nt" and _KERNEL32 is not None:
        handle = _KERNEL32.CreateFileW(
            str(file_path),
            0x80000000,  # GENERIC_READ
            0x00000001 | 0x00000002 | 0x00000004,  # SHARE_READ | SHARE_WRITE | SHARE_DELETE
            None,
            3,  # OPEN_EXISTING
            0x80,  # FILE_ATTRIBUTE_NORMAL
            None,
        )
        if handle == _INVALID_HANDLE_VALUE or handle is None:
            raise ctypes.WinError(ctypes.get_last_error())
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        return os.fdopen(fd, "rb")
    return file_path.open("rb")


@dataclass(frozen=True)
class RawRecord:
    """Standardized input record emitted by any connector before normalization/detection."""

    source_id: str
    input_mode: str
    file_path: str
    line_number: int | None
    record_index: int | None
    byte_offset: int
    raw_text: str
    parsed_payload: dict[str, Any] | None = None
    decode_error: tuple[str, str] | None = None

    @property
    def position_key(self) -> str:
        """Stable position identifier for SQLite deduplication of malformed entries."""
        if self.line_number is not None:
            return f"line:{self.line_number}"
        if self.record_index is not None:
            return f"idx:{self.record_index}"
        return "file"


@dataclass
class FileCheckpoint:
    """Persisted incremental progress and fingerprint for a tracked file or stream."""

    source_id: str
    file_path: str
    input_mode: str
    file_uid: str
    header_hash: str
    content_sha256: str = ""
    byte_offset: int = 0
    line_number: int = 0
    record_index: int = 0
    last_file_size: int = 0
    last_mtime_ns: int = 0
    status: str = "active"
    first_partial_at: float | None = None
    updated_at: float = 0.0


@dataclass
class SourcePollResult:
    """Output and health telemetry returned by a single connector poll cycle."""

    source_id: str
    source_name: str
    connector_type: str
    input_mode: str
    location_label: str
    status: str  # healthy | reading | unavailable | error
    status_detail: str
    discovered_files: int = 0
    records: list[RawRecord] = field(default_factory=list)
    updated_checkpoints: list[FileCheckpoint] = field(default_factory=list)
    backlog_bytes: int = 0
    pending_records: int = 0
    last_successful_read: float | None = None
    poll_duration_ms: float = 0.0


def file_uid_from_stat(stat_result: os.stat_result) -> str:
    return f"{getattr(stat_result, 'st_dev', 0)}:{getattr(stat_result, 'st_ino', 0)}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_prefix_hash(file_path: Path, length: int) -> tuple[int, str]:
    if length <= 0:
        return 0, ""
    with open_readonly_shared(file_path) as fh:
        prefix = fh.read(length)
    return len(prefix), sha256_bytes(prefix)


class BaseLogConnector(ABC):
    """Abstract base class for read-only log source connectors."""

    def __init__(self, source: SourceConfig) -> None:
        self.source = source

    @abstractmethod
    def poll(
        self, checkpoints: dict[str, FileCheckpoint], now: float
    ) -> SourcePollResult:
        """Read newly available records incrementally and report source health."""


class JsonDirectoryConnector(BaseLogConnector):
    """Configurable read-only connector for an owner-approved log directory.

    Explicitly supports:
      - ``jsonl``: append-only JSON Lines files
      - ``json_array``: completed JSON array files (``[...]``)
    """

    def __init__(
        self,
        source: SourceConfig,
        *,
        header_fingerprint_bytes: int = 256,
        max_bytes_per_file: int = 4 * 1024 * 1024,
    ) -> None:
        super().__init__(source)
        self.header_fingerprint_bytes = header_fingerprint_bytes
        self.max_bytes_per_file = max_bytes_per_file

    def _discover_files(self, log_dir: Path) -> list[Path]:
        files = [p for p in log_dir.rglob(self.source.file_glob) if p.is_file()]
        files.sort(key=lambda p: p.relative_to(log_dir).as_posix())
        return files

    def poll(
        self, checkpoints: dict[str, FileCheckpoint], now: float
    ) -> SourcePollResult:
        t0 = time.perf_counter()
        log_dir = self.source.path
        loc_label = str(log_dir) if log_dir is not None else "Unconfigured"

        if log_dir is None or not log_dir.exists() or not log_dir.is_dir():
            return SourcePollResult(
                source_id=self.source.source_id,
                source_name=self.source.name,
                connector_type=self.source.connector_type,
                input_mode=self.source.input_mode,
                location_label=loc_label,
                status="unavailable",
                status_detail="Configured log directory does not exist or is not accessible",
                discovered_files=0,
                last_successful_read=None,
                poll_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        try:
            files = self._discover_files(log_dir)
        except OSError as exc:
            return SourcePollResult(
                source_id=self.source.source_id,
                source_name=self.source.name,
                connector_type=self.source.connector_type,
                input_mode=self.source.input_mode,
                location_label=loc_label,
                status="unavailable",
                status_detail=f"Cannot list log directory: {exc}",
                discovered_files=0,
                last_successful_read=None,
                poll_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        if self.source.input_mode == "json_array":
            result = self._poll_json_arrays(log_dir, files, checkpoints, now)
        else:
            result = self._poll_jsonl(log_dir, files, checkpoints, now)

        result.poll_duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return result

    def _resolve_jsonl_state(
        self,
        log_dir: Path,
        rel_path: str,
        abs_path: Path,
        stat_res: os.stat_result,
        checkpoints: dict[str, FileCheckpoint],
    ) -> tuple[int, int, str, str]:
        f_uid = file_uid_from_stat(stat_res)
        file_size = int(stat_res.st_size)
        fp_max = self.header_fingerprint_bytes
        existing = checkpoints.get(rel_path)

        if existing is not None:
            saved_offset = int(existing.byte_offset)
            saved_line = int(existing.line_number)
            saved_uid = str(existing.file_uid)
            saved_hash_spec = str(existing.header_hash)

            if ":" in saved_hash_spec:
                len_str, saved_hash = saved_hash_spec.split(":", 1)
                saved_hlen = int(len_str)
            else:
                saved_hlen = 0
                saved_hash = ""

            if file_size < saved_offset:
                plen, phash = read_prefix_hash(abs_path, min(fp_max, file_size))
                return 0, 0, f_uid, f"{plen}:{phash}"

            if saved_hlen > 0 and file_size >= saved_hlen:
                _, cur_prefix_hash = read_prefix_hash(abs_path, saved_hlen)
                if cur_prefix_hash != saved_hash:
                    plen, phash = read_prefix_hash(abs_path, min(fp_max, file_size))
                    return 0, 0, f_uid, f"{plen}:{phash}"

            if saved_uid != f_uid and saved_offset > 0 and saved_hlen == 0:
                plen, phash = read_prefix_hash(abs_path, min(fp_max, file_size))
                return 0, 0, f_uid, f"{plen}:{phash}"

            if saved_hlen < fp_max and file_size > saved_hlen:
                plen, phash = read_prefix_hash(abs_path, min(fp_max, file_size))
                new_hash_spec = f"{plen}:{phash}"
            else:
                new_hash_spec = saved_hash_spec

            return saved_offset, saved_line, f_uid, new_hash_spec

        plen, phash = read_prefix_hash(abs_path, min(fp_max, file_size))
        cur_hash_spec = f"{plen}:{phash}"
        for old_path, old_state in checkpoints.items():
            if old_path == rel_path:
                continue
            if str(old_state.file_uid) == f_uid and f_uid != "0:0":
                old_hlen = 0
                old_hash = ""
                if ":" in str(old_state.header_hash):
                    l_s, old_hash = str(old_state.header_hash).split(":", 1)
                    old_hlen = int(l_s)
                if old_hlen == 0 or file_size < old_hlen:
                    continue
                _, cmp_hash = read_prefix_hash(abs_path, old_hlen)
                if cmp_hash != old_hash:
                    continue

                old_abs = log_dir / old_path
                old_replaced = not old_abs.exists()
                if not old_replaced:
                    try:
                        old_st = old_abs.stat()
                        if file_uid_from_stat(old_st) != f_uid:
                            old_replaced = True
                        elif int(old_st.st_size) < old_hlen:
                            old_replaced = True
                        else:
                            _, old_cur_hash = read_prefix_hash(old_abs, old_hlen)
                            if old_cur_hash != old_hash:
                                old_replaced = True
                    except OSError:
                        old_replaced = True

                if old_replaced:
                    return (
                        int(old_state.byte_offset),
                        int(old_state.line_number),
                        f_uid,
                        cur_hash_spec,
                    )

        return 0, 0, f_uid, cur_hash_spec

    def _poll_jsonl(
        self,
        log_dir: Path,
        files: list[Path],
        checkpoints: dict[str, FileCheckpoint],
        now: float,
    ) -> SourcePollResult:
        records: list[RawRecord] = []
        updated: list[FileCheckpoint] = []
        backlog_bytes = 0
        pending_records = 0
        read_errors = 0

        for abs_path in files:
            rel_path = abs_path.relative_to(log_dir).as_posix()
            try:
                st = abs_path.stat()
                file_size = int(st.st_size)
                offset, line_num, f_uid, header_hash = self._resolve_jsonl_state(
                    log_dir, rel_path, abs_path, st, checkpoints
                )
            except OSError:
                read_errors += 1
                continue

            mtime_ns = int(getattr(st, "st_mtime_ns", 0))
            if file_size <= offset:
                updated.append(
                    FileCheckpoint(
                        source_id=self.source.source_id,
                        file_path=rel_path,
                        input_mode="jsonl",
                        file_uid=f_uid,
                        header_hash=header_hash,
                        byte_offset=offset,
                        line_number=line_num,
                        last_file_size=file_size,
                        last_mtime_ns=mtime_ns,
                        status="active",
                        updated_at=now,
                    )
                )
                continue

            to_read = min(file_size - offset, self.max_bytes_per_file)
            try:
                with open_readonly_shared(abs_path) as fh:
                    fh.seek(offset)
                    chunk = fh.read(to_read)
            except OSError:
                read_errors += 1
                continue

            last_nl = chunk.rfind(b"\n")
            if last_nl == -1:
                backlog_bytes += max(0, file_size - offset)
                pending_records += 1
                updated.append(
                    FileCheckpoint(
                        source_id=self.source.source_id,
                        file_path=rel_path,
                        input_mode="jsonl",
                        file_uid=f_uid,
                        header_hash=header_hash,
                        byte_offset=offset,
                        line_number=line_num,
                        last_file_size=file_size,
                        last_mtime_ns=mtime_ns,
                        status="partial",
                        updated_at=now,
                    )
                )
                continue

            complete_bytes = chunk[: last_nl + 1]
            new_offset = offset + len(complete_bytes)
            rem_bytes = max(0, file_size - new_offset)
            backlog_bytes += rem_bytes
            if rem_bytes > 0:
                pending_records += 1

            cur_byte_pos = offset
            for raw_b in complete_bytes.splitlines(keepends=True):
                line_num += 1
                raw_line = raw_b.decode("utf-8", errors="replace").rstrip("\r\n")
                line_byte_start = cur_byte_pos
                cur_byte_pos += len(raw_b)

                if not raw_line.strip():
                    continue

                try:
                    payload = json.loads(raw_line)
                    if not isinstance(payload, dict):
                        records.append(
                            RawRecord(
                                source_id=self.source.source_id,
                                input_mode="jsonl",
                                file_path=rel_path,
                                line_number=line_num,
                                record_index=None,
                                byte_offset=line_byte_start,
                                raw_text=raw_line,
                                decode_error=(
                                    "schema_validation_error",
                                    f"Expected JSON object, got {type(payload).__name__}",
                                ),
                            )
                        )
                    else:
                        records.append(
                            RawRecord(
                                source_id=self.source.source_id,
                                input_mode="jsonl",
                                file_path=rel_path,
                                line_number=line_num,
                                record_index=None,
                                byte_offset=line_byte_start,
                                raw_text=raw_line,
                                parsed_payload=payload,
                            )
                        )
                except json.JSONDecodeError as exc:
                    records.append(
                        RawRecord(
                            source_id=self.source.source_id,
                            input_mode="jsonl",
                            file_path=rel_path,
                            line_number=line_num,
                            record_index=None,
                            byte_offset=line_byte_start,
                            raw_text=raw_line,
                            decode_error=(
                                "json_decode_error",
                                f"{exc.msg} (pos {exc.pos})",
                            ),
                        )
                    )

            updated.append(
                FileCheckpoint(
                    source_id=self.source.source_id,
                    file_path=rel_path,
                    input_mode="jsonl",
                    file_uid=f_uid,
                    header_hash=header_hash,
                    byte_offset=new_offset,
                    line_number=line_num,
                    last_file_size=file_size,
                    last_mtime_ns=mtime_ns,
                    status="reading" if rem_bytes > 0 else "active",
                    updated_at=now,
                )
            )

        status = "reading" if (backlog_bytes > 0 or pending_records > 0) else "healthy"
        detail = (
            f"Watching {len(files)} JSONL file(s)"
            if read_errors == 0
            else f"Watching {len(files)} JSONL file(s); {read_errors} file read error(s)"
        )
        return SourcePollResult(
            source_id=self.source.source_id,
            source_name=self.source.name,
            connector_type=self.source.connector_type,
            input_mode="jsonl",
            location_label=str(log_dir),
            status=status,
            status_detail=detail,
            discovered_files=len(files),
            records=records,
            updated_checkpoints=updated,
            backlog_bytes=backlog_bytes,
            pending_records=pending_records,
            last_successful_read=now,
        )

    def _poll_json_arrays(
        self,
        log_dir: Path,
        files: list[Path],
        checkpoints: dict[str, FileCheckpoint],
        now: float,
    ) -> SourcePollResult:
        records: list[RawRecord] = []
        updated: list[FileCheckpoint] = []
        backlog_bytes = 0
        pending_records = 0
        read_errors = 0

        for abs_path in files:
            rel_path = abs_path.relative_to(log_dir).as_posix()
            try:
                st = abs_path.stat()
            except OSError:
                read_errors += 1
                continue

            file_size = int(st.st_size)
            mtime_ns = int(getattr(st, "st_mtime_ns", 0))
            f_uid = file_uid_from_stat(st)
            existing = checkpoints.get(rel_path)

            if (
                existing is not None
                and existing.status in ("completed", "invalid")
                and existing.last_file_size == file_size
                and existing.last_mtime_ns == mtime_ns
            ):
                continue

            if file_size > self.source.max_file_bytes:
                records.append(
                    RawRecord(
                        source_id=self.source.source_id,
                        input_mode="json_array",
                        file_path=rel_path,
                        line_number=None,
                        record_index=None,
                        byte_offset=0,
                        raw_text=f"<file size {file_size} exceeds max_file_bytes={self.source.max_file_bytes}>",
                        decode_error=(
                            "schema_validation_error",
                            f"JSON array file exceeds max_file_bytes ({self.source.max_file_bytes})",
                        ),
                    )
                )
                updated.append(
                    FileCheckpoint(
                        source_id=self.source.source_id,
                        file_path=rel_path,
                        input_mode="json_array",
                        file_uid=f_uid,
                        header_hash="",
                        byte_offset=file_size,
                        last_file_size=file_size,
                        last_mtime_ns=mtime_ns,
                        status="invalid",
                        updated_at=now,
                    )
                )
                continue

            try:
                with open_readonly_shared(abs_path) as fh:
                    raw_bytes = fh.read()
            except OSError:
                read_errors += 1
                continue

            content_hash = sha256_bytes(raw_bytes)
            fp_len = min(self.header_fingerprint_bytes, len(raw_bytes))
            header_hash = f"{fp_len}:{sha256_bytes(raw_bytes[:fp_len])}"

            if (
                existing is not None
                and existing.status in ("completed", "invalid")
                and existing.content_sha256 == content_hash
                and content_hash != ""
            ):
                updated.append(
                    FileCheckpoint(
                        source_id=self.source.source_id,
                        file_path=rel_path,
                        input_mode="json_array",
                        file_uid=f_uid,
                        header_hash=header_hash,
                        content_sha256=content_hash,
                        byte_offset=file_size,
                        record_index=existing.record_index,
                        last_file_size=file_size,
                        last_mtime_ns=mtime_ns,
                        status=existing.status,
                        updated_at=now,
                    )
                )
                continue

            text = raw_bytes.decode("utf-8", errors="replace").strip()
            if not text or (text.startswith("[") and not text.endswith("]")):
                first_partial = (
                    existing.first_partial_at
                    if (
                        existing is not None
                        and existing.status == "partial"
                        and existing.content_sha256 == content_hash
                        and existing.first_partial_at is not None
                    )
                    else now
                )
                elapsed_partial = now - first_partial
                if text and elapsed_partial >= self.source.partial_grace_seconds:
                    records.append(
                        RawRecord(
                            source_id=self.source.source_id,
                            input_mode="json_array",
                            file_path=rel_path,
                            line_number=None,
                            record_index=None,
                            byte_offset=0,
                            raw_text=text[:4000],
                            decode_error=(
                                "json_decode_error",
                                "Incomplete JSON array file exceeded partial grace period",
                            ),
                        )
                    )
                    updated.append(
                        FileCheckpoint(
                            source_id=self.source.source_id,
                            file_path=rel_path,
                            input_mode="json_array",
                            file_uid=f_uid,
                            header_hash=header_hash,
                            content_sha256=content_hash,
                            byte_offset=file_size,
                            last_file_size=file_size,
                            last_mtime_ns=mtime_ns,
                            status="invalid",
                            updated_at=now,
                        )
                    )
                elif not text and elapsed_partial >= self.source.partial_grace_seconds:
                    updated.append(
                        FileCheckpoint(
                            source_id=self.source.source_id,
                            file_path=rel_path,
                            input_mode="json_array",
                            file_uid=f_uid,
                            header_hash=header_hash,
                            content_sha256=content_hash,
                            byte_offset=0,
                            last_file_size=file_size,
                            last_mtime_ns=mtime_ns,
                            status="completed",
                            updated_at=now,
                        )
                    )
                else:
                    backlog_bytes += file_size
                    pending_records += 1
                    updated.append(
                        FileCheckpoint(
                            source_id=self.source.source_id,
                            file_path=rel_path,
                            input_mode="json_array",
                            file_uid=f_uid,
                            header_hash=header_hash,
                            content_sha256=content_hash,
                            byte_offset=0,
                            last_file_size=file_size,
                            last_mtime_ns=mtime_ns,
                            status="partial",
                            first_partial_at=first_partial,
                            updated_at=now,
                        )
                    )
                continue

            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                records.append(
                    RawRecord(
                        source_id=self.source.source_id,
                        input_mode="json_array",
                        file_path=rel_path,
                        line_number=None,
                        record_index=None,
                        byte_offset=0,
                        raw_text=text[:4000],
                        decode_error=(
                            "json_decode_error",
                            f"{exc.msg} (pos {exc.pos})",
                        ),
                    )
                )
                updated.append(
                    FileCheckpoint(
                        source_id=self.source.source_id,
                        file_path=rel_path,
                        input_mode="json_array",
                        file_uid=f_uid,
                        header_hash=header_hash,
                        content_sha256=content_hash,
                        byte_offset=file_size,
                        last_file_size=file_size,
                        last_mtime_ns=mtime_ns,
                        status="invalid",
                        updated_at=now,
                    )
                )
                continue

            if not isinstance(parsed, list):
                records.append(
                    RawRecord(
                        source_id=self.source.source_id,
                        input_mode="json_array",
                        file_path=rel_path,
                        line_number=None,
                        record_index=None,
                        byte_offset=0,
                        raw_text=text[:4000],
                        decode_error=(
                            "schema_validation_error",
                            f"Expected top-level JSON array, got {type(parsed).__name__}",
                        ),
                    )
                )
                updated.append(
                    FileCheckpoint(
                        source_id=self.source.source_id,
                        file_path=rel_path,
                        input_mode="json_array",
                        file_uid=f_uid,
                        header_hash=header_hash,
                        content_sha256=content_hash,
                        byte_offset=file_size,
                        last_file_size=file_size,
                        last_mtime_ns=mtime_ns,
                        status="invalid",
                        updated_at=now,
                    )
                )
                continue

            for idx, elem in enumerate(parsed):
                if not isinstance(elem, dict):
                    records.append(
                        RawRecord(
                            source_id=self.source.source_id,
                            input_mode="json_array",
                            file_path=rel_path,
                            line_number=None,
                            record_index=idx,
                            byte_offset=0,
                            raw_text=json.dumps(elem, separators=(",", ":")),
                            decode_error=(
                                "schema_validation_error",
                                f"Expected JSON object at record index {idx}, got {type(elem).__name__}",
                            ),
                        )
                    )
                else:
                    records.append(
                        RawRecord(
                            source_id=self.source.source_id,
                            input_mode="json_array",
                            file_path=rel_path,
                            line_number=None,
                            record_index=idx,
                            byte_offset=0,
                            raw_text=json.dumps(elem, sort_keys=True, separators=(",", ":")),
                            parsed_payload=elem,
                        )
                    )

            updated.append(
                FileCheckpoint(
                    source_id=self.source.source_id,
                    file_path=rel_path,
                    input_mode="json_array",
                    file_uid=f_uid,
                    header_hash=header_hash,
                    content_sha256=content_hash,
                    byte_offset=file_size,
                    line_number=0,
                    record_index=len(parsed),
                    last_file_size=file_size,
                    last_mtime_ns=mtime_ns,
                    status="completed",
                    updated_at=now,
                )
            )

        status = "reading" if (backlog_bytes > 0 or pending_records > 0) else "healthy"
        detail = (
            f"Watching {len(files)} completed JSON array file(s)"
            if read_errors == 0
            else f"Watching {len(files)} JSON array file(s); {read_errors} file read error(s)"
        )
        return SourcePollResult(
            source_id=self.source.source_id,
            source_name=self.source.name,
            connector_type=self.source.connector_type,
            input_mode="json_array",
            location_label=str(log_dir),
            status=status,
            status_detail=detail,
            discovered_files=len(files),
            records=records,
            updated_checkpoints=updated,
            backlog_bytes=backlog_bytes,
            pending_records=pending_records,
            last_successful_read=now,
        )


class ApprovedApiFeedConnector(BaseLogConnector):
    """Extension connector for an owner-approved API or log feed contract.

    Input handling stays isolated behind BaseLogConnector so an authenticated HTTP
    cursor feed can be plugged in without modifying normalization or detection.
    """

    def __init__(
        self,
        source: SourceConfig,
        fetch_fn: Callable[[SourceConfig, dict[str, FileCheckpoint], float], SourcePollResult] | None = None,
    ) -> None:
        super().__init__(source)
        self._fetch_fn = fetch_fn

    def poll(
        self, checkpoints: dict[str, FileCheckpoint], now: float
    ) -> SourcePollResult:
        t0 = time.perf_counter()
        endpoint = str(self.source.feed_contract.get("endpoint_url") or "Unconfigured API Feed")
        if self._fetch_fn is None:
            return SourcePollResult(
                source_id=self.source.source_id,
                source_name=self.source.name,
                connector_type=self.source.connector_type,
                input_mode="api_feed",
                location_label=endpoint,
                status="unavailable",
                status_detail=(
                    "Approved API/log feed contract not yet supplied; "
                    "deployment against confidential feed is unverified."
                ),
                discovered_files=0,
                last_successful_read=None,
                poll_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )
        res = self._fetch_fn(self.source, checkpoints, now)
        res.poll_duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return res


def build_connectors(config: AppConfig) -> list[BaseLogConnector]:
    """Instantiate enabled connectors from configuration."""
    connectors: list[BaseLogConnector] = []
    for src in config.effective_sources():
        if not src.enabled:
            continue
        if src.connector_type == "json_directory":
            connectors.append(
                JsonDirectoryConnector(
                    src,
                    header_fingerprint_bytes=config.header_fingerprint_bytes,
                )
            )
        elif src.connector_type == "api_feed":
            connectors.append(ApprovedApiFeedConnector(src))
        else:
            raise ValueError(f"Unsupported connector_type: {src.connector_type}")
    return connectors
