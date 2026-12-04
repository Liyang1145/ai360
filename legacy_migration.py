"""Strict, offline, transaction-based Core 0.2 JSONL -> SQLite import.

Only historical data is imported; nothing here creates execution permission.
Call only with writers stopped and a separate backup of the original logs.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

from behavior_event import validate_event
from event_registry import EventRegistry, create_default_registry
from sqlite_store import SQLiteSecurityStore, SecurityStoreError, _json

MAX_IMPORT_BYTES = 10 * 1024 * 1024
MAX_AUDIT_LINE = 64 * 1024
DECISIONS = {"allow", "deny", "restrict", "review"}


class LegacyImportError(SecurityStoreError):
    """Refuse incomplete, inconsistent or changed historical data."""


def _source(path: str | Path) -> tuple[Path, bytes, str]:
    file = Path(path).resolve(strict=True)
    if not file.is_file():
        raise LegacyImportError("legacy source must be a regular file")
    if file.stat().st_size > MAX_IMPORT_BYTES:
        raise LegacyImportError("legacy source exceeds size limit")
    data = file.read_bytes()
    if len(data) > MAX_IMPORT_BYTES or (data and not data.endswith(b"\n")):
        raise LegacyImportError("legacy log exceeds limit or ends with an incomplete line")
    return file, data, hashlib.sha256(data).hexdigest()


def _rows(data: bytes, kind: str):
    for n, line in enumerate(data.splitlines(), 1):
        if not line or len(line) > MAX_AUDIT_LINE:
            raise LegacyImportError(f"invalid {kind} line {n}")
        try:
            obj = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeError) as exc:
            raise LegacyImportError(f"invalid {kind} JSON at line {n}") from exc
        if type(obj) is not dict:
            raise LegacyImportError(f"invalid {kind} record at line {n}")
        yield n, obj


def _audit(row: dict, line: int) -> dict:
    required = {"timestamp", "agent_id", "tool_name", "resource", "decision", "executed", "status"}
    if not required.issubset(row):
        raise LegacyImportError(f"missing audit fields at line {line}")
    if type(row["executed"]) is not bool or not isinstance(row["decision"], str) or row["decision"] not in DECISIONS:
        raise LegacyImportError(f"invalid audit outcome at line {line}")
    for field in ("agent_id", "tool_name", "status"):
        if not isinstance(row[field], str) or not row[field] or len(row[field]) > 512:
            raise LegacyImportError(f"invalid audit field at line {line}")
    if row["resource"] is not None and (not isinstance(row["resource"], str) or len(row["resource"]) > 4096):
        raise LegacyImportError(f"invalid audit resource at line {line}")
    for field in ("request_id", "event_id", "correlation_id"):
        if field in row and (not isinstance(row[field], str) or not row[field] or len(row[field]) > 128):
            raise LegacyImportError(f"invalid audit identifier at line {line}")
    try:
        dt = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError("no timezone")
    except (ValueError, TypeError, AttributeError) as exc:
        raise LegacyImportError(f"invalid audit timestamp at line {line}") from exc
    try:
        # Check all fields for JSON safety, not only the known audit keys.
        _json(row)
    except SecurityStoreError as exc:
        raise LegacyImportError(f"invalid audit JSON at line {line}") from exc
    return row


def import_legacy_jsonl(store: SQLiteSecurityStore, *, events_path: str | Path,
                        audit_path: str | Path, registry: EventRegistry | None = None,
                        writers_stopped: bool = False) -> dict:
    """Atomic import of two *complete* snapshots, no execution or log rewriting.

    Require explicit offline operator confirmation. This flag is NOT a lock:
    the operator must actually stop all JSONL writers before calling.
    Reimporting identical files is an idempotent no-op; changed input fails.
    """
    if not writers_stopped:
        raise LegacyImportError("stop all legacy writers before importing")
    if not isinstance(store, SQLiteSecurityStore):
        raise LegacyImportError("invalid SQLite store")
    active = registry if registry is not None else create_default_registry()
    if not isinstance(active, EventRegistry):
        raise LegacyImportError("invalid registry")
    try:
        epath, edata, ehash = _source(events_path)
        apath, adata, ahash = _source(audit_path)
    except (OSError, ValueError, RuntimeError) as exc:
        raise LegacyImportError("unable to read historical source") from exc
    if epath == apath or epath == store.path.resolve():
        raise LegacyImportError("legacy input paths must be distinct from SQLite")
    if apath == store.path.resolve():
        raise LegacyImportError("audit input cannot be database")
    source_key = hashlib.sha256(_json([str(epath), str(apath)]).encode("utf-8")).hexdigest()
    events, audits, seen = [], [], set()
    for n, record in _rows(edata, "event"):
        try:
            obj = validate_event(record, active).to_dict()
        except Exception as exc:
            raise LegacyImportError(f"invalid event at line {n}") from exc
        if obj["event_id"] in seen:
            raise LegacyImportError("duplicate event in historical source")
        seen.add(obj["event_id"])
        body = _json(obj)
        events.append((obj["event_id"], obj["event_type"], obj["correlation_id"],
                       body, hashlib.sha256(body.encode("utf-8")).hexdigest()))
    for n, record in _rows(adata, "audit"):
        item = _audit(record, n)
        body = _json(item)
        audits.append((source_key, n, item.get("request_id"), item.get("event_id"),
                       item.get("correlation_id"), body, hashlib.sha256(body.encode("utf-8")).hexdigest()))

    # Detect any accidental edits to source logs during validation. This is
    # defense-in-depth, not a cross-process file lock: offline use is required.
    try:
        if hashlib.sha256(epath.read_bytes()).hexdigest() != ehash or hashlib.sha256(apath.read_bytes()).hexdigest() != ahash:
            raise LegacyImportError("historical files changed while being validated")
    except OSError as exc:
        raise LegacyImportError("historical files became unavailable") from exc

    try:
        with store._connection(write=True) as con:
            store._require_schema(con)
            prior = con.execute("SELECT event_sha256,audit_sha256,event_count,audit_count FROM legacy_import_batches WHERE source_key=?",
                                (source_key,)).fetchone()
            if prior:
                if prior != (ehash, ahash, len(events), len(audits)):
                    raise LegacyImportError("historical source changed after previous import")
                return {"status": "already_imported", "events": len(events), "audits": len(audits)}
            try:
                con.executemany("INSERT INTO security_events(event_id,event_type,correlation_id,payload_json,content_sha256) VALUES (?,?,?,?,?)", events)
                con.executemany("INSERT INTO legacy_audit_records(source_key,line_number,request_id,event_id,correlation_id,body_json,content_sha256) VALUES (?,?,?,?,?,?,?)", audits)
            except Exception as exc:
                raise LegacyImportError("duplicate or conflicting historical data") from exc
            con.execute("INSERT INTO legacy_import_batches(source_key,event_sha256,audit_sha256,event_count,audit_count) VALUES (?,?,?,?,?)",
                        (source_key, ehash, ahash, len(events), len(audits)))
    except LegacyImportError:
        raise
    except SecurityStoreError as exc:
        raise LegacyImportError("SQLite import failed") from exc
    return {"status": "imported", "events": len(events), "audits": len(audits)}
