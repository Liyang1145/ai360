"""Core 0.2 local JSONL behavior-event store.

Single-process demonstration storage. No cross-process lock, transactions,
cryptographic integrity or enterprise confidentiality guarantee.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from behavior_event import BehaviorEvent, EventValidationError, validate_event
from event_registry import EventRegistry, create_default_registry

DEFAULT_PATH = Path(__file__).resolve().parent / "logs" / "events.jsonl"
MAX_LOG_BYTES = 10 * 1024 * 1024
MAX_RESULTS = 100
_LOCK = threading.RLock()  # Only protects threads in this Python process.


class EventStoreError(Exception):
    """Event store could not reliably persist or read the record."""


class DuplicateEventError(EventStoreError):
    """An event identifier has already been recorded."""


class CorruptEventLogError(EventStoreError):
    """Log content is invalid or incomplete. Never silently skip records."""


def _path(path):
    result = DEFAULT_PATH if path is None else Path(path)
    if not result.name:
        raise EventStoreError("invalid log path")
    return result


def _read_all(path: Path, registry: EventRegistry) -> list[dict]:
    if not path.exists():
        return []
    try:
        if path.stat().st_size > MAX_LOG_BYTES:
            raise EventStoreError("event log size limit reached")
        with path.open("r", encoding="utf-8") as stream:
            records = []
            seen = set()
            for number, line in enumerate(stream, 1):
                if not line.endswith("\n"):
                    raise CorruptEventLogError(f"incomplete line at {number}")
                try:
                    obj = json.loads(line)
                    record = validate_event(obj, registry).to_dict()
                except (ValueError, TypeError, EventValidationError) as exc:
                    raise CorruptEventLogError(f"invalid event at line {number}") from exc
                if record["event_id"] in seen:
                    raise CorruptEventLogError("duplicate event_id already present in log")
                seen.add(record["event_id"])
                records.append(record)
        return records
    except (OSError, UnicodeError) as exc:
        raise EventStoreError("cannot read event log") from exc


def save_event(event: BehaviorEvent, path=None, registry: EventRegistry | None = None) -> bool:
    """Validate then append exactly once per event_id within a single process.

    Returns True only after flush+fsync; exceptions never indicate success.
    """
    active = registry if registry is not None else create_default_registry()
    if not isinstance(active, EventRegistry) or not isinstance(event, BehaviorEvent):
        raise EventStoreError("invalid store input")
    try:
        verified = validate_event(event.to_dict(), active)
    except (ValueError, AttributeError, TypeError) as exc:
        raise EventStoreError("event failed validation") from exc
    dest = _path(path)
    line = verified.to_json() + "\n"
    encoded = line.encode("utf-8")
    with _LOCK:
        previous = _read_all(dest, active)
        if any(row["event_id"] == verified.event_id for row in previous):
            raise DuplicateEventError("event_id already persisted")
        try:
            existing_size = dest.stat().st_size if dest.exists() else 0
            if existing_size + len(encoded) > MAX_LOG_BYTES:
                raise EventStoreError("event log size limit reached")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("ab") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as exc:
            raise EventStoreError("event log write not confirmed") from exc
    return True


def query_events(*, path=None, registry: EventRegistry | None = None,
                 event_id=None, event_type=None, correlation_id=None,
                 limit: int = MAX_RESULTS) -> list[dict]:
    """Return a bounded list of validated historical events, oldest first."""
    if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
        raise ValueError("limit must be an integer between 1 and 100")
    for value in (event_id, event_type, correlation_id):
        if value is not None and (not isinstance(value, str) or not value or len(value) > 128):
            raise ValueError("invalid query filter")
    active = registry if registry is not None else create_default_registry()
    if not isinstance(active, EventRegistry):
        raise EventStoreError("invalid event registry")
    with _LOCK:
        records = _read_all(_path(path), active)
    return [record for record in records
            if (event_id is None or record["event_id"] == event_id)
            and (event_type is None or record["event_type"] == event_type)
            and (correlation_id is None or record["correlation_id"] == correlation_id)][:limit]
