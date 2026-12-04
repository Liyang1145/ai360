"""AI 360 Core 0.2: validated, immutable-by-interface event envelopes.

No security authorization or tool execution happens in this module.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

SCHEMA_VERSION = "1.0"
MAX_EVENT_BYTES = 16 * 1024
MAX_DEPTH = 8
MAX_STRING_LENGTH = 4096
_EVENT_TYPE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2,5}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_FIELDS = frozenset({"schema_version", "event_id", "event_type", "occurred_at", "source", "actor", "correlation_id", "causation_id", "payload"})


class EventValidationError(ValueError):
    """Invalid, unsupported, or oversized event input."""


def _string(value: Any, field: str, *, max_length: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise EventValidationError(f"{field} must be a nonempty string of at most {max_length} characters")
    return value


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise EventValidationError(f"{field} is not a valid identifier")
    return value


def _identity(value: Any, field: str, *, nullable: bool = False) -> dict | None:
    if value is None and nullable:
        return None
    if type(value) is not dict or set(value) != {"kind", "id"}:
        raise EventValidationError(f"{field} must contain exactly kind and id")
    return {"kind": _identifier(value["kind"], field + ".kind"), "id": _identifier(value["id"], field + ".id")}


def _check_tree(value: Any, *, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise EventValidationError("event nesting too deep")
    if isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            raise EventValidationError("event contains an oversized string")
    elif type(value) is dict:
        for key, item in value.items():
            if not isinstance(key, str):
                raise EventValidationError("object keys must be strings")
            _check_tree(key, depth=depth + 1)
            _check_tree(item, depth=depth + 1)
    elif type(value) is list:
        for item in value:
            _check_tree(item, depth=depth + 1)
    elif value is None or type(value) in (bool, int, float):
        pass
    else:
        raise EventValidationError("unsupported JSON value")


def _canonicalize(raw: Any) -> tuple[dict, str]:
    if type(raw) is not dict:
        raise EventValidationError("event must be a JSON object")
    _check_tree(raw)
    try:
        serialized = json.dumps(raw, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except (ValueError, TypeError, OverflowError) as exc:
        raise EventValidationError("event is not valid JSON") from exc
    if len(serialized.encode("utf-8")) > MAX_EVENT_BYTES:
        raise EventValidationError("event exceeds size limit")
    return json.loads(serialized), serialized


class BehaviorEvent:
    """Immutable-by-interface: reads return copies, not mutable internal references."""
    __slots__ = ("_serialized",)

    def __init__(self, serialized: str):
        object.__setattr__(self, "_serialized", serialized)

    def __setattr__(self, name, value):
        raise AttributeError("BehaviorEvent is immutable")

    def to_dict(self) -> dict:
        return json.loads(self._serialized)

    def to_json(self) -> str:
        return self._serialized

    @property
    def event_id(self) -> str:
        return self.to_dict()["event_id"]

    @property
    def event_type(self) -> str:
        return self.to_dict()["event_type"]

    @property
    def payload(self) -> dict:
        return self.to_dict()["payload"]


def validate_event(raw_event: Mapping[str, Any], registry: Any) -> BehaviorEvent:
    """Validate an event against a trusted registry; never authorize execution."""
    event, serialized = _canonicalize(raw_event)
    if set(event) != _FIELDS:
        raise EventValidationError("event envelope fields do not match schema 1.0")
    if event["schema_version"] != SCHEMA_VERSION:
        raise EventValidationError("unsupported schema_version")
    _identifier(event["event_id"], "event_id")
    event_type = _string(event["event_type"], "event_type")
    if not _EVENT_TYPE.fullmatch(event_type):
        raise EventValidationError("invalid event_type")
    time_text = _string(event["occurred_at"], "occurred_at", max_length=64)
    try:
        date = datetime.fromisoformat(time_text.replace("Z", "+00:00"))
        if date.tzinfo is None or date.utcoffset() is None:
            raise ValueError("missing timezone")
    except ValueError as exc:
        raise EventValidationError("occurred_at must be ISO 8601 with timezone") from exc
    _identity(event["source"], "source")
    _identity(event["actor"], "actor", nullable=True)
    for key in ("correlation_id", "causation_id"):
        if event[key] is not None:
            _identifier(event[key], key)
    if type(event["payload"]) is not dict:
        raise EventValidationError("payload must be an object")
    definition = registry.get_event_definition(event_type)
    if definition is None:
        raise EventValidationError("unregistered event type")
    definition.validator(event["payload"])
    return BehaviorEvent(serialized)


def create_event(event_type: str, payload: dict, registry: Any, *, source: dict,
                 actor: dict | None = None, correlation_id: str | None = None,
                 causation_id: str | None = None) -> BehaviorEvent:
    """Create an event for local simulation; provided identities are still claims."""
    raw = {
        "schema_version": SCHEMA_VERSION,
        "event_id": "evt-" + uuid.uuid4().hex,
        "event_type": event_type,
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "actor": actor,
        "correlation_id": correlation_id,
        "causation_id": causation_id,
        "payload": payload,
    }
    return validate_event(raw, registry)
