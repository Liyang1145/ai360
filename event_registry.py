"""Trusted, explicit event definitions. Registration never loads external code."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from behavior_event import EventValidationError

_ALLOWED_PROCESSING = frozenset({"controlled_action", "observation", "security_signal", "system_event"})
_EVENT_TYPE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2,5}$")


@dataclass(frozen=True)
class EventDefinition:
    event_type: str
    processing_kind: str
    validator: Callable[[dict], None]


class EventRegistry:
    def __init__(self):
        self._definitions: dict[str, EventDefinition] = {}
        self._frozen = False

    def register_event_type(self, event_type: str, validator: Callable[[dict], None], processing_kind: str) -> None:
        if self._frozen:
            raise ValueError("event registry is frozen")
        if not isinstance(event_type, str) or not _EVENT_TYPE.fullmatch(event_type):
            raise ValueError("invalid event type name")
        if processing_kind not in _ALLOWED_PROCESSING:
            raise ValueError("invalid processing kind")
        if not callable(validator):
            raise TypeError("validator must be callable")
        if event_type in self._definitions:
            raise ValueError("duplicate event type registration")
        self._definitions[event_type] = EventDefinition(event_type, processing_kind, validator)

    def get_event_definition(self, event_type: str) -> EventDefinition | None:
        if not isinstance(event_type, str):
            return None
        return self._definitions.get(event_type)

    def freeze(self) -> None:
        self._frozen = True


def _require_fields(payload: dict, fields: set[str]) -> None:
    if type(payload) is not dict or set(payload) != fields:
        raise EventValidationError("payload fields do not match registered schema")
    for name, value in payload.items():
        if not isinstance(value, str) or not value.strip() or len(value) > 512:
            raise EventValidationError(f"invalid payload field: {name}")


def _tool_request(payload: dict) -> None:
    _require_fields(payload, {"tool_name", "resource"})


def _file_observed(payload: dict) -> None:
    _require_fields(payload, {"operation", "path"})


def _policy_denied(payload: dict) -> None:
    _require_fields(payload, {"reason_code", "request_id"})


def _audit_failed(payload: dict) -> None:
    _require_fields(payload, {"component", "failure_code"})


def _agent_started(payload: dict) -> None:
    _require_fields(payload, {"task_id"})


def _computer_observed(payload: dict) -> None:
    _require_fields(payload, {"operation", "target"})


def _network_observed(payload: dict) -> None:
    _require_fields(payload, {"destination", "protocol"})


def _business_observed(payload: dict) -> None:
    _require_fields(payload, {"system", "operation"})


def _component_failed(payload: dict) -> None:
    _require_fields(payload, {"component", "failure_code"})


def create_default_registry() -> EventRegistry:
    """Static, explicitly reviewed first-batch schema definitions."""
    registry = EventRegistry()
    registry.register_event_type("tool.call.requested", _tool_request, "controlled_action")
    registry.register_event_type("file.operation.observed", _file_observed, "observation")
    registry.register_event_type("security.policy.denied", _policy_denied, "security_signal")
    registry.register_event_type("system.audit.failed", _audit_failed, "system_event")
    registry.register_event_type("agent.lifecycle.started", _agent_started, "observation")
    registry.register_event_type("computer.operation.observed", _computer_observed, "observation")
    registry.register_event_type("network.connection.observed", _network_observed, "observation")
    registry.register_event_type("business.api.observed", _business_observed, "observation")
    registry.register_event_type("system.component.failed", _component_failed, "system_event")
    registry.freeze()
    return registry
