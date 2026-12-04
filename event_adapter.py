"""Core 0.2: convert *validated* events to Core 0.1 simulation requests.

This module never executes an operation and does not authorize one.
"""
from __future__ import annotations

from dataclasses import dataclass

from behavior_event import BehaviorEvent


class EventAdapterError(ValueError):
    """An event cannot be represented as a supported controlled request."""


@dataclass(frozen=True)
class ControlledRequest:
    agent_id: str
    tool_name: str
    resource: str
    event_id: str
    correlation_id: str | None


def to_controlled_request(event: BehaviorEvent) -> ControlledRequest:
    """Only explicitly supported tool requests can enter the execution boundary.

    The caller must validate the event against a trusted registry and verify
    source/actor identity before using the returned request. The executor
    independently checks permissions and writes its own audit records.
    """
    if not isinstance(event, BehaviorEvent):
        raise EventAdapterError("expected validated BehaviorEvent")
    data = event.to_dict()
    if data["event_type"] != "tool.call.requested":
        raise EventAdapterError("event type has no controlled execution adapter")
    actor = data["actor"]
    if not isinstance(actor, dict) or actor.get("kind") != "agent":
        raise EventAdapterError("tool request must have an agent actor")
    payload = data["payload"]
    # Do not infer a callable or accept execution targets from arbitrary keys.
    tool_name, resource = payload.get("tool_name"), payload.get("resource")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise EventAdapterError("invalid tool_name")
    if not isinstance(resource, str) or not resource.strip():
        raise EventAdapterError("invalid resource")
    return ControlledRequest(
        agent_id=actor["id"], tool_name=tool_name, resource=resource,
        event_id=data["event_id"], correlation_id=data["correlation_id"]
    )
