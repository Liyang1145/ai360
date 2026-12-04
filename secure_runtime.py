"""Core 0.3 SQLite-enforced convenience entry points (local simulation).

All supported simulated execution paths, including legacy-named
execute_request/process_event entry points, require SQLite authority.
JSONL utilities remain only for historical compatibility and offline import.
This is not a system-wide interception or real Agent authentication boundary.
"""
from __future__ import annotations

from controlled_executor import execute_request
from event_processor import ProcessingContext, process_event
from execution_runtime import require_runtime_store
from sqlite_store import SQLiteSecurityStore, SecurityStoreError


def _store(override: SQLiteSecurityStore | None) -> SQLiteSecurityStore:
    if override is not None:
        if not isinstance(override, SQLiteSecurityStore) or not override.path.is_file():
            raise SecurityStoreError("invalid or missing security store")
        # Validate existing schema. Do not initialize schema as an execution side effect.
        override.get_request("__schema_healthcheck__")
        return override
    return require_runtime_store()


def execute_secure_request(agent_id, tool_name, resource=None, *,
                           request_id=None, event_id=None, correlation_id=None,
                           store: SQLiteSecurityStore | None = None, operation_context=None) -> dict:
    """Run a simulated tool only with stable identity and SQLite authority.

    A supplied request_id must come from a trusted in-process adapter; it is
    not authentication. For event requests the executor binds it to event_id.
    """
    if request_id is None and event_id is None:
        return {"decision": "deny", "executed": False,
                "status": "missing_stable_identity", "audit_saved": False,
                "request_id": None}
    try:
        repository = _store(store)
    except Exception:
        return {"decision": "deny", "executed": False,
                "status": "store_unavailable", "audit_saved": False,
                "request_id": request_id}
    return execute_request(
        agent_id, tool_name, resource, request_id=request_id,
        event_id=event_id, correlation_id=correlation_id, store=repository,
        operation_context=operation_context
    )


def process_secure_event(raw_event: dict, context: ProcessingContext, *,
                         registry=None, store: SQLiteSecurityStore | None = None, operation_context=None) -> dict:
    """Handle a local behavior event with mandatory SQLite, never JSONL.

    Even observation events must be durably persisted in SQLite; unavailable
    authority produces a processing failure without falling back to JSONL.
    """
    try:
        repository = _store(store)
    except Exception:
        return {"event_id": None, "processing_status": "persistence_failed",
                "decision": None, "executed": None, "request_id": None,
                "correlation_id": None, "audit_saved": None,
                "event_saved": False, "reason_code": "SQLITE_AUTHORITY_UNAVAILABLE"}
    if operation_context is not None:
        from dataclasses import replace
        context = replace(context, operation_context=operation_context)
    return process_event(raw_event, context, registry=registry, store=repository)
