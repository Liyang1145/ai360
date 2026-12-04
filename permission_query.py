"""Framework-independent, advisory permission query for AI 360 Core 0.3.

This is NOT an execution-capability issuer. The controlled executor must
perform its own unified decision and SQLite execution-claim checks.
"""
from dataclasses import dataclass

from security_decision_service import evaluate_security_request
from security_engine import make_decision


@dataclass(frozen=True)
class AgentRequest:
    """Convenient request value for pure-Python callers and unit tests.

    HTTP validation belongs to the FastAPI/Pydantic adapter in main.py.
    """
    agent_id: str
    tool_name: str
    resource: str | None = None


def check_agent_permission(request: AgentRequest) -> dict:
    """Return a deterministic advisory decision, never an execution token."""
    try:
        decision = evaluate_security_request(
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            resource=request.resource,
            permission_checker=make_decision,
        )
        result = decision.to_legacy_dict()
    except Exception:
        # Fail closed; do not expose secret details from exceptions.
        result = {
            "decision": "deny",
            "reason": "统一安全决策不可用",
            "risk_level": "critical",
            "reason_code": "DECISION_UNAVAILABLE",
            "matched_rule_ids": ["FAIL_CLOSED"],
            "policy_version": "",
            "policy_fingerprint": "",
        }
    return {
        "agent_id": request.agent_id,
        "tool_name": request.tool_name,
        "resource": request.resource,
        **result,
    }
