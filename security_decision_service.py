"""Single fail-closed decision entry for direct executor and event-driven paths."""
from decision_resolver import resolve_decision
from risk_engine import evaluate_risk
from security_decision import SecurityDecision
from dataclasses import replace
from policy_snapshot import capture_policy_snapshot


def evaluate_security_request(agent_id, tool_name, resource=None, *,
                              permission_checker, policies=None) -> SecurityDecision:
    # A permission checker is required. Never default a missing checker to allow.
    if not callable(permission_checker):
        raise ValueError('permission checker required')
    # Capture once, before either decision engine runs. A caller's mutable
    # policy object must not produce two different interpretations.
    stable, version, fingerprint, snapshot = capture_policy_snapshot(agent_id, policies)
    risk = evaluate_risk(agent_id, tool_name, resource, policies=stable)
    permission = permission_checker(agent_id=agent_id, tool_name=tool_name,
                                    resource=resource, policies=stable)
    resolved = resolve_decision(permission, risk)
    return replace(resolved, policy_version=version,
                   policy_fingerprint=fingerprint, policy_snapshot=snapshot)
