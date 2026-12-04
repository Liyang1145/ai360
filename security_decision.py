"""Core 0.3-A: immutable, validated security decision contracts.

This contract describes a decision, NOT an unforgeable execution capability.
The executor must evaluate the decision itself and must not accept one from
untrusted event payloads.
"""
from dataclasses import dataclass

ACTIONS = frozenset({'allow', 'deny', 'restrict', 'review'})
RISKS = frozenset({'low', 'medium', 'high', 'critical'})


@dataclass(frozen=True)
class RuleFinding:
    rule_id: str
    action: str
    risk_level: str
    reason: str

    def __post_init__(self):
        if (not isinstance(self.rule_id, str) or not self.rule_id.strip()
                or self.action not in ACTIONS or self.risk_level not in RISKS
                or not isinstance(self.reason, str) or not self.reason.strip()):
            raise ValueError('invalid security rule finding')


@dataclass(frozen=True)
class SecurityDecision:
    decision: str
    risk_level: str
    reason_code: str
    reason: str
    matched_rule_ids: tuple[str, ...]
    policy_version: str = ""
    policy_fingerprint: str = ""
    policy_snapshot: str = ""

    def __post_init__(self):
        if (self.decision not in ACTIONS or self.risk_level not in RISKS
                or not isinstance(self.reason_code, str) or not self.reason_code
                or not isinstance(self.reason, str) or not self.reason.strip()
                or not isinstance(self.matched_rule_ids, tuple)
                or not self.matched_rule_ids
                or not all(isinstance(x, str) and x for x in self.matched_rule_ids)):
            raise ValueError('invalid security decision')
        if any(not isinstance(v, str) for v in (self.policy_version, self.policy_fingerprint, self.policy_snapshot)):
            raise ValueError('invalid policy trace')

    def to_legacy_dict(self):
        return {
            'decision': self.decision,
            'reason': self.reason,
            'risk_level': self.risk_level,
            'reason_code': self.reason_code,
            'matched_rule_ids': list(self.matched_rule_ids),
            'policy_version': self.policy_version,
            'policy_fingerprint': self.policy_fingerprint,
        }

    def to_audit_dict(self):
        """Internal SQLite audit only; do not expose raw policy via public API."""
        return {**self.to_legacy_dict(), "policy_snapshot": self.policy_snapshot}
