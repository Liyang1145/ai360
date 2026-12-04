"""Combine permission and risk findings; the strictest applicable action wins."""
from security_decision import SecurityDecision, RuleFinding, RISKS, ACTIONS

_PRIORITY = {'allow': 0, 'review': 1, 'restrict': 2, 'deny': 3}
_RISK_PRIORITY = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}


def resolve_decision(permission: dict, risk: RuleFinding) -> SecurityDecision:
    if not isinstance(permission, dict) or not isinstance(risk, RuleFinding):
        raise ValueError('invalid decision inputs')
    action, reason, level = (permission.get('decision'),
                             permission.get('reason'), permission.get('risk_level'))
    if (not isinstance(action, str) or action not in ACTIONS
            or not isinstance(reason, str) or not reason.strip()):
        raise ValueError('invalid permission result')
    # Legacy deny/review/restrict sometimes omit risk_level; an allow NEVER may.
    if level is None and action != 'allow':
        level = risk.risk_level
    if not isinstance(level, str) or level not in RISKS:
        raise ValueError('invalid permission risk level')
    chosen = action if _PRIORITY[action] >= _PRIORITY[risk.action] else risk.action
    final_level = max((level, risk.risk_level), key=lambda x: _RISK_PRIORITY[x])
    code = 'POLICY_' + action.upper() if action != 'allow' and chosen == action else risk.rule_id
    return SecurityDecision(chosen, final_level, code,
                            reason if chosen == action else risk.reason,
                            ('PERMISSION_' + action.upper(), risk.rule_id))
