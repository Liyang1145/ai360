"""Fixed user-facing submission feedback; never exposes classification text."""
from __future__ import annotations

MESSAGES = {
    'sent': '发送已完成。',
    'unknown': '发送结果尚不确定，请先核实；请勿重复发送。',
    'sensitive_blocked': '检测到受限制内容，本次发送被阻止，内容未发送。',
    'application_blocked': '当前应用不允许发送，内容未发送。可从目录另选获准应用并创建新操作。',
    'policy_blocked': '本次提交未获允许，内容未发送。',
    'check_unavailable': '暂时无法完成检查，内容未发送。',
    'invalid_request': '提交信息无效，请检查输入并重新创建操作。',
    'invalid_ticket': '操作凭据无效或已失效，无法确定此前发送结果，请先核实。',
    'not_executed': '本次操作未执行。',
    'cancelled': '已取消，内容未发送',
}

class FeedbackOutcome(str):
    """A per-result tag preserving the original public string and tuple contract."""
    def __new__(cls, outcome, feedback):
        if feedback not in MESSAGES:
            raise ValueError('invalid feedback')
        value = super().__new__(cls, outcome)
        value.feedback = feedback
        return value

def feedback_for(status, outcome):
    code = getattr(outcome, 'feedback', None)
    if outcome == 'unknown':
        code = 'unknown'
    elif code not in MESSAGES:
        if outcome == 'succeeded': code = 'sent'
        elif outcome == 'cancelled': code = 'cancelled'
        elif status == 400: code = 'invalid_request'
        elif status == 503: code = 'check_unavailable'
        else: code = 'not_executed'
    return code, MESSAGES[code]
