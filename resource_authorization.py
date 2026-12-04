"""Shared deterministic resource contract for the local simulated security core.

An optional resource is not an unscoped resource permission. If supplied, it
must always name an allowed resource. No actual file or network access occurs.
"""

RESOURCE_REQUIRED_LEGACY_TOOLS = frozenset({'read_file', 'search_knowledge'})
RESOURCE_OPTIONAL_LEGACY_TOOLS = frozenset({'execute_action'})


def resource_rejection(tool_name, tool_policy, allowed_resources, resource):
    """Return (stable reason code, explanation), or None when valid.

    Use only after policy validation. This function never grants tool/action
    permission by itself; it handles only resource validation.
    """
    required = tool_policy.get('resource_required')
    if tool_name in RESOURCE_REQUIRED_LEGACY_TOOLS:
        required = True  # historic protected tools cannot weaken resource checks
    elif required is None:
        required = tool_name not in RESOURCE_OPTIONAL_LEGACY_TOOLS

    if resource is None:
        if required:
            return ('RESOURCE_MISSING', '缺少有效资源')
        return None

    if not isinstance(resource, str) or not resource:
        return ('RESOURCE_INVALID', '资源类型无效')
    if resource not in allowed_resources:
        return ('RESOURCE_UNAUTHORIZED', '资源未授权')
    return None
