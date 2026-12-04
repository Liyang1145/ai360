"""Framework-neutral local Agent adapter; accepts intentions, not capabilities."""
from __future__ import annotations

from agent_request import AgentIntent, GatewayResult


class LocalAgentAdapter:
    def __init__(self, gateway, handle: object):
        self._gateway = gateway
        self._handle = handle

    def submit(self, intent: AgentIntent, *, operation: object = None) -> GatewayResult:
        return self._gateway.dispatch(intent, self._handle, operation=operation)
