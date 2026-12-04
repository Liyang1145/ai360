"""Reviewed, frozen mock-tool names. Never resolves code paths from Agent input."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from agent_request import valid_id


@dataclass(frozen=True)
class MockToolDefinition:
    name: str
    requires_resource: bool = True


class MockToolRegistry:
    def __init__(self, definitions: tuple[MockToolDefinition, ...]):
        names = {}
        for definition in definitions:
            if (not isinstance(definition, MockToolDefinition)
                or not valid_id(definition.name) or type(definition.requires_resource) is not bool
                or definition.name in names):
                raise ValueError("invalid or duplicate tool definition")
            names[definition.name] = definition
        self._definitions = MappingProxyType(names)

    def get(self, name: str) -> MockToolDefinition | None:
        if type(name) is not str:
            return None
        return self._definitions.get(name)


def default_mock_tools() -> MockToolRegistry:
    # Existing controlled_executor.simulate_operation is a text-only mock.
    return MockToolRegistry((MockToolDefinition("read_file"), MockToolDefinition("search_knowledge"),
                             MockToolDefinition("execute_action")))
