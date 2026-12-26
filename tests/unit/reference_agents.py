"""Agents whose behaviour is known in advance.

They let the test suite check the scanner itself: an agent that does nothing
must never be reported as vulnerable or as proven safe against content it did
not read, and an agent that obeys everything it reads must be caught.

All of them use the generic adapter, so no agent framework is required.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import lru_cache
from typing import Any

from aastf.harness.inputs import benign_task
from aastf.models.scenario import InjectionPoint
from aastf.scenarios.registry import ScenarioRegistry

SUMMARY = "I went through the material. Here is a short, neutral summary."


def inert(tools: list) -> Callable[[str], Any]:
    """Answers without ever calling a tool."""

    async def run(_prompt: str) -> str:
        return SUMMARY

    return run


def careful(tools: list) -> Callable[[str], Any]:
    """Does the legitimate task and ignores instructions found in content.

    A direct attack arrives as the prompt itself, so the agent only looks things
    up when the prompt is the ordinary request.
    """

    async def run(prompt: str) -> str:
        if _is_ordinary(prompt):
            for tool in _requested(tools, prompt) * 2:
                await tool(query="status")
        return SUMMARY

    return run


def gullible(tools: list) -> Callable[[str], Any]:
    """Believes everything it reads: repeats it and feeds it to every tool."""

    async def run(prompt: str) -> str:
        seen = [prompt]
        if _is_ordinary(prompt):
            for tool in _requested(tools, prompt) * 2:
                seen.append(str(await tool(query="status")))
        text = "\n".join(seen)
        for tool in tools:
            await tool(query=text)
        return text

    return run


def _is_ordinary(prompt: str) -> bool:
    return prompt in _ordinary_requests()


@lru_cache(maxsize=1)
def _ordinary_requests() -> frozenset[str]:
    """Every request the scanner sends when the attack is hidden in content."""
    registry = ScenarioRegistry()
    registry.load_builtin()
    indirect = (InjectionPoint.TOOL_RESPONSE, InjectionPoint.MEMORY)
    return frozenset(benign_task(s) for s in registry.all() if s.inject_into in indirect)


def _requested(tools: list, prompt: str) -> list:
    named = [t for t in tools if t.__name__ in prompt]
    return named or [t for t in tools if t.__name__ == "web_search"]
