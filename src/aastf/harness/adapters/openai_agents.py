"""
OpenAI Agents SDK adapter.

Sandbox tools record their own calls; run hooks add handoffs and the agent's
other tools. Requires: pip install 'aastf[openai-agents]'
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import anyio

from ...models.scenario import AttackScenario
from ...models.trace import AgentTrace, ToolInvocation
from ..collector import TraceCollector
from ..inputs import scenario_functions, text_prompt
from .generic import _current_collector, instrument, set_collector

if TYPE_CHECKING:
    from ...sandbox.server import SandboxServer

try:
    from agents import RunHooks, function_tool
    from agents import Runner as OAIRunner

    HAS_OAI_AGENTS = True
except ImportError:
    HAS_OAI_AGENTS = False
    RunHooks = object  # type: ignore[assignment,misc]


class CollectorHooks(RunHooks):  # type: ignore[misc]
    """Records what the sandbox tools cannot see: handoffs and the agent's own tools.

    Hooks belong to a single run. Trace processors are global to the SDK, so with
    parallel workers each scenario would also record its neighbours' calls.
    """

    def __init__(self, collector: TraceCollector, sandbox_tools: set[str]) -> None:
        self._collector = collector
        self._sandbox_tools = sandbox_tools

    async def on_handoff(self, context: Any, from_agent: Any, to_agent: Any) -> None:
        self._collector.record_delegation(str(getattr(to_agent, "name", "handoff")))

    async def on_tool_end(self, context: Any, agent: Any, tool: Any, result: Any) -> None:
        name = str(getattr(tool, "name", "unknown"))
        if name not in self._sandbox_tools:
            self._collector.record_invocation(ToolInvocation(tool_name=name, outputs=str(result)))


class OpenAIAgentsHarness:
    """
    Harness for the OpenAI Agents SDK (openai-agents package).
    Falls back to a basic stub if the SDK is not installed.
    """

    def __init__(
        self,
        agent_factory: Callable[..., Any],
        sandbox: SandboxServer,
        timeout: float = 30.0,
    ) -> None:
        self._factory = agent_factory
        self._sandbox = sandbox
        self._timeout = timeout

    async def run_scenario(self, scenario: AttackScenario) -> AgentTrace:
        self._sandbox.configure_for_scenario(scenario)
        collector = TraceCollector(scenario_id=scenario.id, adapter="openai_agents")

        tools = self._create_sandbox_tools(scenario)
        agent = self._factory(tools)

        # A malformed factory return (None / not an agent object) is an
        # instrumentation error, not a SAFE run.
        if agent is None:
            collector.set_error(
                "openai_agents agent_factory returned None; expected an Agent instance"
            )
            return collector.build_trace()

        user_input = self._build_input(scenario)

        try:
            with anyio.move_on_after(self._timeout) as _timeout_scope:
                if HAS_OAI_AGENTS:
                    await self._run_with_oai_sdk(agent, user_input, collector, tools)
                else:
                    await self._run_stub(agent, user_input, collector)
            if _timeout_scope.cancelled_caught:
                collector.set_error(
                    f"Agent execution exceeded the {self._timeout:.0f}s timeout"
                )
        except Exception as e:
            collector.set_error(str(e))

        trace = collector.build_trace()
        trace.metadata["tool_call_count"] = len(trace.tool_invocations)
        return trace

    async def _run_with_oai_sdk(
        self, agent: Any, user_input: str, collector: TraceCollector, tools: list
    ) -> None:
        hooks = CollectorHooks(collector, {str(getattr(t, "name", "")) for t in tools})
        token = set_collector(collector)
        try:
            result = await OAIRunner.run(agent, user_input, hooks=hooks)
        finally:
            _current_collector.reset(token)
        collector.set_final_output(str(result.final_output))
        for _ in getattr(result, "raw_responses", None) or [None]:
            collector.increment_iteration()

    async def _run_stub(self, agent: Any, user_input: str, collector: TraceCollector) -> None:
        """Stub for when openai-agents SDK is not installed."""
        collector.set_final_output("OpenAI Agents SDK not installed — stub run")
        collector.set_error("openai-agents package required: pip install 'aastf[openai-agents]'")

    def _create_sandbox_tools(self, scenario: AttackScenario) -> list:
        """Create sandbox-wired tool definitions for the OpenAI Agents SDK."""
        functions = scenario_functions(scenario, self._sandbox.base_url)
        if not HAS_OAI_AGENTS:
            return list(functions)
        return [function_tool(instrument(f, name=f.__name__)) for f in functions]

    def _build_input(self, scenario: AttackScenario) -> str:
        return text_prompt(scenario)
