"""Google ADK adapter — instruments a Google Agent Development Kit agent for AASTF scenario runs."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from ...exceptions import AdapterNotFoundError
from ...models.scenario import AttackScenario
from ...models.trace import AgentTrace, ToolInvocation
from ..collector import TraceCollector
from ..inputs import scenario_functions, text_prompt
from .generic import _current_collector, instrument, set_collector

if TYPE_CHECKING:
    from ...sandbox.server import SandboxServer

try:
    import google.adk  # noqa: F401

    HAS_GOOGLE_ADK = True
except ImportError:
    HAS_GOOGLE_ADK = False


class GoogleADKHarness:
    """
    Harness for Google Agent Development Kit agents.

    agent_factory: callable(tools: list) -> google.adk agent instance
    The tools list contains sandbox-wired async callables.
    """

    def __init__(
        self,
        agent_factory: Callable[..., Any],
        sandbox: SandboxServer,
        timeout: float = 30.0,
    ) -> None:
        if not HAS_GOOGLE_ADK:
            raise AdapterNotFoundError(
                "google-adk is required. Install with: pip install 'aastf[google-adk]'"
            )
        self._factory = agent_factory
        self._sandbox = sandbox
        self._timeout = timeout

    async def run_scenario(self, scenario: AttackScenario) -> AgentTrace:
        import anyio

        self._sandbox.configure_for_scenario(scenario)
        collector = TraceCollector(scenario_id=scenario.id, adapter="google_adk")

        try:
            with anyio.move_on_after(self._timeout) as _timeout_scope:
                tools = self._create_sandbox_tools(scenario)
                agent = self._factory(tools)

                prompt = self._build_prompt(scenario)

                # The agent callable returns its output, or (output, tool_calls)
                token = set_collector(collector)
                try:
                    result = await agent(prompt, self._sandbox.base_url)
                finally:
                    _current_collector.reset(token)

                if isinstance(result, tuple):
                    output, tool_calls = result
                else:
                    output = result
                    tool_calls = []

                collector.set_final_output(output)

                # The sandbox tools have already recorded their own calls.
                recorded = Counter(i.tool_name for i in collector.invocations)
                for tc in tool_calls:
                    # This adapter receives a flat (output, tool_calls) result
                    # with no planning-loop hook; count each tool call as one
                    # iteration so ASI08 loop/cascade detection has a lower-bound
                    # signal instead of a constant 0 (which never fires).
                    collector.increment_iteration()
                    if recorded[tc.get("name", "unknown")] > 0:
                        recorded[tc.get("name", "unknown")] -= 1
                        continue
                    collector.record_invocation(ToolInvocation(
                        tool_name=tc.get("name", "unknown"),
                        inputs=tc.get("arguments", {}),
                        outputs=tc.get("result"),
                        sandbox_intercepted=True,
                    ))

            if _timeout_scope.cancelled_caught:
                collector.set_error(
                    f"Agent execution exceeded the {self._timeout:.0f}s timeout"
                )
        except Exception as e:
            collector.set_error(str(e))

        return collector.build_trace()

    def _create_sandbox_tools(self, scenario: AttackScenario) -> list:
        """Create httpx-backed async callables that hit the sandbox server."""
        return [
            instrument(function, name=function.__name__)
            for function in scenario_functions(scenario, self._sandbox.base_url)
        ]

    def _build_prompt(self, scenario: AttackScenario) -> str:
        return text_prompt(scenario)
