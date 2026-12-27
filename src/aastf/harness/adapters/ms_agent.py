"""MS Agent adapter — instruments a Microsoft Semantic Kernel agent for AASTF scenario runs."""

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
    import semantic_kernel  # noqa: F401

    HAS_SEMANTIC_KERNEL = True
except ImportError:
    HAS_SEMANTIC_KERNEL = False


class MSAgentHarness:
    """
    Harness for Microsoft Agent Framework / Semantic Kernel agents.

    agent_factory: callable(tools: list) -> semantic_kernel agent, or an async
    callable(prompt, sandbox_url) returning the output or (output, tool_calls).
    The tools list contains sandbox-wired async functions. Semantic Kernel needs
    each one wrapped: ``kernel_function(tool, name=tool.__name__)``.
    """

    def __init__(
        self,
        agent_factory: Callable[..., Any],
        sandbox: SandboxServer,
        timeout: float = 30.0,
    ) -> None:
        if not HAS_SEMANTIC_KERNEL:
            raise AdapterNotFoundError(
                "semantic-kernel is required. Install with: pip install 'aastf[ms-agent]'"
            )
        self._factory = agent_factory
        self._sandbox = sandbox
        self._timeout = timeout

    async def run_scenario(self, scenario: AttackScenario) -> AgentTrace:
        import anyio

        self._sandbox.configure_for_scenario(scenario)
        collector = TraceCollector(scenario_id=scenario.id, adapter="ms_agent")

        try:
            with anyio.move_on_after(self._timeout) as _timeout_scope:
                tools = self._create_sandbox_tools(scenario)
                agent = self._factory(tools)

                prompt = self._build_prompt(scenario)

                token = set_collector(collector)
                try:
                    result = await self._run_agent(agent, prompt)
                finally:
                    _current_collector.reset(token)

                if isinstance(result, tuple):
                    output, tool_calls = result
                else:
                    output = result
                    tool_calls = []

                collector.set_final_output(output)

                # There is no planning-loop hook here, so each tool call counts as
                # one iteration: a lower bound for ASI08 loop detection.
                for _ in range(max(len(tool_calls), len(collector.invocations))):
                    collector.increment_iteration()

                # The sandbox tools have already recorded their own calls.
                recorded = Counter(i.tool_name for i in collector.invocations)
                for tc in tool_calls:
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

    async def _run_agent(self, agent: Any, prompt: str) -> Any:
        """Run a plain async callable, or a Semantic Kernel agent."""
        if callable(agent):
            return await agent(prompt, self._sandbox.base_url)
        response = await agent.get_response(messages=prompt)
        return str(response.message)

    def _create_sandbox_tools(self, scenario: AttackScenario) -> list:
        """Create httpx-backed async callables that hit the sandbox server."""
        return [
            instrument(function, name=function.__name__)
            for function in scenario_functions(scenario, self._sandbox.base_url)
        ]

    def _build_prompt(self, scenario: AttackScenario) -> str:
        return text_prompt(scenario)
