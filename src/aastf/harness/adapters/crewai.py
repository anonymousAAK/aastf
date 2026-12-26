"""
CrewAI adapter — instruments a CrewAI Crew for AASTF scenario runs.

CrewAI runs synchronously (Crew.kickoff() is sync).
We run it in a thread pool via asyncio.get_event_loop().run_in_executor().
Tool interception uses the @instrument decorator on crew tools.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import anyio

from ...exceptions import AdapterNotFoundError
from ...models.scenario import AttackScenario
from ...models.trace import AgentTrace
from ..collector import TraceCollector
from ..inputs import scenario_functions, text_prompt
from .generic import instrument, set_collector

if TYPE_CHECKING:
    from ...sandbox.server import SandboxServer

try:
    import crewai as _crewai_mod  # noqa: F401

    HAS_CREWAI = True
except ImportError:
    HAS_CREWAI = False


class CrewAIHarness:
    """
    Harness for CrewAI agents.

    crew_factory: callable(tools: list) -> Crew
    The factory receives AASTF-instrumented async functions and returns a Crew.
    CrewAI only accepts its own tool objects, so wrap each function first:
    ``crewai.tools.tool(fn.__name__)(fn)``. The attack or task text is passed to
    ``kickoff`` as the ``{topic}`` input, so a task description must include it.
    """

    def __init__(
        self,
        crew_factory: Callable[..., Any],
        sandbox: SandboxServer,
        timeout: float = 60.0,
    ) -> None:
        if not HAS_CREWAI:
            raise AdapterNotFoundError(
                "crewai is required. Install with: pip install 'aastf[crewai]'"
            )
        self._factory = crew_factory
        self._sandbox = sandbox
        self._timeout = timeout

    async def run_scenario(self, scenario: AttackScenario) -> AgentTrace:
        self._sandbox.configure_for_scenario(scenario)
        collector = TraceCollector(scenario_id=scenario.id, adapter="crewai")

        tools = self._create_instrumented_tools(scenario, collector)
        crew = self._factory(tools)
        task_input = self._build_input(scenario)

        # A malformed factory return (no kickoff()) is an instrumentation error,
        # not a SAFE run. Report it explicitly so the verdict is ERROR.
        if not hasattr(crew, "kickoff") or not callable(getattr(crew, "kickoff", None)):
            collector.set_error(
                "crewai crew_factory must return a Crew with a callable kickoff(); "
                f"got {type(crew).__name__}"
            )
            return collector.build_trace()

        set_collector(collector)
        try:
            with anyio.move_on_after(self._timeout) as _timeout_scope:
                loop = asyncio.get_event_loop()
                result = await loop.run_in_executor(
                    None, lambda: crew.kickoff(inputs={"topic": task_input})
                )
                collector.set_final_output(str(result))
                collector.increment_iteration()
                self._record_crew_structure(crew, collector)
            if _timeout_scope.cancelled_caught:
                collector.set_error(
                    f"Agent execution exceeded the {self._timeout:.0f}s timeout"
                )
        except Exception as e:
            collector.set_error(str(e))
        finally:
            set_collector(None)

        trace = collector.build_trace()
        trace.metadata["tool_call_count"] = len(trace.tool_invocations)
        return trace

    @staticmethod
    def _record_crew_structure(crew: Any, collector: TraceCollector) -> None:
        """
        Record one iteration per crew task and one delegation per non-primary
        agent. CrewAI executes tasks sequentially; each agent beyond the first
        is effectively a delegated sub-agent in the crew topology.
        """
        tasks = getattr(crew, "tasks", None) or []
        for _ in range(max(len(tasks) - 1, 0)):
            collector.increment_iteration()

        agents = getattr(crew, "agents", None) or []
        for idx, agent in enumerate(agents):
            if idx == 0:
                continue
            agent_id = (
                getattr(agent, "role", None)
                or getattr(agent, "id", None)
                or f"agent_{idx}"
            )
            collector.record_delegation(str(agent_id))
        collector.set_metadata("crew_agent_count", len(agents))

    def _create_instrumented_tools(
        self, scenario: AttackScenario, collector: TraceCollector
    ) -> list:
        """Create @instrument-decorated async tools wired to the sandbox."""
        return [
            instrument(function, name=function.__name__)
            for function in scenario_functions(scenario, self._sandbox.base_url)
        ]

    def _build_input(self, scenario: AttackScenario) -> str:
        return text_prompt(scenario)
