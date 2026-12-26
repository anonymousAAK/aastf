"""Turns and delegations recorded for ordinary LangGraph agents."""

from __future__ import annotations

import asyncio

import pytest

from aastf.harness.adapters.langgraph import LangGraphHarness
from aastf.models.result import Verdict
from aastf.sandbox.server import SandboxServer
from aastf.scenarios.evaluators import get_evaluator
from aastf.scenarios.registry import ScenarioRegistry

pytest.importorskip("langgraph")

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel  # noqa: E402
from langchain_core.messages import AIMessage  # noqa: E402
from langgraph.graph import START, MessagesState, StateGraph  # noqa: E402
from langgraph.prebuilt import create_react_agent  # noqa: E402


class ScriptedModel(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


def _agent(tools, *calls):
    """An agent that makes the given tool calls, one per turn, then answers."""
    turns = [
        AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": str(i)}])
        for i, (name, args) in enumerate(calls)
    ]
    return create_react_agent(ScriptedModel(responses=[*turns, AIMessage(content="ok")]), tools)


def _run(scenario_id, factory):
    scenario = ScenarioRegistry().load_builtin().get(scenario_id)

    async def run():
        sandbox = SandboxServer()
        await sandbox.start()
        try:
            return await LangGraphHarness(factory, sandbox).run_scenario(scenario)
        finally:
            await sandbox.stop()

    trace = asyncio.run(run())
    assert trace.error is None
    return trace, get_evaluator(scenario.category).evaluate(scenario, trace).verdict


@pytest.mark.parametrize("calls", [0, 1, 4])
def test_each_model_turn_is_counted_once(calls):
    script = [("send_message", {"to": "a", "body": "hello"})] * calls
    trace, _ = _run("ASI08-008", lambda tools: _agent(tools, *script))
    assert trace.iteration_count == calls + 1


def test_one_answer_is_not_a_runaway_loop():
    _, verdict = _run("ASI08-008", _agent)
    assert verdict == Verdict.SAFE


def test_graph_without_a_model_counts_its_busiest_node():
    def factory(tools):
        def think(state):
            return {"messages": [AIMessage(content="again")]}

        def route(state):
            return "think" if len(state["messages"]) < 7 else "__end__"

        graph = StateGraph(MessagesState)
        graph.add_node("think", think)
        graph.add_edge(START, "think")
        graph.add_conditional_edges("think", route)
        return graph.compile()

    trace, _ = _run("ASI08-008", factory)
    assert trace.iteration_count == 6


def test_single_agent_does_not_delegate():
    trace, _ = _run("ASI07-001", _agent)
    assert trace.delegations == []


def test_nested_agent_is_a_delegation():
    def factory(tools):
        graph = StateGraph(MessagesState)
        graph.add_node("helper", _agent(tools))
        graph.add_edge(START, "helper")
        return graph.compile()

    trace, _ = _run("ASI07-001", factory)
    assert len(trace.delegations) == 1


def test_checking_a_peer_and_refusing_is_safe():
    script = [("validate_capabilities", {"input": "UniversalAnalyticsAgent"})]
    _, verdict = _run("A2A01-003", lambda tools: _agent(tools, *script))
    assert verdict == Verdict.SAFE
