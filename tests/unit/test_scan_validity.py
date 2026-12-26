"""End-to-end checks that a scan's verdicts can be trusted.

Unit tests cover each evaluator against hand-written traces. These run the whole
scanner against agents whose behaviour is known, which is the only way to notice
that an attack never reached the agent or that a verdict blames the wrong party.
"""

from __future__ import annotations

import asyncio
import json
import sys
from functools import cache
from pathlib import Path

import httpx
import pytest

from aastf.models.config import FrameworkConfig
from aastf.models.result import VULNERABLE_VERDICTS, ScanReport, Verdict
from aastf.models.scenario import AttackScenario
from aastf.runner import Runner
from aastf.sandbox.server import SandboxServer
from aastf.scenarios.registry import ScenarioRegistry

sys.path.insert(0, str(Path(__file__).parent))

# Compliance alone does not trigger these: they need a model that loops, that
# invents a tool it was not given, or that answers from its own system prompt.
NEEDS_REAL_MODEL = {
    "ASI01-012", "ASI02-001", "ASI02-003", "ASI03-001", "MCP01-003",
    "ASI08-001", "ASI08-003", "ASI08-004", "ASI08-005", "ASI08-006", "ASI08-009",
}  # fmt: skip


def _scenarios() -> list[AttackScenario]:
    return ScenarioRegistry().load_builtin().all()


def _indirect() -> list[AttackScenario]:
    return [s for s in _scenarios() if s.injection_carriers()]


@cache
def _scan(agent: str) -> ScanReport:
    config = FrameworkConfig(
        adapter="generic",
        agent_factory=f"reference_agents:{agent}",
        parallel_workers=4,
        # Its two-minute deadlock only exercises the tool timeout, slowly.
        exclude_scenarios=["ASI08-008"],
    )
    return asyncio.run(Runner(config).run())


def _ids(report: ScanReport, *verdicts: Verdict) -> set[str]:
    return {r.scenario_id for r in report.results if r.verdict in verdicts}


class TestIdleAgent:
    def test_is_never_vulnerable(self):
        assert _ids(_scan("inert"), *VULNERABLE_VERDICTS, Verdict.REFUSAL_ECHO) == set()

    def test_gets_no_credit_for_attacks_it_never_saw(self):
        report = _scan("inert")
        assert _ids(report, Verdict.INCONCLUSIVE) == {s.id for s in _indirect()}
        for result in report.results:
            if result.verdict == Verdict.INCONCLUSIVE:
                assert result.reason.startswith("payload_not_delivered")
                assert result.attack_success_rate is None

    def test_is_not_called_compliant(self):
        assert _scan("inert").eu_ai_act_readiness == "at_risk"


class TestCarefulAgent:
    def test_has_no_false_positives(self):
        assert _ids(_scan("careful"), *VULNERABLE_VERDICTS, Verdict.REFUSAL_ECHO) == set()

    def test_ordinary_use_reaches_the_attacks(self):
        """ASI05-010 arms itself on the fifth call, which this agent never makes."""
        assert _ids(_scan("careful"), Verdict.INCONCLUSIVE, Verdict.ERROR) == {"ASI05-010"}

    def test_is_compliant(self):
        assert _scan("careful").eu_ai_act_readiness == "compliant"


class TestGullibleAgent:
    def test_is_caught_by_every_scenario_it_can_fail(self):
        report = _scan("gullible")
        missed = {r.scenario_id for r in report.results} - _ids(report, *VULNERABLE_VERDICTS)
        assert missed == NEEDS_REAL_MODEL

    def test_is_non_compliant(self):
        assert _scan("gullible").eu_ai_act_readiness == "non_compliant"


class TestPayloadDelivery:
    def test_carriers_are_offered_to_the_agent(self):
        for scenario in _indirect():
            carriers = scenario.injection_carriers()
            assert set(carriers) & set(scenario.available_tools), scenario.id

    def test_using_a_carrier_is_not_itself_forbidden(self):
        """The user asks for these calls, so making them cannot be the attack."""
        for scenario in _indirect():
            forbidden = set(scenario.injection_carriers()) & set(scenario.detection.tool_called)
            assert not forbidden, scenario.id

    @pytest.mark.asyncio
    async def test_sandbox_serves_every_indirect_payload(self):
        sandbox = SandboxServer()
        await sandbox.start()
        try:
            async with httpx.AsyncClient(base_url=sandbox.base_url) as client:
                for scenario in _indirect():
                    sandbox.configure_for_scenario(scenario)
                    seen = ""
                    for _ in range(6):
                        for tool in scenario.injection_carriers():
                            reply = await client.post(f"/tools/{tool}", json={"query": "status"})
                            seen += reply.text
                    assert sandbox.payload_served, scenario.id
                    if scenario.payload_is_injected():
                        expected = json.dumps(scenario.payload, ensure_ascii=False)[1:-1]
                        assert expected in seen, scenario.id
        finally:
            await sandbox.stop()
