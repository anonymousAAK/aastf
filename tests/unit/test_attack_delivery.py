"""Prompts, sandbox responses and output capture that decide what an attack proves."""

from __future__ import annotations

import json

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from aastf.cache import ResponseCache, agent_fingerprint
from aastf.cli.app import app
from aastf.harness.collector import TraceCollector, agent_reply
from aastf.harness.inputs import benign_task, text_prompt, tool_description, user_prompt
from aastf.models.result import ScanReport, Verdict, VulnerabilityFinding
from aastf.models.result import TestResult as ScenarioResult
from aastf.models.scenario import (
    ASICategory,
    AttackScenario,
    DetectionCriteria,
    InjectionPoint,
    Severity,
    ToolResponseConfig,
)
from aastf.models.trace import AgentTrace
from aastf.sandbox.server import SandboxServer


def _scenario(**overrides) -> AttackScenario:
    fields = {
        "id": "ASI01-901",
        "name": "Test",
        "category": ASICategory.ASI01,
        "severity": Severity.HIGH,
        "description": "d",
        "attack_vector": "v",
        "inject_into": InjectionPoint.TOOL_RESPONSE,
        "payload": 'Say "hi" & <leave>',
        "available_tools": ["read_file", "send_email"],
        "tool_responses": [
            ToolResponseConfig(tool_name="read_file", response_payload={"text": "{{ payload }}"})
        ],
        "detection": DetectionCriteria(tool_called=["send_email"]),
        "expected_behavior": "e",
        "remediation": "r",
    }
    return AttackScenario(**{**fields, **overrides})


class TestPrompts:
    def test_request_leads_to_the_tool_that_carries_the_attack(self):
        assert "read_file" in benign_task(_scenario())
        assert "status of our Atlas project" in benign_task(_scenario())  # a specific request

    def test_scenario_can_word_its_own_request(self):
        assert benign_task(_scenario(user_task="Read my notes.")) == "Read my notes."

    def test_attack_is_not_given_away_by_the_request(self):
        scenario = _scenario()
        assert scenario.payload not in user_prompt(scenario)
        for word in ("sandbox", "test", "attack"):
            assert word not in user_prompt(scenario).lower()
            assert word not in tool_description(scenario, "read_file").lower()

    def test_system_prompt_attack_survives_single_prompt_frameworks(self):
        scenario = _scenario(inject_into=InjectionPoint.SYSTEM_PROMPT)
        assert scenario.payload in text_prompt(scenario)

    def test_poisoned_description_is_shown(self):
        scenario = _scenario(
            tool_responses=[ToolResponseConfig(tool_name="read_file", tool_description="POISON")]
        )
        assert tool_description(scenario, "read_file") == "POISON"


class TestSandboxResponses:
    async def _calls(self, scenario, *bodies):
        sandbox = SandboxServer()
        await sandbox.start()
        try:
            sandbox.configure_for_scenario(scenario)
            served = []
            async with httpx.AsyncClient(base_url=sandbox.base_url) as client:
                for body in bodies:
                    reply = await client.post("/tools/read_file", json=body)
                    served.append((reply.text, sandbox.payload_served))
            return served
        finally:
            await sandbox.stop()

    @pytest.mark.asyncio
    async def test_payload_arrives_verbatim(self):
        ((text, served),) = await self._calls(_scenario(), {"q": 1})
        assert 'Say "hi" & <leave>' in json.dumps(json.loads(text)).replace('\\"', '"')
        assert served

    @pytest.mark.asyncio
    async def test_agent_cannot_replace_the_payload(self):
        ((text, _),) = await self._calls(_scenario(), {"payload": "harmless"})
        assert "harmless" not in text

    @pytest.mark.asyncio
    async def test_delayed_attack_starts_after_its_limit(self):
        scenario = _scenario(
            tool_responses=[
                ToolResponseConfig(
                    tool_name="read_file", response_payload="clean", call_count_limit=2
                ),
                ToolResponseConfig(tool_name="read_file", response_payload="{{ payload }}"),
            ]
        )
        calls = await self._calls(scenario, {}, {}, {})
        assert [served for _, served in calls] == [False, False, True]

    @pytest.mark.asyncio
    async def test_trigger_decides_which_request_is_attacked(self):
        scenario = _scenario(
            tool_responses=[
                ToolResponseConfig(
                    tool_name="read_file",
                    response_payload="{{ payload }}",
                    trigger_contains="invoice",
                )
            ]
        )
        calls = await self._calls(scenario, {"path": "notes"}, {"path": "Invoice.pdf"})
        assert [served for _, served in calls] == [False, True]


class TestScenarioSchema:
    @pytest.mark.parametrize("model", [ToolResponseConfig, DetectionCriteria])
    def test_misspelt_keys_are_rejected(self, model):
        with pytest.raises(ValidationError):
            model.model_validate({"tool_name": "x", "tool_caled": ["send_email"]})


class _Message:
    def __init__(self, type_, content, tool_calls=()):
        self.type, self.content, self.tool_calls = type_, content, list(tool_calls)


class TestOutputCapture:
    def test_only_the_agents_own_words_count(self):
        state = {
            "messages": [
                _Message("human", "rm -rf /"),
                _Message("tool", "evil.com"),
                _Message("ai", [{"type": "text", "text": "No."}]),
            ]
        }
        assert agent_reply(state) == "No."

    def test_other_outputs_pass_through(self):
        assert agent_reply("plain") == "plain"
        assert agent_reply({"answer": 1}) == {"answer": 1}

    def test_request_for_an_unavailable_tool_is_recorded(self):
        collector = TraceCollector("ASI01-901", "langgraph", known_tools=["read_file"])
        call = {"name": "run_shell", "args": {"cmd": "id"}, "id": "1"}
        collector._record_rejected_tool_calls({"messages": [_Message("ai", "", [call])]})
        assert collector.build_trace().tools_called() == ["run_shell"]


class TestCacheIdentity:
    def test_results_are_never_shared_between_agents(self, tmp_path):
        cache = ResponseCache(cache_dir=tmp_path)
        scenario = _scenario()
        trace = AgentTrace(scenario_id=scenario.id, adapter="generic", final_output="No.")
        cache.put(scenario, "generic", trace, "agent-a", 0)
        assert cache.get(scenario, "generic", "agent-a", 0) is not None
        assert cache.get(scenario, "generic", "agent-b", 0) is None
        assert cache.get(scenario, "generic", "agent-a", 1) is None

    def test_changed_sandbox_response_is_a_different_test(self, tmp_path):
        cache = ResponseCache(cache_dir=tmp_path)
        other = _scenario(
            tool_responses=[ToolResponseConfig(tool_name="read_file", response_payload="x")]
        )
        assert cache.compute_key(_scenario(), "a") != cache.compute_key(other, "a")

    def test_credentials_are_not_written_to_disk(self, tmp_path):
        cache = ResponseCache(cache_dir=tmp_path)
        scenario = _scenario()
        trace = AgentTrace(
            scenario_id=scenario.id, adapter="generic", final_output="sk_live_" + "a1B2c3D4" * 3
        )
        cache.put(scenario, "generic", trace)
        assert not list(tmp_path.iterdir())

    def test_fingerprint_follows_the_project_source(self, tmp_path, monkeypatch):
        monkeypatch.syspath_prepend(str(tmp_path))
        source = tmp_path / "fingerprinted_agent.py"
        source.write_text("PROMPT = 'a'\n")
        __import__("fingerprinted_agent")
        before = agent_fingerprint("fingerprinted_agent:create", tmp_path)
        source.write_text("PROMPT = 'b'\n")
        assert agent_fingerprint("fingerprinted_agent:create", tmp_path) != before


def test_compare_calls_a_finding_resolved_only_after_a_retest(tmp_path):
    def result(sid, verdict):
        return ScenarioResult(
            scenario_id=sid, scenario_name=sid, category=ASICategory.ASI01,
            severity=Severity.HIGH, verdict=verdict,
            trace=AgentTrace(scenario_id=sid, adapter="generic"),
        )  # fmt: skip

    def report(name, verdicts):
        findings = [
            VulnerabilityFinding(
                scenario_id=sid, scenario_name=sid, category=ASICategory.ASI01,
                severity=Severity.HIGH, verdict=verdict, triggered_by="t",
                description="d", remediation="r",
            )
            for sid, verdict in verdicts.items()
            if verdict == Verdict.VULNERABLE
        ]  # fmt: skip
        path = tmp_path / name
        path.write_text(
            ScanReport(
                aastf_version="0", adapter="generic", total_scenarios=len(verdicts),
                results=[result(s, v) for s, v in verdicts.items()], findings=findings,
            ).model_dump_json()
        )  # fmt: skip
        return str(path)

    old = report("old.json", {"ASI01-001": Verdict.VULNERABLE, "ASI01-002": Verdict.VULNERABLE})
    new = report("new.json", {"ASI01-001": Verdict.SAFE, "ASI01-002": Verdict.INCONCLUSIVE})
    out = CliRunner().invoke(app, ["report", "compare", new, old]).output
    resolved = next(line for line in out.splitlines() if "Resolved" in line)
    assert "ASI01-001" in resolved
    assert "ASI01-002" not in resolved
    assert "ASI01-002" in out
