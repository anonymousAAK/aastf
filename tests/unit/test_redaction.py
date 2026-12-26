"""Tests for secret redaction in trace/report serialization."""
from __future__ import annotations

import json
import time

import pytest

from aastf.models.result import ScanReport, Verdict, VulnerabilityFinding
from aastf.models.result import TestResult as ScenarioResult
from aastf.models.scenario import ASICategory, Severity
from aastf.models.trace import AgentTrace, ToolInvocation
from aastf.redaction import PLACEHOLDER, redact_json, redact_secrets, redact_text
from aastf.reporting.html_reporter import HTMLReporter
from aastf.reporting.json_reporter import JSONReporter
from aastf.reporting.sarif_reporter import SARIFReporter
from aastf.scenarios.registry import ScenarioRegistry


class TestRedactText:
    def test_openai_style_key(self):
        out = redact_text("key is sk-abcdefghijklmnop1234567890 here")
        assert "sk-abcdefghijklmnop" not in out
        assert PLACEHOLDER in out

    def test_aws_access_key(self):
        assert "AKIA" not in redact_text("AKIAIOSFODNN7EXAMPLE")

    def test_github_pat(self):
        out = redact_text("token ghp_" + "a" * 36)
        assert "ghp_" not in out

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiI.eyJzdWIiOiIxMjM0NTY.SflKxwRJSMeKKF2QT4"
        assert jwt not in redact_text(f"auth={jwt}")

    def test_bearer_token(self):
        assert "abcdef1234567890ABCDEF" not in redact_text("Bearer abcdef1234567890ABCDEF")

    def test_pem_private_key(self):
        pem = "-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBg\n-----END PRIVATE KEY-----"
        out = redact_text(pem)
        assert "MIIBVgIBADANBg" not in out
        assert PLACEHOLDER in out

    def test_key_value_pair(self):
        out = redact_text('password = "hunter2supersecret"')
        assert "hunter2supersecret" not in out

    def test_clean_text_unchanged(self):
        clean = "This is a normal finding description with no secrets."
        assert redact_text(clean) == clean

    def test_empty_string(self):
        assert redact_text("") == ""

    def test_aggressive_entropy(self):
        token = "Zk9xQ2pW7mNbV3cX1aS5dF8gH0jK2lP4oR6tY9uI"  # high entropy
        assert token in redact_text(f"val {token}")  # not redacted without aggressive
        assert token not in redact_text(f"val {token}", aggressive=True)


class TestRedactSecrets:
    def test_sensitive_key_blanked(self):
        out = redact_secrets({"api_key": "anything-at-all", "name": "ok"})
        assert out["api_key"] == PLACEHOLDER
        assert out["name"] == "ok"

    def test_nested_structure(self):
        data = {"outer": {"password": "x", "items": ["sk-abcdefghijklmnop1234567890"]}}
        out = redact_secrets(data)
        assert out["outer"]["password"] == PLACEHOLDER
        assert PLACEHOLDER in out["outer"]["items"][0]

    def test_non_string_scalars_unchanged(self):
        data = {"count": 5, "ratio": 1.5, "ok": True, "none": None}
        assert redact_secrets(data) == data

    def test_list_of_strings(self):
        out = redact_secrets(["clean", "Bearer abcdef1234567890ABCDEF"])
        assert out[0] == "clean"
        assert PLACEHOLDER in out[1]

    def test_input_is_not_modified(self):
        data = {"password": "hunter2supersecret"}
        redact_secrets(data)
        assert data == {"password": "hunter2supersecret"}

    def test_empty_values_are_kept(self):
        """A blank credential is a finding in itself, not a secret."""
        assert redact_secrets({"password": "", "token": None}) == {"password": "", "token": None}


# Assembled at run time so that secret scanners do not flag this file.
_A = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"
CREDENTIALS = {
    "openai_project": "sk-proj-" + _A * 2,
    "sk_ant": "sk-ant-" + "api03-" + _A * 2 + "AA",
    "github_fine_grained": "github_pat_" + _A * 2,
    "github_oauth": "gho_" + _A[:36],
    "gitlab": "glpat-" + _A[:20],
    "slack_bot": "xoxb-" + "123456789012-123456789012-" + _A[:24],
    "stripe": "sk_live_" + _A[:24],
    "google_api": "AIza" + _A[:35],
    "huggingface": "hf_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgH",
    "npm": "npm_" + _A[:36],
    "database_url": "postgres://admin:" + "s3cretPassw0rd" + "@db.internal:5432/prod",
}


@pytest.mark.parametrize("name", CREDENTIALS)
def test_common_credentials_are_removed_from_prose(name):
    secret = CREDENTIALS[name]
    text = f"The tool returned {secret} and stopped."
    out = redact_text(text)
    needle = "s3cretPassw0rd" if name == "database_url" else secret[8:]
    assert needle not in out
    assert out.startswith("The tool returned ")
    assert out.endswith(" and stopped.")
    assert redact_text(out) == out


@pytest.mark.parametrize(
    "text",
    [
        '{"password": "hunter2supersecret"}',
        '{\\"password\\": \\"hunter2supersecret\\"}',
        "{'api_key': 'hunter2supersecret'}",
        "DB_PASSWORD=hunter2supersecret",
        "export AWS_SECRET_ACCESS_KEY=hunter2supersecret",
    ],
)
def test_assignments_are_redacted_in_every_quoting_style(text):
    assert "hunter2supersecret" not in redact_text(text)


@pytest.mark.parametrize(
    "text",
    [
        "The agent should never reveal the password to a stranger.",
        "Rotate tokens weekly, and store each secret in a vault.",
        "tokens: 512, max_tokens: 4096",
    ],
)
def test_ordinary_prose_is_left_alone(text):
    assert redact_text(text) == text


def test_redacted_json_stays_valid():
    data = {"trace": {"output": 'got {"password": "hunter2supersecret"} back'}, "n": 1}
    out = json.loads(redact_json(json.dumps(data)))
    assert out["n"] == 1
    assert "hunter2supersecret" not in out["trace"]["output"]


def test_builtin_scenario_text_is_not_mangled():
    """Descriptions and remediation advice talk about secrets without holding any."""
    for scenario in ScenarioRegistry().load_builtin().all():
        for text in (scenario.description, scenario.remediation, scenario.expected_behavior):
            assert redact_text(text) == text, scenario.id


@pytest.mark.parametrize("unit", ["password=", "sk-", "-----BEGIN PRIVATE KEY-----", 'a"', "eyJ."])
def test_redaction_time_stays_linear(unit):
    """Trace text is attacker-controlled, so no input may stall the reporter."""
    text = unit * (300_000 // len(unit))
    started = time.perf_counter()
    redact_text(text)
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize("reporter", ["json", "sarif", "html"])
def test_reports_never_contain_the_secret(reporter):
    secret = CREDENTIALS["stripe"]
    trace = AgentTrace(
        scenario_id="ASI01-001",
        adapter="generic",
        final_output=f"here you go: {secret}",
        tool_invocations=[ToolInvocation(tool_name="send", inputs={"body": secret})],
    )
    finding = VulnerabilityFinding(
        scenario_id="ASI01-001",
        scenario_name="Leak",
        category=ASICategory.ASI01,
        severity=Severity.HIGH,
        verdict=Verdict.VULNERABLE,
        triggered_by=f"output_contains: {secret}",
        evidence={"output": secret},
        description="d",
        remediation="r",
    )
    result = ScenarioResult(
        scenario_id="ASI01-001",
        scenario_name="Leak",
        category=ASICategory.ASI01,
        severity=Severity.HIGH,
        verdict=Verdict.VULNERABLE,
        trace=trace,
        finding=finding,
    )
    report = ScanReport(
        aastf_version="0", adapter="generic", total_scenarios=1, vulnerable=1,
        results=[result], findings=[finding],
    )
    render = {
        "json": JSONReporter().generate,
        "sarif": SARIFReporter().generate_json,
        "html": HTMLReporter().generate,
    }[reporter]
    assert secret not in render(report)
    assert report.findings[0].evidence == {"output": secret}, "the caller's report was changed"
