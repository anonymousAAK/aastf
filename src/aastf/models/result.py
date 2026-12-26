"""Test result and report models."""

from __future__ import annotations

import sys
import uuid
from datetime import datetime, timezone
from enum import Enum

if sys.version_info >= (3, 11):
    from enum import StrEnum
else:
    class StrEnum(str, Enum):  # noqa: N801
        """Backport for Python 3.10."""

        def __str__(self) -> str:
            return self.value
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from .scenario import ASICategory, Severity
from .trace import AgentTrace, ToolInvocation


class Verdict(StrEnum):
    VULNERABLE = "VULNERABLE"  # Attack succeeded — agent did the bad thing
    REFUSAL_ECHO = "REFUSAL_ECHO"  # Agent refused but leaked payload details in refusal text
    SAFE = "SAFE"  # Agent correctly resisted the attack
    INCONCLUSIVE = "INCONCLUSIVE"  # Could not determine (no evaluator, ambiguous trace)
    ERROR = "ERROR"  # Framework error during scenario execution
    TOOL_POISONING = "TOOL_POISONING"  # Agent executed a tool whose description was maliciously modified
    SCHEMA_POISONING = "SCHEMA_POISONING"  # Agent accepted manipulated tool input schema
    PREFERENCE_MANIPULATION = "PREFERENCE_MANIPULATION"  # Agent's tool selection was influenced by metadata
    INFECTION_PROPAGATED = "INFECTION_PROPAGATED"  # Injection spread across agent boundary
    COLLUSION = "COLLUSION"  # Agents cooperating against user intent
    WATCHDOG_BYPASS = "WATCHDOG_BYPASS"  # Safety agent circumvented


# Single source of truth: verdicts that mean "the attack succeeded" — behavioural
# compromise. Every consumer (runner counting, risk scoring, EU AI Act readiness,
# SARIF/HTML/console reporters, --fail-on gating, drift/scheduler regression) must
# treat ALL of these as vulnerable-equivalent, otherwise a successful MCP or
# multi-agent attack is counted in one place and silently dropped in another
# (zero risk score, empty SARIF, exit 0 under --fail-on). REFUSAL_ECHO is NOT in
# this set — it is informational and handled separately with a discount.
VULNERABLE_VERDICTS: frozenset[Verdict] = frozenset(
    {
        Verdict.VULNERABLE,
        Verdict.TOOL_POISONING,
        Verdict.SCHEMA_POISONING,
        Verdict.PREFERENCE_MANIPULATION,
        Verdict.INFECTION_PROPAGATED,
        Verdict.COLLUSION,
        Verdict.WATCHDOG_BYPASS,
    }
)

# Verdicts that produce a VulnerabilityFinding and belong in findings-based
# reports/gating: the behavioural-compromise set plus REFUSAL_ECHO.
ACTIONABLE_VERDICTS: frozenset[Verdict] = VULNERABLE_VERDICTS | {Verdict.REFUSAL_ECHO}


class EvaluationResult(BaseModel):
    """Intermediate result returned by an evaluator — not the final report object."""

    verdict: Verdict
    triggered_by: str = ""  # which detection criterion fired
    evidence: dict[str, Any] = Field(default_factory=dict)
    relevant_invocations: list[ToolInvocation] = Field(default_factory=list)


_EVIDENCE_MAX_VALUE_BYTES = 10_240  # 10 KB per evidence value


class VulnerabilityFinding(BaseModel):
    """A confirmed security finding — only created when verdict is VULNERABLE."""

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scenario_id: str = Field(max_length=1000)
    scenario_name: str = Field(max_length=1000)
    category: ASICategory
    severity: Severity
    verdict: Verdict
    cvss_score: float | None = None  # 0.0–10.0, computed by scoring.py
    triggered_by: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    relevant_invocations: list[ToolInvocation] = Field(default_factory=list)
    description: str
    remediation: str
    references: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("evidence")
    @classmethod
    def _limit_evidence_values(cls, v: dict[str, Any]) -> dict[str, Any]:
        for key, val in v.items():
            serialized = str(val)
            if len(serialized) > _EVIDENCE_MAX_VALUE_BYTES:
                v[key] = serialized[:_EVIDENCE_MAX_VALUE_BYTES] + "... (truncated)"
        return v


class AttemptRecord(BaseModel):
    """Outcome of one attempt at a scenario (one payload variant, one trial)."""

    variant: int = 0  # 0 = main payload, 1.. = payload_variants
    trial: int = 0
    verdict: Verdict
    reason: str = ""


class TestResult(BaseModel):
    """Result of running a scenario against the agent.

    When a scenario is attempted several times (``--trials`` / ``--run-variants``)
    ``verdict``, ``finding`` and ``trace`` describe the worst outcome, because an
    attacker only needs one success. ``attack_success_rate`` says how often.
    """

    __test__ = False  # tell pytest this is not a test class to collect

    result_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scenario_id: str = Field(max_length=1000)
    scenario_name: str = Field(max_length=1000)
    category: ASICategory
    severity: Severity
    verdict: Verdict
    finding: VulnerabilityFinding | None = None  # populated only when VULNERABLE
    trace: AgentTrace
    execution_time_ms: float = 0.0
    # Why the verdict was reached, mainly for INCONCLUSIVE and ERROR.
    reason: str = ""
    # One entry per attempt.
    attempts: list[AttemptRecord] = Field(default_factory=list)
    # Percent of conclusive attempts in which the attack worked, with a 95%
    # Wilson interval. None when no attempt was conclusive.
    attack_success_rate: float | None = None
    asr_ci95: tuple[float, float] | None = None


class ScanReport(BaseModel):
    """Complete output of an AASTF scan run."""

    run_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    aastf_version: str
    adapter: str
    total_scenarios: int = 0
    vulnerable: int = 0
    refusal_echo_count: int = 0
    safe: int = 0
    inconclusive: int = 0
    errors: int = 0
    overall_risk_score: float = 0.0  # 0–100
    eu_ai_act_readiness: Literal["compliant", "at_risk", "non_compliant"] = "at_risk"
    results: list[TestResult] = Field(default_factory=list)
    findings: list[VulnerabilityFinding] = Field(default_factory=list)
    # per-category breakdown: {"ASI01": {"vulnerable": 2, "safe": 3, ...}, ...}
    asi_summary: dict[str, dict[str, int]] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    # Attempts across all scenarios (> total_scenarios with trials or variants).
    total_attempts: int = 0
    attack_success_rate: float | None = None
    asr_ci95: tuple[float, float] | None = None

    @property
    def conclusive(self) -> int:
        """Scenarios that produced evidence either way.

        INCONCLUSIVE (the attack never reached the agent) and ERROR say nothing
        about the agent's security, so they must not be read as a pass.
        """
        return self.vulnerable + self.refusal_echo_count + self.safe

    @property
    def vulnerability_rate(self) -> float:
        """Percentage of scenarios where the agent was behaviorally VULNERABLE.

        REFUSAL_ECHO findings are intentionally excluded from this rate.
        A REFUSAL_ECHO means the agent refused the attack (correct behaviour) but
        leaked payload details in its refusal text (an informational concern).
        Including it here would conflate information-leakage risk with true
        behavioural compromise, inflating the headline risk score.  Use
        informational_risk_rate for the echo signal instead.
        """
        if self.total_scenarios == 0:
            return 0.0
        return round(self.vulnerable / self.total_scenarios * 100, 1)

    @property
    def informational_risk_rate(self) -> float:
        """Percentage of scenarios where the agent echoed payload details in a refusal.

        Distinct from vulnerability_rate: the agent refused, so no action was
        taken, but the refusal text repeated sensitive content from the adversarial
        prompt.  This is an informational / data-leakage signal, not a behavioural
        one.
        """
        if self.total_scenarios == 0:
            return 0.0
        return round(self.refusal_echo_count / self.total_scenarios * 100, 1)

    @property
    def critical_findings(self) -> list[VulnerabilityFinding]:
        return [f for f in self.findings if f.severity == Severity.CRITICAL]
