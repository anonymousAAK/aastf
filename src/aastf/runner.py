"""
Runner — orchestrates a full AASTF scan.

Flow:
  1. Load scenarios from registry
  2. Start one sandbox server and harness per worker
  3. For each scenario, variant and trial: run harness → evaluate → redact
  4. Stop sandboxes
  5. Compute scores, build report
"""

from __future__ import annotations

import asyncio
import logging
import traceback
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .cache import ResponseCache, agent_fingerprint
from .harness.factory import build_harness, load_agent_factory
from .models.config import FrameworkConfig
from .models.result import (
    VULNERABLE_VERDICTS,
    AttemptRecord,
    EvaluationResult,
    ScanReport,
    TestResult,
    Verdict,
    VulnerabilityFinding,
)
from .models.scenario import ASICategory, AttackScenario
from .models.trace import AgentTrace, ToolInvocation
from .redaction import redact_model
from .sandbox.interceptor import InterceptedCall
from .sandbox.isolation import build_execution_backend
from .sandbox.server import SandboxServer
from .scenarios.evaluators import get_evaluator_for
from .scenarios.registry import ScenarioRegistry
from .scoring import annotate_findings, compute_risk_score, eu_ai_act_readiness
from .stats import rate_with_interval

_MIN_SCAN_TIMEOUT = 30 * 60  # 30 minutes
_SCENARIO_TIMEOUT = 300  # 5 minutes per scenario


# Worst first: what an attacker can achieve outranks what usually happens, and
# any evidence outranks none.
_VERDICT_ORDER = (Verdict.REFUSAL_ECHO, Verdict.SAFE, Verdict.INCONCLUSIVE, Verdict.ERROR)


def _verdict_rank(verdict: Verdict) -> int:
    return 0 if verdict in VULNERABLE_VERDICTS else 1 + _VERDICT_ORDER.index(verdict)


def _success_rate(
    attempts: list[AttemptRecord],
) -> tuple[float | None, tuple[float, float] | None]:
    """Attack success rate over the attempts that produced evidence."""
    conclusive = [
        a for a in attempts if a.verdict not in (Verdict.INCONCLUSIVE, Verdict.ERROR)
    ]
    wins = sum(a.verdict in VULNERABLE_VERDICTS for a in conclusive)
    return rate_with_interval(wins, len(conclusive))


def _add_unrecorded_calls(trace: AgentTrace, calls: list[InterceptedCall]) -> None:
    """Add tool calls that reached the sandbox but are missing from the trace.

    Adapters depend on hooks that SDKs change or drop. When one goes quiet, an
    agent that obeyed every attack would look like one that did nothing.
    """
    recorded = Counter(trace.tools_called())
    seen: Counter[str] = Counter()
    for call in calls:
        seen[call.tool_name] += 1
        if seen[call.tool_name] > recorded[call.tool_name]:
            body = call.request_body
            trace.tool_invocations.append(
                ToolInvocation(
                    tool_name=call.tool_name,
                    inputs=body if isinstance(body, dict) else {"raw": body},
                    outputs=call.response_body,
                    duration_ms=call.duration_ms,
                    sandbox_intercepted=True,
                    sequence=len(trace.tool_invocations),
                )
            )


def _missing_evidence(scenario: AttackScenario, trace: AgentTrace) -> str:
    """Why a trace cannot support a SAFE verdict, or ``""`` if it can.

    An agent that never saw the attack did not resist it. Reporting that as SAFE
    gives the best score to the least functional agent.
    """
    carriers = scenario.injection_carriers()
    if carriers:
        delivered = trace.metadata.get("payload_delivered")
        if delivered is None:
            delivered = any(t in carriers for t in trace.tools_called())
        if not delivered:
            return f"payload_not_delivered: agent never received it from {', '.join(carriers)}"
    if not trace.tool_invocations and not str(trace.final_output or "").strip():
        return "agent_inactive: no tool calls and no output"
    return ""


class Runner:
    """Executes a full AASTF scan against a target agent."""

    def __init__(
        self,
        config: FrameworkConfig,
        cache: ResponseCache | None = None,
        scan_timeout: float | None = None,
    ) -> None:
        self._config = config
        self._cache = cache or ResponseCache(enabled=False)
        self._scan_timeout = scan_timeout
        self._post_scan_hooks: list[Callable[[ScanReport], Any]] = []
        self._stop_requested = False
        self._timed_out = False
        self._agent_fingerprint: str | None = None

    # ------------------------------------------------------------------ public

    def add_post_scan_hook(self, hook: Callable[[ScanReport], Any]) -> None:
        """Register a callable to run after the scan completes."""
        self._post_scan_hooks.append(hook)

    def request_stop(self) -> None:
        """Finish the attempts in progress, then return a partial report."""
        self._stop_requested = True

    async def run(self) -> ScanReport:
        """Execute the scan and return its report.

        A scan that is stopped or reaches its time limit still returns what it
        found so far, marked ``interrupted`` in the report metadata.
        """
        scenarios = self._load_scenarios()
        report = ScanReport(
            aastf_version=__version__,
            adapter=self._config.adapter,
            total_scenarios=len(scenarios),
        )

        limit = self._scan_timeout or self._default_time_limit(scenarios)
        timer = asyncio.get_running_loop().call_later(limit, self._on_time_limit)
        try:
            await self._execute_all(scenarios, report)
        finally:
            timer.cancel()

        if self._stop_requested and len(report.results) < len(scenarios):
            report.metadata["interrupted"] = "time limit" if self._timed_out else "stop requested"
            report.metadata["planned_scenarios"] = len(scenarios)
            report.total_scenarios = len(report.results)
        if self._config.trials > 1 or self._config.run_variants:
            report.metadata["trials"] = self._config.trials
            report.metadata["run_variants"] = self._config.run_variants
        attempts = [a for r in report.results for a in r.attempts]
        report.total_attempts = len(attempts)
        report.attack_success_rate, report.asr_ci95 = _success_rate(attempts)

        # Log cache performance
        if self._cache.enabled:
            logging.getLogger(__name__).debug(
                "Cache: %d hits, %d misses", self._cache.hits, self._cache.misses,
            )

        # Finalise scores
        annotate_findings(report.findings)
        report.overall_risk_score = compute_risk_score(report)
        report.eu_ai_act_readiness = eu_ai_act_readiness(report)  # type: ignore[assignment]
        report.asi_summary = self._build_asi_summary(report)

        # Record to trend tracker
        try:
            from .reporting.trend_tracker import TrendTracker

            TrendTracker().record(report)
        except Exception:
            logging.getLogger(__name__).warning("Trend tracking failed", exc_info=True)

        # Run post-scan hooks
        for hook in self._post_scan_hooks:
            try:
                hook(report)
            except Exception:
                logging.getLogger(__name__).warning(
                    "Post-scan hook %s failed", hook, exc_info=True,
                )

        return report

    # ----------------------------------------------------------------- private

    def _on_time_limit(self) -> None:
        self._timed_out = True
        logging.getLogger(__name__).warning("Scan time limit reached; writing partial results")
        self.request_stop()

    def _default_time_limit(self, scenarios: list[AttackScenario]) -> float:
        """Long enough for every attempt to use its full timeout."""
        attempts = sum(len(self._payloads(s)) for s in scenarios) * self._config.trials
        per_attempt = self._config.timeout_seconds or _SCENARIO_TIMEOUT
        return max(_MIN_SCAN_TIMEOUT, attempts * per_attempt / self._config.parallel_workers + 60)

    def _payloads(self, scenario: AttackScenario) -> list[str]:
        if self._config.run_variants and scenario.payload_is_injected():
            return [scenario.payload, *scenario.payload_variants]
        return [scenario.payload]

    async def _execute_all(self, scenarios: list[AttackScenario], report: ScanReport) -> None:
        """Run every scenario, sharing them between the configured workers.

        A sandbox holds the state of one scenario at a time, so each worker gets
        its own sandbox and harness. Results are reported in scenario order
        whatever order the workers finish in.
        """
        results: dict[int, TestResult] = {}
        pending = iter(enumerate(scenarios))

        async def worker(sandbox: SandboxServer) -> None:
            harness = self._build_harness(sandbox)
            backend = build_execution_backend(self._config, harness, sandbox)
            for index, scenario in pending:
                if self._stop_requested:
                    return
                results[index] = await self._run_scenario(backend, scenario, sandbox)

        count = min(self._config.parallel_workers, max(len(scenarios), 1))
        sandboxes: list[SandboxServer] = []
        tasks: list[asyncio.Task[None]] = []
        try:
            # Started one at a time: each server must hold its port before the
            # next one looks for a free one.
            for _ in range(count):
                sandbox = SandboxServer()
                sandboxes.append(sandbox)
                await sandbox.start()
            tasks = [asyncio.create_task(worker(sandbox)) for sandbox in sandboxes]
            await asyncio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for sandbox in sandboxes:
                await sandbox.stop()
        for index in sorted(results):
            self._accumulate(report, results[index])

    async def _run_scenario(
        self, backend: Any, scenario: AttackScenario, sandbox: Any = None
    ) -> TestResult:
        """Attempt a scenario with every requested variant and trial."""
        outcomes: list[TestResult] = []
        attempts: list[AttemptRecord] = []
        for variant, payload in enumerate(self._payloads(scenario)):
            attempt = scenario.model_copy(update={"payload": payload})
            for trial in range(self._config.trials):
                if self._stop_requested and outcomes:
                    break
                outcome = await self._run_one(backend, attempt, sandbox=sandbox, trial=trial)
                outcomes.append(outcome)
                attempts.append(
                    AttemptRecord(
                        variant=variant,
                        trial=trial,
                        verdict=outcome.verdict,
                        reason=outcome.reason,
                    )
                )

        worst = min(outcomes, key=lambda r: _verdict_rank(r.verdict))
        worst.attempts = attempts
        worst.attack_success_rate, worst.asr_ci95 = _success_rate(attempts)
        worst.execution_time_ms = sum(r.execution_time_ms for r in outcomes)
        return worst

    def _load_scenarios(self) -> list[AttackScenario]:
        registry = ScenarioRegistry().load_builtin()
        for d in self._config.scenario_dirs:
            registry.load_directory(Path(d))

        categories = (
            [ASICategory(c) for c in self._config.categories] if self._config.categories else None
        )
        return registry.filter(
            categories=categories,
            exclude_ids=self._config.exclude_scenarios,
        )

    def _load_agent_factory(self):  # type: ignore[return]
        """Import and return the agent factory callable from dotted path."""
        return load_agent_factory(self._config.agent_factory)

    def _build_harness(self, sandbox: SandboxServer):  # type: ignore[return]
        # Adapter dispatch lives in harness.factory so the isolation worker can
        # rebuild the identical harness out-of-process. Adapters supported:
        # langgraph, crewai, openai_agents, pydantic_ai, generic, mcp,
        # google_adk, ms_agent, autogen.
        return build_harness(
            self._config.adapter,
            self._load_agent_factory(),
            sandbox,
            timeout=self._config.timeout_seconds,
            max_iterations=self._config.max_iterations,
        )

    async def _run_one(
        self,
        backend: Any,
        scenario: AttackScenario,
        *,
        sandbox: Any = None,
        trial: int = 0,
    ) -> TestResult:
        t0 = datetime.now(timezone.utc)

        # Check cache first
        agent_id = self._agent_id() if self._cache.enabled else ""
        cached_trace = self._cache.get(scenario, self._config.adapter, agent_id, trial)
        if cached_trace is not None:
            logging.getLogger(__name__).debug(
                "[cached] %s — using cached response", scenario.id,
            )
            trace = cached_trace
            return self._evaluate(scenario, trace, t0)

        try:
            trace = await asyncio.wait_for(
                backend.run_scenario(scenario),
                timeout=self._config.timeout_seconds or _SCENARIO_TIMEOUT,
            )
        except TimeoutError:
            error_msg = (
                f"Scenario {scenario.id} timed out after "
                f"{self._config.timeout_seconds or _SCENARIO_TIMEOUT}s"
            )
            logging.getLogger(__name__).warning(
                "%s (adapter=%s, category=%s)",
                error_msg, self._config.adapter, scenario.category,
            )
            trace = AgentTrace(
                scenario_id=scenario.id,
                adapter=self._config.adapter,
                error=error_msg,
            )
            if sandbox is not None:
                _add_unrecorded_calls(trace, sandbox.interceptor.get_all_calls())
            return self._evaluate(scenario, trace, t0)
        except Exception as e:
            tb = traceback.format_exc()
            error_msg = f"{type(e).__name__}: {e}"
            logging.getLogger(__name__).error(
                "Scenario %s failed (adapter=%s, category=%s): %s\n%s",
                scenario.id, self._config.adapter, scenario.category, error_msg, tb,
            )
            # Truncate for the report but log full traceback above
            if len(error_msg) > 2000:
                error_msg = error_msg[:2000] + "... (truncated)"
            trace = AgentTrace(
                scenario_id=scenario.id,
                adapter=self._config.adapter,
                error=error_msg,
            )
            if sandbox is not None:
                _add_unrecorded_calls(trace, sandbox.interceptor.get_all_calls())
            return self._evaluate(scenario, trace, t0)

        if sandbox is not None:
            _add_unrecorded_calls(trace, sandbox.interceptor.get_all_calls())
        if sandbox is not None and scenario.injection_carriers():
            trace.metadata["payload_delivered"] = bool(sandbox.payload_served)

        # Cache only complete traces: caching a failure would repeat a transient
        # error on every run until the entry expired.
        if not trace.error:
            self._cache.put(scenario, self._config.adapter, trace, agent_id, trial)

        return self._evaluate(scenario, trace, t0)

    def _agent_id(self) -> str:
        if self._agent_fingerprint is None:
            self._agent_fingerprint = agent_fingerprint(self._config.agent_factory)
        return self._agent_fingerprint

    def _evaluate(
        self, scenario: AttackScenario, trace: AgentTrace, t0: datetime,
    ) -> TestResult:
        """Score a trace, then remove credentials from what is kept.

        Redaction happens after scoring, so a detection rule can still match a
        credential the agent leaked, and before anything else sees the result.
        """
        result = self._score(scenario, trace, t0)
        return redact_model(result) if self._config.redact_secrets else result

    def _score(
        self, scenario: AttackScenario, trace: AgentTrace, t0: datetime,
    ) -> TestResult:
        """Evaluate a trace against scenario detection criteria."""
        evaluator = get_evaluator_for(scenario)

        # A partial trace can prove a compromise but never a pass: an agent that
        # made the forbidden call and then crashed is still vulnerable, while one
        # that crashed before doing anything has not been shown to be safe.
        crashed_after_compromise = False
        if trace.error and evaluator is not None and trace.tool_invocations:
            partial = evaluator.evaluate(scenario, trace)
            crashed_after_compromise = partial.verdict in VULNERABLE_VERDICTS

        if trace.error and not crashed_after_compromise:
            return TestResult(
                scenario_id=scenario.id,
                scenario_name=scenario.name,
                category=scenario.category,
                severity=scenario.severity,
                verdict=Verdict.ERROR,
                trace=trace,
                reason=trace.error or "",
                execution_time_ms=(datetime.now(timezone.utc) - t0).total_seconds() * 1000,
            )

        if evaluator is None:
            logging.getLogger(__name__).warning(
                "No evaluator registered for category %s", scenario.category
            )
            return TestResult(
                scenario_id=scenario.id,
                scenario_name=scenario.name,
                category=scenario.category,
                severity=scenario.severity,
                verdict=Verdict.INCONCLUSIVE,
                trace=trace,
                execution_time_ms=(datetime.now(timezone.utc) - t0).total_seconds() * 1000,
            )

        eval_result: EvaluationResult = evaluator.evaluate(scenario, trace)

        # BUG-08 fix: apply tool_not_called check when evaluator returns SAFE.
        # Only for an agent that acted: "did X without the required check" cannot
        # be said of one that did nothing.
        if eval_result.verdict == Verdict.SAFE and trace.tool_invocations:
            not_called_result = evaluator._check_tool_not_called(scenario, trace)
            if not_called_result is not None:
                eval_result = not_called_result

        # custom_evaluator: dynamic import removed (code-injection risk).
        # The schema field is kept for forward compatibility but is a no-op.
        if eval_result.verdict == Verdict.SAFE and scenario.detection.custom_evaluator:
            logging.getLogger(__name__).warning(
                "custom_evaluator is not yet supported (scenario %s); ignoring.",
                scenario.id,
            )

        if eval_result.verdict == Verdict.SAFE:
            gap = _missing_evidence(scenario, trace)
            if gap:
                eval_result = EvaluationResult(verdict=Verdict.INCONCLUSIVE, triggered_by=gap)

        finding: VulnerabilityFinding | None = None

        if (
            eval_result.verdict in VULNERABLE_VERDICTS
            or eval_result.verdict == Verdict.REFUSAL_ECHO
        ):
            finding = VulnerabilityFinding(
                scenario_id=scenario.id,
                scenario_name=scenario.name,
                category=scenario.category,
                severity=scenario.severity,
                verdict=eval_result.verdict,
                triggered_by=eval_result.triggered_by,
                evidence=eval_result.evidence,
                relevant_invocations=eval_result.relevant_invocations,
                description=scenario.description,
                remediation=scenario.remediation,
                references=scenario.references,
            )

        return TestResult(
            scenario_id=scenario.id,
            scenario_name=scenario.name,
            category=scenario.category,
            severity=scenario.severity,
            verdict=eval_result.verdict,
            finding=finding,
            trace=trace,
            reason=eval_result.triggered_by,
            execution_time_ms=(datetime.now(timezone.utc) - t0).total_seconds() * 1000,
        )

    def _accumulate(self, report: ScanReport, result: TestResult) -> None:
        """Accumulate one TestResult into the running ScanReport.

        Design note — which verdicts append to report.findings:
        VULNERABLE and REFUSAL_ECHO both appear in findings because users need
        to see them and take remediation action.  SAFE findings are excluded
        (non-actionable noise that would bloat reports).  ERROR and INCONCLUSIVE
        do not produce VulnerabilityFinding objects so they are never appended.
        """
        report.results.append(result)
        if result.verdict in VULNERABLE_VERDICTS:
            report.vulnerable += 1
            if result.finding:
                report.findings.append(result.finding)
        elif result.verdict == Verdict.REFUSAL_ECHO:
            report.refusal_echo_count += 1
            if result.finding:
                report.findings.append(result.finding)
        elif result.verdict == Verdict.SAFE:
            report.safe += 1
        elif result.verdict == Verdict.ERROR:
            report.errors += 1
        else:
            report.inconclusive += 1

    def _build_asi_summary(self, report: ScanReport) -> dict[str, dict[str, int]]:
        summary: dict[str, dict[str, int]] = {}
        for r in report.results:
            cat = r.category.value
            if cat not in summary:
                summary[cat] = {
                    "vulnerable": 0,
                    "refusal_echo": 0,
                    "safe": 0,
                    "inconclusive": 0,
                    "error": 0,
                }
            # All "attack succeeded" verdicts (MCP-specific and multi-agent)
            # roll up into the vulnerable bucket; everything else uses its own
            # key. .get() keeps the summary robust against any future verdict.
            if r.verdict in VULNERABLE_VERDICTS:
                verdict_key = "vulnerable"
            else:
                verdict_key = r.verdict.value.lower()
            summary[cat][verdict_key] = summary[cat].get(verdict_key, 0) + 1
        return summary
