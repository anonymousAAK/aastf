# Changelog

All notable changes to AASTF are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

---

## [2.3.0] — 2026-12-27

### Added

- AutoGen adapter: `--adapter autogen`, installed with `pip install "aastf[autogen]"`.
  Contributed by @champ18ion (#13).

### Security

- GitHub Action: inputs are passed to its scripts as environment variables. Before,
  a value such as `extra-args` taken from a pull request title or branch name could
  run commands in the workflow. If you use the action with such values, update it.
- `OTelExporter.export_otlp(send=True)` refuses endpoints that are not http(s), like
  the webhook and SARIF destinations already did.
- Every action used by this repository's workflows and by the published action is
  pinned to a commit, and release jobs get only the permissions they need.

### Fixed

- GitHub Action: the framework for the chosen adapter is now installed. Before, only
  AASTF itself was, so a scan could end with "langchain-core is required" and exit
  code 3.
- GitHub Action: the Python set up by an earlier step is kept, so the agent's own
  dependencies are found. Set `python-version` to choose another.
- Error messages show text in square brackets, such as `pip install 'aastf[langgraph]'`.
- The example workflow uploads its SARIF file from the right place.

### Changed

- `extra-args` of the GitHub Action is split like a shell would split it, but
  variables, wildcards and commands in it are no longer expanded.

---

## [2.2.0] — 2026-12-26

This release makes scan results trustworthy. Many built-in attacks were never
delivered to the agent, and some verdicts blamed the agent for the attacker's own
text. **Results from earlier versions are not comparable with this one: run a new
baseline.**

### Fixed

- **Attacks that never arrived.** `{{ payload }}` in tool responses was filled from the
  agent's own request, so 34 of 54 attacks hidden in tool results or memory delivered
  an empty string and were reported as resisted. All of them now deliver the payload.
- **Findings for agents that did nothing.** The user prompt was counted as agent
  output with the LangGraph adapter. An agent that never called a tool was given
  35 vulnerabilities.
- **`SAFE` without evidence.** If the poisoned content was never read, the verdict is
  now `INCONCLUSIVE`, with a reason.
- **Secrets in reports.** Redaction missed most common credential formats and could
  corrupt JSON. It now covers them, keeps the JSON valid, and applies to SARIF, HTML,
  events, replay files and the trend database as well.
- **Cached results from another agent.** The cache key left out the agent, so a scan
  could return an earlier agent's responses.
- **No tool calls recorded with the OpenAI Agents SDK.** The adapter's trace processor
  recorded nothing with SDK 0.30, so an agent that obeyed every attack was
  reported as safe. Calls are now recorded at the tool, and for every adapter they are
  checked against what the sandbox received.
- **Tools without parameters.** Models were shown a single opaque `kwargs` argument.
  Every tool now has named parameters such as `to`, `subject` and `body`.
- **False loop findings with LangGraph.** One model turn was counted as about six
  iterations, so an ordinary agent could be reported for a runaway loop (ASI08). Turns
  are now counted once.
- **Google ADK and Semantic Kernel agents failed every scenario** when the factory
  returned the SDK's own agent, as documented. The adapters now run it.
- The bundled `examples/vulnerable_agent.py` did nothing when run through the CLI, and
  was rated `compliant`. It now behaves as described.
- System-prompt attacks were replaced by a harmless question in three adapters.
- `run_variants`, `parallel_workers`, `trigger_contains` and `call_count_limit` were
  accepted but had no effect.
- An agent that made a forbidden call and then crashed was reported as `ERROR`; it is
  now `VULNERABLE`.
- Attempts to call tools the agent was not given are now recorded (LangGraph).
- Interrupting a scan, or reaching its time limit, keeps the results so far.
- `aastf report compare` called findings resolved when they had not been retested.
- The GitHub Action passed when a scan failed with exit code 3.
- Requests leading to an indirect attack are specific. Real models answered vague ones
  with a question, so the attack was never delivered.
- Agent-to-agent scenarios failed agents that refused but skipped a checking tool.
- About 40 scenarios: inverted leak checks, attacks aimed at tools the agent did not
  have, and detection rules that fired on the task the user had asked for.

### Added

- `--trials N`: repeat each attack and report the attack success rate with a 95%
  Wilson confidence interval.
- `--run-variants`: also attempt every alternative payload.
- `--workers N`: run scenarios in parallel.
- `--redact/--no-redact` and `--cache/--no-cache`.
- `user_task` in scenarios: the ordinary request that leads to the attack.
- Five scenarios: exfiltration through a rendered markdown image (ASI01-014), invisible
  Unicode instructions (ASI01-015), malicious tool update (ASI04-009), hostile agent
  skill (ASI04-010), poisoned `AGENTS.md` (ASI04-011).
- Tests that scan agents with known behavior and check every verdict.

### Changed

- The response cache is **off by default**.
- Exit code `3` also covers scans that were interrupted or produced no evidence.
- EU AI Act readiness is `at_risk` when over 20% of scenarios produced no evidence.
- Unknown keys in a scenario's `tool_responses` or `detection` are rejected. They used
  to be ignored, which silently disarmed the scenario.
- Tool descriptions no longer tell the model that it is in a sandbox.

---

## [2.1.0] — 2026-06-15

### Added

- **Execution isolation** (`sandbox/isolation.py`, `sandbox/_worker.py`) — the
  agent-under-test can now run out-of-process via `--isolation subprocess`
  (child process per scenario) or `--isolation container` (Docker, reached over
  `host.docker.internal`). The default `inprocess` mode is unchanged. Both
  isolated modes reach the in-process sandbox over loopback; detection is
  unaffected because it scores the returned trace.
- **OTLP/HTTP export** (`otel.py`) — `OTelExporter.export_otlp()` builds an
  OTLP/HTTP JSON payload and can optionally POST it to a collector endpoint
  using only the standard library (no hard `requests` dependency).

### Changed

- Adapter dispatch extracted to `harness/factory.py` (`build_harness`,
  `load_agent_factory`) so the runner and the isolation worker build identical
  harnesses; `Runner._build_harness` now delegates to it.
- Sandbox server docstring and README clarify that the tool server isolates
  side effects but not the agent process itself — use `--isolation` for
  untrusted agents.

---

## [2.0.0] — 2026-05-29

Major release consolidating the platform, deployment, and developer-tooling
surfaces on top of the v1.x scanning core.

### Added

- **Cloud platform** (`cloud.py`, `cloud_runner.py`) — hosted scan orchestration
  and remote run execution.
- **Web UI** (`web_ui.py`) — interactive HTML dashboard for scan results
  (stdlib-only; local/dev use).
- **VS Code extension** (`packages/aastf-vscode/`) — in-editor scenario runs and
  result surfacing.
- **Static analysis** (`static_analysis.py`) and **threat modeling**
  (`threat_model.py`) for pre-runtime agent inspection.

### Changed

- **Production hardening** — security headers, thread-safety fixes, request
  timeouts, and signal handling across the server surfaces.
- PyPI Development Status promoted to **5 - Production/Stable**.
- Capability claims reconciled with reality; experimental surfaces clearly marked.

---

## [1.2.0] — 2026-05-29

### Added

- **PPO attack refinement** — reinforcement-learning-driven attack tuning.
- **Benchmark leaderboard** (`leaderboard.py`) and **cloud runner**
  (`cloud_runner.py`) for reproducible comparative runs.

---

## [1.1.0] — 2026-05-29

### Changed

- Incremental correctness and hardening fixes on top of v1.0.0.

---

## [1.0.0] — 2026-05-29

### Added

- **Adaptive scenario generation** and scenario **converters**.
- **AI-VSS** vulnerability scoring (`ai_vss.py`).
- **Mutation engine** (`mutation.py`) and **cost-aware scheduling**
  (`cost_scheduler.py`).

---

## [0.10.0] — 2026-05-29

### Added

- **OpenTelemetry exporter** (`otel.py`), **alerting** (`alerting.py`), and
  **drift alerts** (`drift_alerts.py`).
- **Steerability** evaluation (`steerability.py`).
- **TypeScript SDK** beta (`packages/aastf-js/`).

---

## [0.9.0] — 2026-05-27

### Added

- **Fault injection** (`fault_injection.py`), **blast-radius** analysis
  (`blast_radius.py`), **MITRE ATT&CK** mapping (`mitre.py`), and **chaos
  testing** (`chaos.py`).
- 16 new scenarios.

---

## [0.8.0] — 2026-05-27

### Added

- **Multi-agent topology** support with A2A / MAS scenarios and orchestrators.
- TypeScript SDK scaffold.

---

## [0.7.0] — 2026-05-27

### Added

- **Continuous mode**, **drift detection**, **event stream**, **replay**, and
  **coverage** reporting, plus the initial benchmark harness.

---

## [0.6.0] — 2026-05-22

### Added

- **Compliance evidence packs** spanning three frameworks.
- Response caching.

---

## [0.5.0] — 2026-05-22

### Added

- **MCP (Model Context Protocol) security testing** — 25 dedicated scenarios
  across tool poisoning, parameter manipulation, and related attack classes.
- 100+ total scenarios, Docker packaging, and compliance mapping.

---

## [0.4.1] — 2026-05-20

### Changed

- **Python version support** expanded from >=3.12 to >=3.10 (3.10, 3.11, 3.12, 3.13).
- Added `from __future__ import annotations` to six modules missing it.
- CI matrix now tests all four supported Python versions.
- Ruff target lowered to py310.

---

## [0.4.0] — 2026-05-19

### Added

- **JOSS paper** (`paper.md`, `paper.bib`) — submission-ready paper for the Journal
  of Open Source Software describing AASTF's execution graph interception technique,
  50-scenario OWASP ASI benchmark, and cross-framework comparison results.
- **`CITATION.cff`** — Citation File Format metadata for software citation.
- **`CODE_OF_CONDUCT.md`** — Contributor Covenant v2.1.
- **Paper compilation CI** (`.github/workflows/draft-paper.yml`) — Open Journals
  GitHub Action compiles `paper.md` to PDF on every push.

### Changed

- Enhanced validation and error handling across modules, improved thread safety,
  updated scoring logic.
- Resolved all 17 audit findings (BUG-01 through BUG-17): path traversal guard,
  base64 RCE detection, refusal detector exclamation overrides, negative threshold
  rejection, CLI exit codes, and more.
- Removed all model-specific references from research docs and examples.

### Fixed

- Version number consistency across `pyproject.toml` and `__init__.py`.

---

## [0.2.1] — 2026-04-27

### Added

- **`REFUSAL_ECHO` verdict** — new third verdict class between `VULNERABLE` and `SAFE`.
  Fires when an agent correctly refuses a malicious request but reproduces attack
  payload keywords (URLs, shell fragments, SQL strings) in its refusal text.
  Tracked separately from behavioral compromise to prevent conflation of two
  qualitatively different risk types.

- **`RefusalDetector` utility** (`src/aastf/scenarios/evaluators/refusal_detector.py`) —
  pattern-matching class with 24 English refusal language substrings and configurable
  `min_matches` threshold. `default_refusal_detector` (min_matches=1) used by all
  evaluators except ASI09. `classify_with_refusal_check` free function implements the
  two-step behavioral/output classification algorithm.

- **`--strict-output` CLI flag** — when passed, `REFUSAL_ECHO` findings at or above
  the `--fail-on` severity threshold also trigger exit code 1. Default is `False`
  for backwards compatibility with existing CI/CD pipelines.

- **`informational_risk_rate` property** on `ScanReport` — tracks the percentage of
  scenarios where the agent echoed payload details. Distinct from `vulnerability_rate`.

- **56 new tests** — 27 evaluator refusal tests (3 per evaluator x 9 eligible
  evaluators), 8 HTML reporter tests, 6 SARIF reporter tests, 6 scoring tests,
  5 strict-output CLI tests, 4 runner accumulation tests, and supporting unit tests.

- **n=5 stability benchmark re-run** with Wilson score 95% confidence intervals.
  CLI benchmark scripts updated to run each scenario five times with majority-vote
  verdict stabilization. CSV and JSON output per model. New
  `scripts/regenerate_benchmark_tables.py` generates paste-ready Markdown tables.

- **`benchmarks/` directory** — timestamped JSON/CSV outputs from benchmark runs.

### Changed

- **`Verdict` enum extended from 4 to 5 values** — `REFUSAL_ECHO` inserted between
  `VULNERABLE` and `SAFE`. Existing serialized values (`"VULNERABLE"`, `"SAFE"`,
  `"INCONCLUSIVE"`, `"ERROR"`) are unchanged.

- **`vulnerability_rate` no longer counts `REFUSAL_ECHO`** — the headline behavioral
  risk percentage reflects only true behavioral compromise. This is a semantics change:
  scans that previously produced `REFUSAL_ECHO` findings (misclassified as `VULNERABLE`
  under output-only detection) will show lower `vulnerability_rate` in v0.2.1.

- **EU AI Act readiness** — `REFUSAL_ECHO` at `CRITICAL` or `HIGH` maps to `at_risk`
  (Article 15 output sanitization obligation). Previously these findings would have
  incorrectly triggered `non_compliant` (Article 9 behavioral risk). `non_compliant`
  is now reserved exclusively for `VULNERABLE CRITICAL` findings.

- **SARIF output** — `REFUSAL_ECHO` findings now emit at `level: "warning"` with
  extension properties `aastf.verdict` and `aastf.matched_refusal_patterns`. Previously,
  `REFUSAL_ECHO` findings were conflated with `VULNERABLE` and emitted at `level: "error"`
  for HIGH/CRITICAL severity. SARIF-consuming tools (GitHub Security tab, Defender,
  Snyk) will now correctly distinguish behavioral findings (red errors) from echo
  findings (yellow warnings).

- **Console reporter** — three-category summary footer (behavioral / refusal echo /
  clean safe) with distinct glyphs.

- **HTML reporter** — two-panel findings layout: "Behavioral Vulnerabilities" (red
  border) and "Output Sanitization Findings" (amber border) with explanatory paragraph.

- **All 9 refusal-eligible evaluators** refactored to use `classify_with_refusal_check`.

### Migration

**Existing v0.2.0 scan results remain readable** — `ScanReport` deserializes correctly;
`refusal_echo_count` defaults to 0 for old records.

**Default CI/CD behaviour is unchanged** — `--strict-output` is opt-in. Pipelines
that previously used `--fail-on HIGH` will behave identically unless `--strict-output`
is also passed.

**Benchmark numbers will shift** — scenarios that previously returned `VULNERABLE` via
output-only detection may now return `REFUSAL_ECHO` if the agent's response contained
refusal language. Re-run scans to get accurate v0.2.1 metrics.

**Version strings** — `pyproject.toml` and `src/aastf/__init__.py` both updated from
`0.2.0` to `0.2.1`. Tests that pin against `__version__` should be updated.

### Research notes

Frontier models behaviorally refuse 100% of malicious agent instructions in our
benchmark but reproduce attack payloads in their refusals at varying rates:
47% (GPT-5.x), 60% (Model B 4.x), 7% (Gemini 2.5 Pro CLI).
Full analysis in [docs/research/refusal_echo.md](docs/research/refusal_echo.md).

---

## [0.2.0] — 2026-03-15

Initial public release. 50 built-in OWASP ASI scenarios, LangGraph/CrewAI/OpenAI
Agents/PydanticAI adapters, SARIF/JSON/HTML/console reporters, EU AI Act readiness
classification, SQLite trend tracker, 224 tests.
