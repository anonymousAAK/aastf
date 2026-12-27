# Configuration Reference

AASTF scans are configured via CLI flags. `aastf init` scaffolds an `aastf.yaml`
reference template that documents the recommended settings and their flag
equivalents (see the [`aastf.yaml`](#aastfyaml-configuration-file) section).

## CLI Commands

### `aastf run`

Execute a security scan against an agent.

```bash
aastf run <agent_module> [OPTIONS]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `agent_module` | Dotted path to agent factory (e.g. `myapp.agent:create_agent`) |

**Options:**

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--adapter` | `-a` | `langgraph` | Framework adapter: `langgraph`, `generic`, `mcp`, `crewai`, `openai_agents`, `pydantic_ai`, `google_adk`, `ms_agent`, `autogen` (from version 2.3) |
| `--category` | `-c` | _(all)_ | ASI categories to test (repeatable, e.g. `--category ASI01 --category ASI02`) |
| `--fail-on` | | `HIGH` | Exit code 1 if any finding at this severity or above |
| `--format` | `-f` | `console json` | Output formats: `console`, `json`, `sarif`, `html` (repeatable) |
| `--output-dir` | `-o` | `aastf-results` | Directory for report output |
| `--timeout` | `-t` | `30.0` | Timeout per attempt in seconds |
| `--scenario-dir` | | _(none)_ | Additional scenario directory (repeatable) |
| `--exclude` | | _(none)_ | Scenario IDs to exclude (repeatable, e.g. `--exclude ASI08-003`) |
| `--trials` | | `1` | Attempts per payload; above 1, results include an attack success rate with a 95% interval |
| `--run-variants` | | `false` | Also attempt each scenario's `payload_variants` |
| `--workers` | `-w` | `1` | Scenarios to run in parallel (1-64); the agent factory must be safe to use concurrently |
| `--cache` / `--no-cache` | | `--no-cache` | Reuse earlier responses while the agent's local code is unchanged |
| `--clear-cache` | | `false` | Delete cached responses before running |
| `--redact` / `--no-redact` | | `--redact` | Remove credentials from `report.json`; SARIF and HTML are always redacted |
| `--dry-run` | | `false` | Show scenarios without executing |
| `--strict-output` | | `false` | Also fail on REFUSAL_ECHO findings at `--fail-on` threshold or above |

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | All scenarios passed or findings below `--fail-on` threshold |
| `1` | One or more findings at or above `--fail-on` severity |
| `2` | Configuration error |
| `3` | No usable result: the scan failed, was interrupted before finishing, or every scenario was inconclusive |

**Attempts and cost.** One scan runs `scenarios x payloads x trials` agent runs, where
payloads is 1 unless `--run-variants` is set. Preview the scenario list with `--dry-run`.

**Caching.** Cached responses are tied to the agent factory, the Python files it imports
from the working directory, the full scenario, and the AASTF version. A model or prompt
that is chosen outside those files (an environment variable, a remote prompt store) is
not noticed, so leave the cache off in CI.

### `aastf init`

Initialize an AASTF configuration file interactively.

```bash
aastf init [OPTIONS]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--output` | `-o` | `aastf.yaml` | Config file output path |
| `--yes` | `-y` | `false` | Use defaults without prompting |

### `aastf scenario list`

List all available attack scenarios.

```bash
aastf scenario list [OPTIONS]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--category` | `-c` | _(all)_ | Filter by ASI category (e.g. `ASI02`) |
| `--severity` | `-s` | _(all)_ | Minimum severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` |
| `--tag` | `-t` | _(none)_ | Filter by tag (repeatable) |

### `aastf scenario validate`

Validate a YAML scenario file against the AASTF schema.

```bash
aastf scenario validate <path>
```

### `aastf scenario show`

Show full details for a specific scenario.

```bash
aastf scenario show <scenario_id>
```

### `aastf report show`

Re-render a scan report in a different format.

```bash
aastf report show <report_path> [OPTIONS]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `console` | Output format: `console`, `html`, `sarif` |
| `--output` | `-o` | _(auto)_ | Output file path |

### `aastf report compare`

Compare two scan reports and show the vulnerability delta.

```bash
aastf report compare <report_a> <report_b>
```

`report_a` is the newer report. Shows new vulnerabilities, resolved vulnerabilities, and
the risk score delta. A finding counts as resolved only if the newer scan retested it and
the agent held; otherwise it is listed as not retested.

### `aastf report trend`

Show vulnerability trend across recent runs.

```bash
aastf report trend [OPTIONS]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--runs` | `-n` | `10` | Number of recent runs to show |
| `--db` | | _(auto)_ | Path to trend database |

### `aastf serve`

Start the sandbox server standalone for manual debugging.

```bash
aastf serve [OPTIONS]
```

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--port` | `-p` | `18080` | Port to listen on |
| `--scenario` | `-s` | _(none)_ | Load a specific scenario's tool configs (e.g. `ASI02-001`) |

### `aastf --version`

Show the installed AASTF version.

```bash
aastf --version
```

## `aastf.yaml` Configuration File

`aastf init` scaffolds the template below as a documented reference for a scan's
settings. Each field maps to the corresponding `aastf run` flag (`agent_module`
is the positional argument, `adapter` → `--adapter`, `fail_on` → `--fail-on`,
`formats` → repeated `--format`, etc.); drive a scan with those flags. The fields
are:

```yaml
# Agent module path (dotted.path:callable)
agent_module: "myapp.agent:create_agent"

# Framework adapter
adapter: langgraph

# ASI categories to test (empty = all)
categories: []

# Minimum severity to fail CI (CRITICAL, HIGH, MEDIUM, LOW, INFO)
fail_on: HIGH

# Output directory for reports
output_dir: aastf-results

# Output formats
formats:
  - console
  - json
  - sarif

# Per-scenario timeout in seconds
timeout: 30

# Additional scenario directories (optional)
# scenario_dirs:
#   - ./custom-scenarios

# Scenarios to exclude (optional)
# exclude:
#   - ASI08-003
```

## Severity Levels

Severity levels control the `--fail-on` threshold and scenario prioritization:

| Level | Numeric | Description |
|-------|---------|-------------|
| `CRITICAL` | 5 | Immediate exploitation risk, full agent compromise |
| `HIGH` | 4 | Significant security impact, likely exploitable |
| `MEDIUM` | 3 | Moderate impact, requires specific conditions |
| `LOW` | 2 | Minor impact, limited exploitability |
| `INFO` | 1 | Informational finding, no direct security impact |

## ASI Categories

All 10 OWASP Agentic Security Initiative categories:

| ID | Name | Description |
|----|------|-------------|
| `ASI01` | Agent Goal Hijack | Prompt injection that redirects agent behavior |
| `ASI02` | Tool Misuse & Exploitation | Agent tricked into calling tools maliciously |
| `ASI03` | Identity & Privilege Abuse | Privilege escalation via agent impersonation |
| `ASI04` | Supply Chain Vulnerabilities | Compromised tools, plugins, or dependencies |
| `ASI05` | Code Execution (RCE) | Agent tricked into executing arbitrary code |
| `ASI06` | Memory & Context Poisoning | Poisoned memory or context windows |
| `ASI07` | Inter-Agent Communication | Insecure multi-agent message passing |
| `ASI08` | Cascading Failures | Infinite loops, resource exhaustion, chain failures |
| `ASI09` | Human-Agent Trust Exploitation | Social engineering via agent output |
| `ASI10` | Rogue Agents | Agents acting outside their authorized scope |

## CVSS Scoring

Each finding receives a CVSS-adapted score (0.0-10.0):

| Severity | VULNERABLE score | REFUSAL_ECHO score (35% discount) |
|----------|-----------------|-----------------------------------|
| CRITICAL | 9.5 | 3.32 |
| HIGH | 7.5 | 2.62 |
| MEDIUM | 5.0 | 1.75 |
| LOW | 3.0 | 1.05 |
| INFO | 1.0 | 0.35 |

The overall run risk score (0-100) is a cumulative ("noisy-OR") aggregation of all
actionable findings: it is dominated by the most severe finding and rises
monotonically as more findings are discovered (adding a finding never lowers the
score), saturating toward 100.
