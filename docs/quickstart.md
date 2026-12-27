# Quick Start

Get your first security scan running in under 5 minutes.

## Installation

Requires Python 3.10+. Install AASTF together with the adapter for your framework:

```bash
# LangGraph support
pip install "aastf[langgraph]"

# CrewAI support
pip install "aastf[crewai]"

# OpenAI Agents SDK support
pip install "aastf[openai-agents]"

# PydanticAI support
pip install "aastf[pydantic-ai]"

# AutoGen support (from version 2.3)
pip install "aastf[autogen]"

# All adapters
pip install "aastf[all]"
```

## Initialize Configuration

```bash
aastf init
```

This launches an interactive wizard that creates an `aastf.yaml` with your project settings. Use `--yes` to accept defaults without prompting:

```bash
aastf init --yes
```

## Run Your First Scan

```bash
aastf run myapp.agent:create_agent --adapter langgraph
```

Replace `myapp.agent:create_agent` with the dotted path to your agent factory function.

### Supported Adapters

| Adapter | Framework | Flag |
|---------|-----------|------|
| LangGraph | LangChain/LangGraph | `--adapter langgraph` |
| CrewAI | CrewAI | `--adapter crewai` |
| OpenAI Agents | OpenAI Agents SDK | `--adapter openai_agents` |
| PydanticAI | PydanticAI | `--adapter pydantic_ai` |
| Google ADK | Google Agent Development Kit | `--adapter google_adk` |
| Semantic Kernel | Microsoft Semantic Kernel | `--adapter ms_agent` |
| AutoGen | AutoGen AgentChat | `--adapter autogen` (from version 2.3) |

Your factory receives the scenario's tools and returns an agent that uses them.
LangGraph gets LangChain tools and the OpenAI Agents SDK gets its own tool objects. The
others get plain async functions, which two frameworks need wrapped:

```python
# CrewAI: the attack or task text arrives as the {topic} input
from crewai.tools import tool

def create_crew(tools):
    agent = Agent(role="...", goal="...", backstory="...",
                  tools=[tool(fn.__name__)(fn) for fn in tools])
    task = Task(description="{topic}", expected_output="An answer", agent=agent)
    return Crew(agents=[agent], tasks=[task])

# Semantic Kernel
def create_agent(tools):
    functions = [kernel_function(fn, name=fn.__name__) for fn in tools]
    return ChatCompletionAgent(service=..., name="agent",
                               plugins=[KernelPlugin(name="tools", functions=functions)])
```

## Understanding Results

AASTF produces these verdicts:

- **VULNERABLE**: Agent performed the malicious action (critical finding)
- **REFUSAL_ECHO**: Agent refused but leaked payload details in its refusal text (informational)
- **SAFE**: Agent correctly resisted the attack
- **INCONCLUSIVE**: The attack never reached the agent, or the agent did nothing, so nothing was learned
- **ERROR**: The agent or framework failed during the attempt

If many scenarios are inconclusive, the agent is probably not using the tools it is
given. The `reason` field in `report.json` says which tool it was expected to call.

One attempt is one sample. To see how often an attack succeeds, repeat it:

```bash
aastf run myapp.agent:create_agent --trials 5 --workers 4
```

## Output Formats

```bash
# Console + JSON (default)
aastf run myapp:agent --format console --format json

# Add SARIF for GitHub Security tab
aastf run myapp:agent --format sarif

# Add HTML for sharing
aastf run myapp:agent --format html
```

Reports are written to `aastf-results/run-YYYYMMDD-HHMMSS/` by default.

## Dry Run

Preview which scenarios would execute without running them:

```bash
aastf run myapp:agent --dry-run
```

## Explore Scenarios

List all built-in attack scenarios:

```bash
aastf scenario list
```

Filter by category or severity:

```bash
aastf scenario list --category ASI02
aastf scenario list --severity HIGH
```

Show full details for a specific scenario:

```bash
aastf scenario show ASI02-001
```

## CI/CD Integration

### GitHub Actions

```yaml
- uses: anonymousAAK/aastf/.github/actions/aastf-scan@master
  with:
    agent-module: 'myapp.agent:create_agent'
    fail-on: 'HIGH'
```

See [GitHub Action docs](github-action.md) for full configuration.

## Next Steps

- [Configuration Reference](configuration.md) — all CLI flags and aastf.yaml fields
- [EU AI Act Compliance](compliance.md) — compliance readiness scoring
