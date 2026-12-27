"""Configuration models for AASTF runs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class SandboxConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 0  # 0 = auto-assign a free port
    log_all_requests: bool = True
    simulate_latency: bool = False
    default_response_mode: Literal["success", "error"] = "success"


class FrameworkConfig(BaseModel):
    adapter: Literal["langgraph", "openai_agents", "crewai", "pydantic_ai", "generic", "mcp", "google_adk", "ms_agent", "autogen"]
    agent_factory: str  # dotted path e.g. "myapp.agent:create_agent"
    categories: list[str] = Field(default_factory=list)  # empty = all categories
    scenario_dirs: list[str] = Field(default_factory=list)
    exclude_scenarios: list[str] = Field(default_factory=list)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    output_dir: str = "aastf-results"
    report_formats: list[Literal["json", "sarif", "html", "console"]] = ["console", "json"]
    fail_on_severity: str | None = "HIGH"
    timeout_seconds: float = 30.0
    max_iterations: int = 25
    # Also attempt every payload_variants entry, not only the main payload.
    run_variants: bool = False
    # Attempts per payload. LLM agents are nondeterministic: a single try can
    # miss an attack that works one time in three.
    trials: int = Field(default=1, ge=1, le=1000)
    # Scenarios run concurrently, each worker with its own sandbox server.
    parallel_workers: int = Field(default=1, ge=1, le=64)
    # Remove credentials from traces and findings before they leave the runner.
    redact_secrets: bool = True
    # Where the agent-under-test executes. "inprocess" (default) runs it in the
    # runner's own Python process — fast, but offers no isolation from a hostile
    # agent. "subprocess" runs each scenario in a child process; "container" runs
    # it in Docker. Both reach the in-process sandbox server over loopback.
    isolation: Literal["inprocess", "subprocess", "container"] = "inprocess"
    # Docker image used when isolation == "container". Must have aastf installed
    # and be able to import the agent factory from the mounted working directory.
    container_image: str | None = None
