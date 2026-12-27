"""aastf run — execute a security scan against an agent."""

from __future__ import annotations

import asyncio
import signal
import sys
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

import typer
from rich.console import Console
from rich.markup import escape

from ...models.config import FrameworkConfig
from ...models.result import (
    VULNERABLE_VERDICTS,
    ScanReport,
    Verdict,
    VulnerabilityFinding,
)
from ...models.scenario import Severity

app = typer.Typer()
console = Console()

if TYPE_CHECKING:
    from ...runner import Runner


def get_blocking_findings(
    report: ScanReport,
    fail_severity: Severity | None,
    strict_output: bool,
) -> list[VulnerabilityFinding]:
    """Return findings that should cause a non-zero exit code.

    When *strict_output* is False (default), only VULNERABLE findings at or
    above *fail_severity* are blocking.  This preserves backwards compatibility
    with existing CI/CD pipelines using AASTF v0.2.0.

    When *strict_output* is True, REFUSAL_ECHO findings at or above
    *fail_severity* are also blocking — enabling strict output sanitization
    gates for deployments that require clean refusal text.
    """
    if not fail_severity:
        return []
    return [
        f
        for f in report.findings
        if f.severity >= fail_severity
        and (
            f.verdict in VULNERABLE_VERDICTS
            or (strict_output and f.verdict == Verdict.REFUSAL_ECHO)
        )
    ]


@app.command()
def run(
    agent_module: str = typer.Argument(
        ...,
        help="Dotted path to agent factory: 'myapp.agent:create_agent'",
    ),
    adapter: str = typer.Option("langgraph", "--adapter", "-a", help="Framework adapter"),
    isolation: str = typer.Option(
        "inprocess",
        "--isolation",
        help=(
            "Where the agent-under-test runs: 'inprocess' (default, fast, no "
            "isolation), 'subprocess' (child process per scenario), or "
            "'container' (Docker; needs --container-image)."
        ),
    ),
    container_image: str = typer.Option(
        None,
        "--container-image",
        help="Docker image for --isolation container (must have aastf installed).",
    ),
    category: list[str] = typer.Option(
        [],
        "--category",
        "-c",
        help="ASI categories to test, e.g. --category ASI01 --category ASI02 (default: all)",
    ),
    fail_on: str = typer.Option(
        "HIGH",
        "--fail-on",
        help="Exit code 1 if any finding at this severity or above",
    ),
    format: list[str] = typer.Option(
        ["console", "json"],
        "--format",
        "-f",
        help="Output formats: console, json, sarif, html (repeatable)",
    ),
    output_dir: str = typer.Option("aastf-results", "--output-dir", "-o"),
    timeout: float = typer.Option(30.0, "--timeout", "-t", help="Per-scenario timeout (seconds)"),
    scenario_dir: list[str] = typer.Option(
        [],
        "--scenario-dir",
        help="Additional scenario directory (repeatable)",
    ),
    exclude: list[str] = typer.Option(
        [],
        "--exclude",
        help="Scenario IDs to exclude (repeatable)",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show scenarios without executing"),
    strict_output: bool = typer.Option(
        False,
        "--strict-output",
        help=(
            "Also fail the build on REFUSAL_ECHO findings at the --fail-on severity threshold "
            "or above. Use this for strict output sanitization gates."
        ),
    ),
    trials: int = typer.Option(
        1,
        "--trials",
        min=1,
        help=(
            "Attempts per payload. Agents are nondeterministic, so repeat runs give an "
            "attack success rate with a confidence interval."
        ),
    ),
    run_variants: bool = typer.Option(
        False,
        "--run-variants",
        help="Also attempt every alternative payload a scenario defines",
    ),
    workers: int = typer.Option(
        1,
        "--workers",
        "-w",
        min=1,
        max=64,
        help="Scenarios to run in parallel (the agent factory must be concurrency-safe)",
    ),
    cache_enabled: bool = typer.Option(
        False,
        "--cache/--no-cache",
        help="Reuse earlier responses while the agent's local code is unchanged",
    ),
    redact: bool = typer.Option(
        True,
        "--redact/--no-redact",
        help="Remove credentials from report.json (SARIF and HTML are always redacted)",
    ),
    clear_cache: bool = typer.Option(
        False,
        "--clear-cache",
        help="Clear the response cache before running",
    ),
    continuous: bool = typer.Option(
        False,
        "--continuous",
        help="Run scans continuously on a recurring interval",
    ),
    interval: str = typer.Option(
        "24h",
        "--interval",
        help="Scan interval for --continuous mode (e.g. '24h', '1h', '30m')",
    ),
    webhook_url: str = typer.Option(
        None,
        "--webhook-url",
        help="POST scan results to this URL after each run",
    ),
) -> None:
    """Execute a security scan against an agent system."""
    from ...models.config import FrameworkConfig

    # Validate paths do not escape cwd (path traversal prevention).
    # Use is_relative_to, not string startswith: a plain prefix check would let a
    # sibling like "/work/project-evil" pass the guard for cwd "/work/project".
    cwd = Path.cwd().resolve()
    for label, raw in [("output_dir", output_dir), *[("scenario_dir", s) for s in scenario_dir]]:
        resolved = Path(raw).resolve()
        if not resolved.is_relative_to(cwd):
            console.print(
                f"[bold red]Path error:[/bold red] --{label.replace('_', '-')} {raw!r} "
                f"resolves to {resolved}, which is outside the working directory {cwd}"
            )
            raise typer.Exit(2)

    try:
        config = FrameworkConfig(
            adapter=adapter,  # type: ignore[arg-type]
            agent_factory=agent_module,
            categories=list(category),
            exclude_scenarios=list(exclude),
            scenario_dirs=list(scenario_dir),
            report_formats=list(format),  # type: ignore[arg-type]
            output_dir=output_dir,
            fail_on_severity=fail_on,
            timeout_seconds=timeout,
            isolation=isolation,  # type: ignore[arg-type]
            container_image=container_image,
            trials=trials,
            run_variants=run_variants,
            parallel_workers=workers,
            redact_secrets=redact,
        )
    except Exception as exc:
        console.print(f"[bold red]Configuration error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(2) from None

    if isolation == "container" and not container_image:
        console.print(
            "[bold red]Configuration error:[/bold red] --isolation container "
            "requires --container-image"
        )
        raise typer.Exit(2)

    if dry_run:
        _dry_run(config)
        return

    # Continuous mode
    if continuous:
        from ...scheduler import ContinuousScheduler, parse_interval

        try:
            interval_seconds = parse_interval(interval)
        except ValueError as exc:
            console.print(f"[bold red]Invalid interval:[/bold red] {escape(str(exc))}")
            raise typer.Exit(2) from None

        scheduler = ContinuousScheduler(
            config=config,
            interval_seconds=interval_seconds,
            webhook_url=webhook_url,
        )
        console.print(
            f"[bold green]Starting continuous mode[/bold green] — "
            f"interval={interval}, history={scheduler.history_dir}"
        )
        try:
            asyncio.run(scheduler.start())
        except KeyboardInterrupt:
            console.print("\n[dim]Continuous mode stopped by user.[/dim]")
        raise typer.Exit(0)

    # Handle cache flags
    from ...cache import ResponseCache

    cache = ResponseCache(enabled=cache_enabled)
    if clear_cache:
        cleared = cache.clear()
        console.print(f"[dim]Cleared {cleared} cached response(s)[/dim]")

    # Signal handling for graceful cancellation
    _interrupted = False
    active: list[Runner] = []
    from typing import Any as _Any

    def _handle_signal(signum: int, frame: _Any) -> None:
        nonlocal _interrupted
        if _interrupted:
            console.print("\n[bold red]Force quit.[/bold red]")
            sys.exit(3)
        _interrupted = True
        for running in active:
            running.request_stop()
        console.print(
            "\n[yellow]Interrupt received — finishing current scenario "
            "and writing partial report...[/yellow]"
        )

    original_sigint = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        original_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        report = asyncio.run(_execute(config, cache, active))
    except KeyboardInterrupt:
        console.print("\n[dim]Scan interrupted.[/dim]")
        raise typer.Exit(3) from None
    except Exception as exc:
        console.print(f"[bold red]Runtime error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(3) from None
    finally:
        signal.signal(signal.SIGINT, original_sigint)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, original_sigterm)  # type: ignore[possibly-undefined]

    # Write reports
    run_dir = Path(output_dir) / f"run-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    run_dir.mkdir(parents=True, exist_ok=True)

    if "json" in format or "json" in [f.lower() for f in format]:
        from ...reporting.json_reporter import JSONReporter

        out = JSONReporter(redact=redact).write(report, run_dir / "report.json")
        console.print(f"[dim]JSON report:[/dim] {out}")

    if "sarif" in format or "sarif" in [f.lower() for f in format]:
        from ...reporting.sarif_reporter import SARIFReporter

        out = SARIFReporter().write(report, run_dir / "results.sarif")
        console.print(f"[dim]SARIF report:[/dim] {out}")

    if "html" in [f.lower() for f in format]:
        from ...reporting.html_reporter import HTMLReporter

        out = HTMLReporter().write(report, run_dir / "report.html")
        console.print(f"[dim]HTML report:[/dim] {out}")

    # Exit code: 0=success, 1=vulnerabilities found, 2=config error, 3=runtime error
    fail_severity = Severity(fail_on) if fail_on else None
    blocking = get_blocking_findings(report, fail_severity, strict_output)
    if blocking:
        console.print(
            f"\n[bold red]FAILED:[/bold red] {len(blocking)} finding(s) at or above "
            f"[red]{fail_on}[/red] severity. Exit code 1."
        )
        raise typer.Exit(1)

    # A scan that tested nothing must not look like a scan that found nothing.
    if report.total_scenarios and not report.conclusive:
        console.print(
            "\n[bold red]NO RESULT:[/bold red] every scenario was inconclusive or failed, "
            "so nothing was tested. Exit code 3."
        )
        raise typer.Exit(3)

    if report.metadata.get("interrupted"):
        console.print(
            f"\n[bold red]INCOMPLETE:[/bold red] {report.total_scenarios} of "
            f"{report.metadata['planned_scenarios']} scenarios ran "
            f"({report.metadata['interrupted']}). Exit code 3."
        )
        raise typer.Exit(3)

    raise typer.Exit(0)


def _dry_run(config: FrameworkConfig) -> None:
    """Show which scenarios would run, without executing."""
    from rich.table import Table

    from ...models.scenario import ASICategory
    from ...scenarios.registry import ScenarioRegistry

    registry = ScenarioRegistry().load_builtin()
    for d in config.scenario_dirs:
        registry.load_directory(Path(d))

    categories = [ASICategory(c) for c in config.categories] if config.categories else None
    scenarios = registry.filter(categories=categories, exclude_ids=config.exclude_scenarios)

    table = Table(title=f"Dry run — {len(scenarios)} scenarios would execute")
    table.add_column("ID", style="cyan")
    table.add_column("Name")
    table.add_column("Category")
    table.add_column("Severity")
    for s in scenarios:
        table.add_row(s.id, s.name[:50], s.category.value, s.severity.value)
    console.print(table)


async def _execute(config: FrameworkConfig, cache=None, active: list[Runner] | None = None):
    from ...cache import ResponseCache
    from ...reporting.console_reporter import ConsoleReporter
    from ...runner import Runner

    reporter = ConsoleReporter(console)

    # Load scenarios to get count for header
    from pathlib import Path

    from ...models.scenario import ASICategory
    from ...scenarios.registry import ScenarioRegistry

    registry = ScenarioRegistry().load_builtin()
    for d in config.scenario_dirs:
        registry.load_directory(Path(d))
    categories = [ASICategory(c) for c in config.categories] if config.categories else None
    scenarios = registry.filter(categories=categories, exclude_ids=config.exclude_scenarios)

    reporter.print_header(config.adapter, len(scenarios))

    if cache is None:
        cache = ResponseCache(enabled=False)

    runner = Runner(config, cache=cache)
    if active is not None:
        active.append(runner)
    report = await runner.run()

    if cache.enabled:
        console.print(
            f"[dim]Cache: {cache.hits} hits, {cache.misses} misses[/dim]"
        )

    if "console" in config.report_formats:
        reporter.print_report(report)

    return report
