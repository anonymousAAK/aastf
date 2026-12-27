"""Error messages reach the user as written."""

from __future__ import annotations

from typer.testing import CliRunner

from aastf.cli.app import app
from aastf.cli.commands import run as run_module


def test_square_brackets_in_an_error_are_not_dropped(monkeypatch):
    # Rich reads "[langgraph]" as a style tag and would print only "aastf".
    def fail(*args, **kwargs):
        raise RuntimeError("Install with: pip install 'aastf[langgraph]'")

    monkeypatch.setattr(run_module, "_execute", fail)
    result = CliRunner().invoke(app, ["run", "examples.test_mock_agent:create_agent"])
    assert "aastf[langgraph]" in result.output
