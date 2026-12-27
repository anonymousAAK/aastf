"""The published GitHub Action, checked without a runner."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[2]
ACTION = yaml.safe_load(
    (ROOT / ".github/actions/aastf-scan/action.yml").read_text(encoding="utf-8")
)
STEPS = ACTION["runs"]["steps"]
WORKFLOWS = sorted((ROOT / ".github").rglob("*.yml"))


@pytest.mark.parametrize("step", [s for s in STEPS if "run" in s], ids=lambda s: s["name"])
def test_no_expression_inside_a_script(step):
    # ${{ }} is pasted into the script before bash sees it, so a value could run commands.
    assert "${{" not in step["run"]


def test_every_adapter_has_the_extra_the_action_installs():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    listed = re.search(r"\((.*)\)", ACTION["inputs"]["adapter"]["description"]).group(1)
    for adapter in listed.split(", "):
        if adapter != "generic":
            extra = adapter.replace("_", "-")
            assert re.search(rf"^{extra} = \[", pyproject, re.M), adapter


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_actions_are_pinned_to_a_commit(path):
    for ref in re.findall(r"uses:\s*(\S+)", path.read_text(encoding="utf-8")):
        assert ref.startswith("./") or re.search(r"@[0-9a-f]{40}$", ref), ref
