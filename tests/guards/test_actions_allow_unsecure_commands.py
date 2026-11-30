"""Tests for the actions-allow-unsecure-commands guard (§1)."""
from __future__ import annotations

import pytest

from agentsec.guards.actions_allow_unsecure_commands import ActionsAllowUnsecureCommandsGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "actions-allow-unsecure-commands/unsecure-commands-enabled"


def _run(tmp_path: Path, text: str):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "ci.yml").write_text(text, encoding="utf-8")
    return ActionsAllowUnsecureCommandsGuard().run(tmp_path, mkprofile(tmp_path, features=set()))


@pytest.mark.parametrize("value", ["true", "True", "TRUE", '"true"', "'true'", "1", "yes", "on"])
def test_workflow_level_env_fires(tmp_path: Path, value: str) -> None:
    findings = _run(tmp_path, f"on: push\nenv:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: {value}\njobs: {{}}\n")
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "high"
    assert findings[0].location.endswith(":3")


def test_job_and_step_level_fire(tmp_path: Path) -> None:
    text = (
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n"
        "    steps:\n      - run: x\n        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: 'true'  # why\n"
    )
    assert len(_run(tmp_path, text)) == 2


def test_github_env_shell_form_fires(tmp_path: Path) -> None:
    text = 'on: push\njobs:\n  a:\n    steps:\n      - run: echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> $GITHUB_ENV\n'
    assert len(_run(tmp_path, text)) == 1


# FP bait

@pytest.mark.parametrize("value", ["false", '"false"', "0", "no", "''", "${{ vars.UNSECURE }}", "truely"])
def test_non_truthy_values_silent(tmp_path: Path, value: str) -> None:
    assert _run(tmp_path, f"on: push\nenv:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: {value}\n") == []


def test_comment_and_unrelated_silent(tmp_path: Path) -> None:
    text = "on: push\n# ACTIONS_ALLOW_UNSECURE_COMMANDS: true\nenv:\n  OTHER_FLAG: true\n"
    assert _run(tmp_path, text) == []


def test_pragma_silences(tmp_path: Path) -> None:
    text = "on: push\nenv:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true  # security: allow-actions-unsecure-commands\n"
    assert _run(tmp_path, text) == []


def test_subdirectory_workflows_ignored(tmp_path: Path) -> None:
    d = tmp_path / ".github" / "workflows" / "disabled"
    d.mkdir(parents=True)
    (d / "x.yml").write_text("env:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n", encoding="utf-8")
    assert ActionsAllowUnsecureCommandsGuard().run(tmp_path, mkprofile(tmp_path, features=set())) == []


def test_applies_universally() -> None:
    assert ActionsAllowUnsecureCommandsGuard().applies(mkprofile(Path("."), features=set())) is True
