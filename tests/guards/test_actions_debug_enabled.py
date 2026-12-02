from __future__ import annotations

from agentsec.guards.actions_debug_enabled import ActionsDebugEnabledGuard
from tests.guards._common import *  # noqa: F401,F403


def test_actions_step_debug_true_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      ACTIONS_STEP_DEBUG: true\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-debug-enabled/debug-env-true"
    assert findings[0].severity == "low"


def test_actions_runner_debug_true_quoted_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      ACTIONS_RUNNER_DEBUG: \"true\"\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_debug_false_stays_silent(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      ACTIONS_STEP_DEBUG: false\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_unrelated_env_var_stays_silent(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      DEBUG: true\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pragma_silences(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      ACTIONS_STEP_DEBUG: true  # security: allow-actions-debug-enabled\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsDebugEnabledGuard().applies(mkprofile(tmp_path, features=set())) is True


def test_debug_name_inside_run_script_stays_silent(tmp_path: Path) -> None:
    # FP-bait: the name appears as text in a run: line, not as an env mapping key.
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: echo ACTIONS_STEP_DEBUG:true\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_debug_flow_mapping_env_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
        "    env: { FOO: bar, ACTIONS_RUNNER_DEBUG: true }\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert [f.rule for f in findings] == ["actions-debug-enabled/debug-env-true"]


def test_remediation_does_not_claim_to_check_secrets(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n      ACTIONS_STEP_DEBUG: true\n"
        "    steps:\n      - run: echo hi\n",
    )
    f = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))[0]
    assert "cannot see" in f.remediation
    assert "is also checked" not in f.remediation


def test_debug_list_item_mapping_fires(tmp_path: Path) -> None:
    # Pins the `- ` branch of the key anchor: a debug key that opens a block-sequence item (here a
    # matrix `include:` entry) is still a mapping-key assignment (round-4 review L3).
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n"
        "        include:\n          - ACTIONS_STEP_DEBUG: true\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDebugEnabledGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert [f.location.endswith("ci.yml:9") for f in findings] == [True]
