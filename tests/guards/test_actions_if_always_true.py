from __future__ import annotations

from agentsec.guards.actions_if_always_true import ActionsIfAlwaysTrueGuard
from tests.guards._common import *  # noqa: F401,F403


def test_two_expression_blocks_fires_high(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - if: ${{ github.actor == 'trusted-bot' }} && ${{ github.event_name == 'push' }}\n"
        "        run: echo hi\n",
    )
    findings = ActionsIfAlwaysTrueGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-if-always-true/multiple-expression-blocks"
    assert findings[0].severity == "high"


def test_job_level_if_two_blocks_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
        "    if: ${{ github.repository_owner == 'org' }} || ${{ github.event_name == 'workflow_dispatch' }}\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsIfAlwaysTrueGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_single_expression_block_stays_silent(tmp_path: Path) -> None:
    # FP-bait: the correct form -- one block, boolean operator inside it.
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - if: ${{ github.actor == 'trusted-bot' && github.event_name == 'push' }}\n"
        "        run: echo hi\n",
    )
    findings = ActionsIfAlwaysTrueGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_bare_function_if_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a plain single-expression if: with no `${{ }}` wrapper at all.
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - if: success()\n        run: echo hi\n",
    )
    findings = ActionsIfAlwaysTrueGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pragma_silences(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - if: ${{ a }} && ${{ b }}  # security: allow-actions-if-always-true\n"
        "        run: echo hi\n",
    )
    findings = ActionsIfAlwaysTrueGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsIfAlwaysTrueGuard().applies(mkprofile(tmp_path, features=set())) is True
