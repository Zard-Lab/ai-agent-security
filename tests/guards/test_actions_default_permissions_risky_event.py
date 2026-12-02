from __future__ import annotations

from agentsec.guards.actions_default_permissions_risky_event import (
    ActionsDefaultPermissionsRiskyEventGuard,
)
from tests.guards._common import *  # noqa: F401,F403


def test_pull_request_target_no_permissions_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n    branches: [main]\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-default-permissions-risky-event/no-permissions-declared"
    assert findings[0].severity == "medium"


def test_issue_comment_no_permissions_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  issue_comment:\n    types: [created]\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_workflow_level_permissions_silences(tmp_path: Path) -> None:
    # FP-bait: an explicit workflow-level permissions block silences the finding.
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "permissions:\n  contents: read\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_job_level_permissions_silences(tmp_path: Path) -> None:
    # FP-bait: a job-level permissions block also silences the finding.
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_non_risky_trigger_stays_silent(tmp_path: Path) -> None:
    # FP-bait: plain pull_request (sandboxed) isn't the risky-event trigger this rule targets.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pragma_silences(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "# security: allow-actions-default-permissions-risky-event\n"
        "on:\n  pull_request_target:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsDefaultPermissionsRiskyEventGuard().applies(mkprofile(tmp_path, features=set())) is True
