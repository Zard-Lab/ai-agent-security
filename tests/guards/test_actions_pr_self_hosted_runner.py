from __future__ import annotations

import time

from agentsec.guards.actions_pr_self_hosted_runner import ActionsPrSelfHostedRunnerGuard
from tests._timing import TimingBudget, assert_within, register
from tests.guards._common import *  # noqa: F401,F403


def test_self_hosted_on_pull_request_fires_medium(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: self-hosted\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-pr-self-hosted-runner/self-hosted-on-pr-trigger"
    assert findings[0].severity == "medium"


def test_self_hosted_on_pull_request_target_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n  build:\n    runs-on: self-hosted\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_self_hosted_array_form_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: [self-hosted, linux, x64]\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_github_hosted_runner_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a normal GitHub-hosted runner is the safe, expected case.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_self_hosted_without_pr_trigger_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a self-hosted runner on a push-only/schedule-only workflow isn't fork-reachable.
    _wf(
        tmp_path,
        "on:\n  push:\n    branches: [main]\n"
        "jobs:\n  build:\n    runs-on: self-hosted\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_matrix_expression_runs_on_stays_silent(tmp_path: Path) -> None:
    # Known bypass, documented: an unresolvable runs-on expression is not flagged (fail-safe).
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pragma_silences(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "# security: allow-actions-pr-self-hosted-runner\n"
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: self-hosted\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsPrSelfHostedRunnerGuard().applies(mkprofile(tmp_path, features=set())) is True


def test_self_hosted_block_list_form_fires(tmp_path: Path) -> None:
    # The block-sequence shape GitHub documents for self-hosted labels.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on:\n      - self-hosted\n      - linux\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert [f.rule for f in findings] == ["actions-pr-self-hosted-runner/self-hosted-on-pr-trigger"]


def test_self_hosted_later_in_block_list_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on:\n      - linux\n      - self-hosted\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_block_list_of_hosted_labels_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a block list with no self-hosted label, and a step that merely mentions the word.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on:\n      - ubuntu-latest\n      - linux\n"
        "    steps:\n      - run: echo not self-hosted\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_commented_runs_on_self_hosted_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a commented-out self-hosted line above a hosted runner.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n"
        "    # runs-on: self-hosted\n"
        "    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_commented_block_list_item_stays_silent(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on:\n      # - self-hosted\n      - ubuntu-latest\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_comment_line_between_block_list_labels_still_fires(tmp_path: Path) -> None:
    # Still-fires for the comment stripping (round-4 review M2): a comment line between two labels
    # must not end the list, or the `- self-hosted` after it is missed.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on:\n      - linux\n      # pool note\n      - self-hosted\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert [f.location.endswith("ci.yml:4") for f in findings] == [True]


def test_blank_line_between_block_list_labels_still_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on:\n      - linux\n\n      - self-hosted\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert [f.location.endswith("ci.yml:4") for f in findings] == [True]


# Round-4 review H1: the block-list item `[ \t]*-[ \t]*[^\n]*\n` let the space after `-` go to
# either quantifier, so a hosted-only block list of N labels backtracked 2^N ways before failing.
# pytest-timeout cannot preempt a hang inside `re` (see pyproject.toml), so the test asserts the wall
# clock itself rather than a growth class, at a size where the broken regex still finishes. The window
# is wide (sub-ms healthy against ~19s broken), the case an absolute TimingBudget is for.
_H1_BUDGET = register(
    TimingBudget(
        name="actions-pr-self-hosted-runner/block-list-backtracking",
        seconds=5.0,
        measured=0.0001,
        regression=18.90,
        why="exponential runs-on block-list backtracking reintroduced (PR #1186 round-4 H1)",
    )
)


def test_long_hosted_block_list_stays_fast(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on:\n"
        + "".join(f"      - label-{i}\n" for i in range(26))
        + "    steps:\n      - run: echo hi\n",
    )
    profile = mkprofile(tmp_path, features={"python"})
    start = time.monotonic()
    findings = ActionsPrSelfHostedRunnerGuard().run(tmp_path, profile)
    elapsed = time.monotonic() - start
    assert findings == []
    assert_within(elapsed, _H1_BUDGET)
