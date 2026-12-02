from __future__ import annotations

from agentsec.guards.actions_confused_deputy_merge import ActionsConfusedDeputyMergeGuard
from tests.guards._common import *  # noqa: F401,F403


def test_actor_only_gate_with_merge_fires_high(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n    types: [opened, synchronize]\n"
        "jobs:\n"
        "  dependabot:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ github.actor == 'dependabot[bot]' }}\n"
        "    steps:\n"
        "      - run: gh pr merge --auto --squash ${{ github.event.pull_request.html_url }}\n"
        "        env:\n"
        "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-confused-deputy-merge/actor-only-merge-gate"
    assert findings[0].severity == "high"


def test_renovate_actor_also_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n"
        "  renovate:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ github.actor == 'renovate[bot]' }}\n"
        "    steps:\n"
        "      - run: gh pr review --approve ${{ github.event.pull_request.html_url }}\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_fork_check_present_stays_silent(tmp_path: Path) -> None:
    # FP-bait: the recommended fix -- verify the PR isn't from a fork before merging.
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n"
        "  dependabot:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ !github.event.pull_request.head.repo.fork && github.actor == 'dependabot[bot]' }}\n"
        "    steps:\n"
        "      - run: gh pr merge --auto --squash ${{ github.event.pull_request.html_url }}\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_trusted_verification_action_stays_silent(tmp_path: Path) -> None:
    # FP-bait: the recommended fix -- use a trusted metadata/permission-verification action.
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n"
        "  dependabot:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ github.actor == 'dependabot[bot]' }}\n"
        "    steps:\n"
        "      - uses: dependabot/fetch-metadata@v2\n"
        "      - run: gh pr merge --auto --squash ${{ github.event.pull_request.html_url }}\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_no_merge_command_stays_silent(tmp_path: Path) -> None:
    # FP-bait: the actor check alone, without a privileged merge/approve command, isn't this
    # guard's target pattern.
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n"
        "  dependabot:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ github.actor == 'dependabot[bot]' }}\n"
        "    steps:\n"
        "      - run: echo just logging, not merging\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pull_request_not_target_stays_silent(tmp_path: Path) -> None:
    # FP-bait: plain pull_request (sandboxed, no base-repo secrets) isn't the confused-deputy risk.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n"
        "  dependabot:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ github.actor == 'dependabot[bot]' }}\n"
        "    steps:\n"
        "      - run: gh pr merge --auto --squash ${{ github.event.pull_request.html_url }}\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pragma_silences(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "# security: allow-actions-confused-deputy-merge\n"
        "on:\n  pull_request_target:\n"
        "jobs:\n"
        "  dependabot:\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ github.actor == 'dependabot[bot]' }}\n"
        "    steps:\n"
        "      - run: gh pr merge --auto --squash ${{ github.event.pull_request.html_url }}\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsConfusedDeputyMergeGuard().applies(mkprofile(tmp_path, features=set())) is True


def test_pr_user_login_bot_check_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n  auto:\n    runs-on: ubuntu-latest\n"
        "    if: github.event.pull_request.user.login == 'dependabot[bot]'\n"
        "    steps:\n      - run: gh pr merge --auto --squash $URL\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert [f.rule for f in findings] == ["actions-confused-deputy-merge/actor-only-merge-gate"]


def test_commented_fork_check_does_not_silence(tmp_path: Path) -> None:
    # A `head.repo.fork` mention in a comment is not a fork check.
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n  auto:\n    runs-on: ubuntu-latest\n"
        "    if: github.actor == 'dependabot[bot]'\n"
        "    steps:\n"
        "      # TODO add head.repo.fork check\n"
        "      - run: gh pr merge --auto --squash $URL\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1


def test_commented_merge_command_stays_silent(tmp_path: Path) -> None:
    # FP-bait: the merge command is only in a comment.
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n  auto:\n    runs-on: ubuntu-latest\n"
        "    if: github.actor == 'dependabot[bot]'\n"
        "    steps:\n"
        "      # later: gh pr merge --auto\n"
        "      - run: echo labelled\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pr_user_login_with_fork_check_stays_silent(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request_target:\n"
        "jobs:\n  auto:\n    runs-on: ubuntu-latest\n"
        "    if: github.event.pull_request.user.login == 'dependabot[bot]' && "
        "!github.event.pull_request.head.repo.fork\n"
        "    steps:\n      - run: gh pr merge --auto --squash $URL\n",
    )
    findings = ActionsConfusedDeputyMergeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []
