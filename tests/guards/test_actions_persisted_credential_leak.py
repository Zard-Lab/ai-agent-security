from __future__ import annotations

import pytest

from agentsec.guards.actions_persisted_credential_leak import ActionsPersistedCredentialLeakGuard
from tests.guards._common import *  # noqa: F401,F403


def test_unscoped_checkout_fires_medium(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: echo hi\n",
    )
    findings = ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-persisted-credential-leak/unscoped-persisted-credential"
    assert findings[0].severity == "medium"


def test_checkout_plus_upload_artifact_dot_path_fires_high(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: workspace\n"
        "          path: .\n",
    )
    findings = ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-persisted-credential-leak/persisted-credential-artifact-leak"
    assert findings[0].severity == "high"


def test_checkout_plus_upload_artifact_github_workspace_expr_fires_high(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: workspace\n"
        "          path: ${{ github.workspace }}\n",
    )
    findings = ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-persisted-credential-leak/persisted-credential-artifact-leak"


def test_upload_artifact_before_checkout_does_not_correlate(tmp_path: Path) -> None:
    # Bypass check: the dangerous upload must come AFTER the checkout in step order to be a
    # real leak of THIS checkout's credential -- an upload step earlier in the job can't ship a
    # credential that hasn't been persisted yet. Still fires the standalone MEDIUM hygiene rule.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: pre-existing\n"
        "          path: .\n"
        "      - uses: actions/checkout@v4\n",
    )
    findings = ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-persisted-credential-leak/unscoped-persisted-credential"


def test_persist_credentials_false_silences_both_rules(tmp_path: Path) -> None:
    # FP-bait: the documented fix (persist-credentials: false) silences both the standalone
    # hygiene finding and the artifact-leak correlation.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: workspace\n"
        "          path: .\n",
    )
    assert ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_upload_artifact_narrow_path_stays_silent(tmp_path: Path) -> None:
    # FP-bait: an upload-artifact step whose path doesn't cover the checkout (a build output
    # subdirectory, not the workspace root) isn't a credential-leak correlation -- still fires
    # the standalone MEDIUM hygiene rule for the unscoped checkout itself.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: make dist\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: dist\n"
        "          path: dist/\n",
    )
    findings = ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-persisted-credential-leak/unscoped-persisted-credential"


def test_no_checkout_step_stays_silent(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: echo hi\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: x\n"
        "          path: .\n",
    )
    assert ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_pragma_silences_both_rules(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "# security: allow-actions-persisted-credential-leak\n"
        "on:\n  pull_request:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: workspace\n"
        "          path: .\n",
    )
    assert ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsPersistedCredentialLeakGuard().applies(mkprofile(tmp_path, features={"python"})) is True
    assert ActionsPersistedCredentialLeakGuard().applies(mkprofile(tmp_path, features={})) is True


_HEAD = "on: pull_request\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"


def _run(tmp_path: Path) -> list:
    return ActionsPersistedCredentialLeakGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))


def _upload(path_lines: str, name: str = "out") -> str:
    return (
        _HEAD + "      - uses: actions/checkout@v4\n"
        "      - uses: actions/upload-artifact@v4\n"
        f"        with:\n          name: {name}\n          path: {path_lines}\n"
    )


def _rules_of(findings: list) -> list[str]:
    return [f.rule.split("/")[-1] for f in findings]


@pytest.mark.parametrize("path", ["${{ github.workspace }}/dist", "${{ github.workspace }}/build/out"])
def test_narrowed_workspace_path_is_not_a_leak(tmp_path: Path, path: str) -> None:
    # FP-bait: a sub-directory of the workspace is the benign `dist/` shape; only the hygiene rule fires.
    _wf(tmp_path, _upload(path))
    assert _rules_of(_run(tmp_path)) == ["unscoped-persisted-credential"]


def test_workspace_substring_in_another_field_is_not_a_leak(tmp_path: Path) -> None:
    _wf(tmp_path, _upload("dist", name="github.workspace-out"))
    assert _rules_of(_run(tmp_path)) == ["unscoped-persisted-credential"]


@pytest.mark.parametrize("path", ["${{ github.workspace }}", "'${{ github.workspace }}'", "'.'", '"./"'])
def test_whole_workspace_path_still_fires_high(tmp_path: Path, path: str) -> None:
    _wf(tmp_path, _upload(path))
    assert _rules_of(_run(tmp_path)) == ["persisted-credential-artifact-leak"]


@pytest.mark.parametrize("val", ["'false'", '"false"', "false"])
def test_quoted_false_silences(tmp_path: Path, val: str) -> None:
    _wf(
        tmp_path,
        _HEAD + "      - uses: actions/checkout@v4\n        with:\n"
        f"          persist-credentials: {val}\n",
    )
    assert _run(tmp_path) == []


def test_comment_mentioning_persist_false_does_not_silence(tmp_path: Path) -> None:
    # still-fires: a comment is not configuration.
    _wf(tmp_path, _HEAD + "      - uses: actions/checkout@v4 # persist-credentials: false\n")
    assert _rules_of(_run(tmp_path)) == ["unscoped-persisted-credential"]


@pytest.mark.parametrize("uses", ["'actions/checkout@v4'", '"actions/checkout@v4"'])
def test_quoted_uses_is_recognised(tmp_path: Path, uses: str) -> None:
    _wf(tmp_path, _HEAD + f"      - uses: {uses}\n")
    assert _rules_of(_run(tmp_path)) == ["unscoped-persisted-credential"]


def test_block_scalar_path_with_workspace_root_fires_high(tmp_path: Path) -> None:
    _wf(tmp_path, _upload("|\n            dist\n            ."))
    assert _rules_of(_run(tmp_path)) == ["persisted-credential-artifact-leak"]


def test_block_scalar_path_with_only_narrow_dirs_stays_medium(tmp_path: Path) -> None:
    _wf(tmp_path, _upload("|\n            dist\n            build/out"))
    assert _rules_of(_run(tmp_path)) == ["unscoped-persisted-credential"]


def test_four_space_job_indent_is_read(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on: pull_request\njobs:\n    t:\n        runs-on: x\n        steps:\n"
        "            - uses: actions/checkout@v4\n"
        "            - uses: actions/upload-artifact@v4\n"
        "              with:\n                  path: .\n",
    )
    assert _rules_of(_run(tmp_path)) == ["persisted-credential-artifact-leak"]


def test_path_before_uses_inside_the_upload_step_still_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        _HEAD + "      - uses: actions/checkout@v4\n"
        "      - with:\n          path: .\n        uses: actions/upload-artifact@v4\n",
    )
    assert _rules_of(_run(tmp_path)) == ["persisted-credential-artifact-leak"]


def test_path_key_of_a_non_upload_step_is_not_a_leak(tmp_path: Path) -> None:
    # FP-bait: `path: .` belongs to an unrelated action (a cache step), not upload-artifact.
    _wf(
        tmp_path,
        _HEAD + "      - uses: actions/checkout@v4\n"
        "      - uses: actions/cache@v4\n        with:\n          path: .\n          key: k\n",
    )
    assert _rules_of(_run(tmp_path)) == ["unscoped-persisted-credential"]


def test_padded_path_line_is_linear(tmp_path: Path) -> None:
    from tests._timing import assert_growth

    def scan(n: int) -> None:
        d = tmp_path / f"w{n}"
        (d / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (d / ".github" / "workflows" / "ci.yml").write_text(
            _upload("." + " " * n + "x"), encoding="utf-8"
        )
        _run(d)

    assert_growth(scan, [4000, 8000, 16000, 32000], expected="linear")


def test_trailing_comment_on_dangerous_path_still_leaks(tmp_path: Path) -> None:
    # still-fires: the comment is stripped, so `path: .` is still the whole workspace root.
    _wf(tmp_path, _upload(". # all of it"))
    assert _rules_of(_run(tmp_path)) == ["persisted-credential-artifact-leak"]


def test_trailing_comment_on_persist_false_still_silences(tmp_path: Path) -> None:
    # The documented fix keeps working when someone annotates it.
    _wf(
        tmp_path,
        _HEAD + "      - uses: actions/checkout@v4\n"
        "        with:\n          persist-credentials: false # reviewed\n",
    )
    assert _run(tmp_path) == []


def test_many_checkout_steps_scan_linearly(tmp_path: Path) -> None:
    # Each checkout used to rescan every later step for an upload, so a long job was quadratic
    # in its step count (PR #1185 review round 3, N1).
    from tests._timing import assert_growth

    def scan(n: int) -> None:
        d = tmp_path / f"w{n}" / ".github" / "workflows"
        d.mkdir(parents=True, exist_ok=True)
        steps = "      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n" * n
        (d / "ci.yml").write_text(_HEAD + steps, encoding="utf-8")
        _run(tmp_path / f"w{n}")

    assert_growth(scan, [1000, 2000, 4000, 8000], expected="linear")
