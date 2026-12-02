from __future__ import annotations

import pytest

from agentsec.guards.actions_container_credential_hardcoded import (
    ActionsContainerCredentialHardcodedGuard,
)
from tests.guards._common import *  # noqa: F401,F403


def test_job_container_hardcoded_password_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    container:\n"
        "      image: registry.example.com/app:latest\n"
        "      credentials:\n"
        "        username: deploy\n"
        "        password: hunter2hunter2\n",
    )
    findings = ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-container-credential-hardcoded/hardcoded-registry-password"
    assert findings[0].severity == "high"


def test_services_entry_hardcoded_password_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    services:\n"
        "      db:\n"
        "        image: registry.example.com/postgres:16\n"
        "        credentials:\n"
        "          username: deploy\n"
        "          password: hunter2hunter2\n",
    )
    findings = ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-container-credential-hardcoded/hardcoded-registry-password"


def test_expression_password_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a `${{ secrets.* }}` expression is the documented fix, not a finding.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    container:\n"
        "      image: registry.example.com/app:latest\n"
        "      credentials:\n"
        "        username: deploy\n"
        "        password: ${{ secrets.REGISTRY_PASSWORD }}\n",
    )
    assert ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_quoted_expression_password_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a quoted expression is still an expression.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    container:\n"
        "      image: registry.example.com/app:latest\n"
        "      credentials:\n"
        "        username: deploy\n"
        "        password: '${{ secrets.REGISTRY_PASSWORD }}'\n",
    )
    assert ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_unrelated_credentials_key_without_container_or_services_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a `credentials:`-shaped key that never appears under container:/services: at all
    # (no such key anywhere in the file) must not fire -- guards against a coincidental match.
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: echo hi\n"
        "        env:\n"
        "          credentials:\n"
        "            username: someone\n"
        "            password: not-a-real-finding-shape\n",
    )
    assert ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_no_password_field_stays_silent(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  pull_request:\n"
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    container:\n"
        "      image: registry.example.com/app:latest\n"
        "      credentials:\n"
        "        username: deploy\n",
    )
    assert ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_pragma_silences_finding(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "# security: allow-actions-container-credential-hardcoded\n"
        "on:\n  pull_request:\n"
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    container:\n"
        "      image: registry.example.com/app:latest\n"
        "      credentials:\n"
        "        username: deploy\n"
        "        password: hunter2hunter2\n",
    )
    assert ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsContainerCredentialHardcodedGuard().applies(mkprofile(tmp_path, features={"python"})) is True
    assert ActionsContainerCredentialHardcodedGuard().applies(mkprofile(tmp_path, features={})) is True


_HEAD = "on:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n"


def _run(tmp_path: Path) -> list:
    return ActionsContainerCredentialHardcodedGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))


def test_unrelated_credentials_block_next_to_services_stays_silent(tmp_path: Path) -> None:
    # FP-bait: the file DOES have `services:`, but this `credentials:` is a step's `env:` key,
    # not a job container's -- the gate must be the block's own parent, not the file.
    _wf(
        tmp_path,
        _HEAD + "    services:\n      db:\n        image: postgres:16\n"
        "    steps:\n      - run: ./go\n        env:\n          credentials:\n            password: abc\n",
    )
    assert _run(tmp_path) == []


def test_credentials_under_a_step_with_input_stays_silent_when_container_key_exists(tmp_path: Path) -> None:
    # FP-bait: a `container:` key that is NOT a job-level container (a step's `with:` input).
    _wf(
        tmp_path,
        _HEAD + "    steps:\n      - uses: some/action@v1\n        with:\n          container:\n"
        "            credentials:\n              password: abc\n",
    )
    assert _run(tmp_path) == []


def test_credentials_block_still_fires_when_services_and_stray_credentials_coexist(tmp_path: Path) -> None:
    # Still-fires: the real container block is flagged even with an unrelated credentials key present.
    _wf(
        tmp_path,
        _HEAD + "    container:\n      image: r.example.com/a:1\n      credentials:\n"
        "        username: u\n        password: hunter2hunter2\n"
        "    steps:\n      - run: ./go\n        env:\n          credentials:\n            password: abc\n",
    )
    findings = _run(tmp_path)
    assert len(findings) == 1 and findings[0].location.endswith(":10")


@pytest.mark.parametrize(
    "value",
    [
        "${{ secrets.X }} # registry",
        "'${{ secrets.X }}' # registry",
        "\"${{ secrets.X }}\"  # registry",
    ],
)
def test_expression_with_trailing_comment_stays_silent(tmp_path: Path, value: str) -> None:
    _wf(
        tmp_path,
        _HEAD + "    container:\n      image: r/a:1\n      credentials:\n"
        f"        username: u\n        password: {value}\n",
    )
    assert _run(tmp_path) == []


def test_literal_password_with_trailing_comment_still_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        _HEAD + "    container:\n      image: r/a:1\n      credentials:\n"
        "        username: u\n        password: hunter2hunter2 # temp\n",
    )
    assert len(_run(tmp_path)) == 1


def test_four_space_indentation_still_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n    pull_request:\njobs:\n    test:\n        runs-on: x\n        container:\n"
        "            image: r/a:1\n            credentials:\n                password: hunter2hunter2\n",
    )
    assert len(_run(tmp_path)) == 1


def test_flow_mapping_literal_password_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        _HEAD + "    container:\n      image: r/a:1\n"
        "      credentials: {username: u, password: hunter2hunter2}\n",
    )
    assert len(_run(tmp_path)) == 1


def test_flow_mapping_expression_password_stays_silent(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        _HEAD + "    container:\n      image: r/a:1\n"
        "      credentials: {username: u, password: '${{ secrets.X }}'}\n",
    )
    assert _run(tmp_path) == []


def test_services_entry_credentials_still_fires_after_ancestor_gate(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        _HEAD + "    services:\n      db:\n        image: r/pg:16\n        credentials:\n"
        "          password: hunter2hunter2\n",
    )
    assert len(_run(tmp_path)) == 1


def test_padded_credentials_line_is_linear(tmp_path: Path) -> None:
    from tests._timing import assert_growth

    def scan(n: int) -> None:
        wf = tmp_path / f"w{n}" / ".github" / "workflows"
        wf.mkdir(parents=True, exist_ok=True)
        (wf / "ci.yml").write_text(
            _HEAD + "    container:\n      image: r/a:1\n      credentials:\n        password:" + " " * n + "x\n",
            encoding="utf-8",
        )
        _run(tmp_path / f"w{n}")

    assert_growth(scan, [4000, 8000, 16000, 32000], expected="linear")


def test_many_sibling_credentials_lines_scan_linearly(tmp_path: Path) -> None:
    # Each `credentials:` line used to walk back through every earlier sibling to find its
    # enclosing `container:`, so a run of them was quadratic (PR #1185 review round 3, N1).
    from tests._timing import assert_growth

    def scan(n: int) -> None:
        d = tmp_path / f"w{n}" / ".github" / "workflows"
        d.mkdir(parents=True, exist_ok=True)
        (d / "ci.yml").write_text(
            _HEAD + "    container:\n      image: r/a:1\n" + "      credentials:\n" * n, encoding="utf-8"
        )
        _run(tmp_path / f"w{n}")

    assert_growth(scan, [2000, 4000, 8000, 16000], expected="linear")
