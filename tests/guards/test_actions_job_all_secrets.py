from __future__ import annotations

from agentsec.guards.actions_job_all_secrets import ActionsJobAllSecretsGuard
from tests.guards._common import *  # noqa: F401,F403


def test_to_json_secrets_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      ALL_SECRETS: ${{ toJSON(secrets) }}\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-job-all-secrets/to-json-secrets"
    assert findings[0].severity == "medium"


def test_dynamic_secret_key_with_format_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      GH_TOKEN: ${{ secrets[format('GH_PAT_%s', matrix.env)] }}\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-job-all-secrets/dynamic-secret-key"


def test_dynamic_secret_key_with_bare_variable_fires(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      GH_TOKEN: ${{ secrets[matrix.env] }}\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert len(findings) == 1
    assert findings[0].rule == "actions-job-all-secrets/dynamic-secret-key"


def test_named_secret_reference_stays_silent(tmp_path: Path) -> None:
    # FP-bait: a single named secret is the safe, expected case.
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      GH_TOKEN: ${{ secrets.GH_TOKEN }}\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_literal_string_key_stays_silent(tmp_path: Path) -> None:
    # FP-bait: secrets['NAME'] is an alternate static-reference syntax, not a dynamic index.
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      GH_TOKEN: ${{ secrets['GH_TOKEN'] }}\n    steps:\n      - run: echo hi\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_pragma_silences(tmp_path: Path) -> None:
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      ALL_SECRETS: ${{ toJSON(secrets) }}  # security: allow-actions-job-all-secrets\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_applies_gate(tmp_path: Path) -> None:
    assert ActionsJobAllSecretsGuard().applies(mkprofile(tmp_path, features=set())) is True


def test_script_level_secrets_index_stays_silent(tmp_path: Path) -> None:
    # FP-bait: `secrets[...]` / `my_secrets[k]` inside a run: script is a script variable, not the
    # Actions secrets context (it is not inside a `${{ }}` expression).
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: |\n"
        "          python -c 'print(my_secrets[k])'\n"
        "          node -e 'console.log(secrets[i])'\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_property_named_secrets_inside_expression_stays_silent(tmp_path: Path) -> None:
    # FP-bait: `secrets` as the tail of another identifier or a property, even inside `${{ }}`.
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
        "      X: ${{ matrix.my_secrets[matrix.k] }}\n"
        "    steps:\n      - run: echo hi\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert findings == []


def test_dynamic_key_inside_expression_still_fires_next_to_script_index(tmp_path: Path) -> None:
    # Vulnerable-still-fires: the expression-level dynamic key fires; the script-level one does not.
    _wf(
        tmp_path,
        "on:\n  push:\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - run: print(my_secrets[k])\n"
        "        env:\n"
        "          T: ${{ secrets[matrix.env] }}\n",
    )
    findings = ActionsJobAllSecretsGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert [f.rule for f in findings] == ["actions-job-all-secrets/dynamic-secret-key"]
    assert findings[0].location.endswith(":9")


def test_many_unclosed_expression_openers_on_one_line_is_linear(tmp_path: Path) -> None:
    # Round-4 review M1: the lazy `${{(.*?)}}` span regex retried from every `${{` and each failed
    # start scanned to the end of the line, so a line of unclosed `${{` was quadratic (62s at 160 KB).
    from tests._timing import assert_growth

    def scan(n: int) -> None:
        wf = tmp_path / f"w{n}" / ".github" / "workflows"
        wf.mkdir(parents=True, exist_ok=True)
        (wf / "ci.yml").write_text(
            "on:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-latest\n    env:\n"
            "      X: " + "${{ " * n + "\n",
            encoding="utf-8",
        )
        root = tmp_path / f"w{n}"
        assert ActionsJobAllSecretsGuard().run(root, mkprofile(root, features={"python"})) == []

    assert_growth(scan, [4000, 8000, 16000, 32000], expected="linear")
