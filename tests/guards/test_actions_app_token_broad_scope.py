from __future__ import annotations

from agentsec.findings import Finding
from agentsec.guards.actions_app_token_broad_scope import ActionsAppTokenBroadScopeGuard
from agentsec.guards.actions_default_permissions_risky_event import ActionsDefaultPermissionsRiskyEventGuard
from tests.guards._common import *  # noqa: F401,F403

_OWNER = "actions-app-token-broad-scope/owner-without-repositories"
_PERMS = "actions-app-token-broad-scope/no-permission-scope"
_TOKEN = "      - uses: actions/create-github-app-token@v2\n"
_KEYS = (
    "          client-id: ${{ vars.APP_CLIENT_ID }}\n"
    "          private-key: ${{ secrets.APP_PRIVATE_KEY }}\n"
)
_AGENT = "      - uses: anthropics/claude-code-action@v1\n"


def _job(on: str, steps: str, name: str = "agent") -> str:
    return f"on:\n{on}jobs:\n  {name}:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"


def _run(tmp_path: Path, text: str) -> list[tuple[str, str, str]]:
    _wf(tmp_path, text)
    fs = ActionsAppTokenBroadScopeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    return [(f.rule or "", f.severity, f.location.replace("\\", "/")) for f in fs]


def _rules(tmp_path: Path, text: str) -> list[str]:
    return sorted(r for r, _, _ in _run(tmp_path, text))


# ---- the headline: an agent job holding an org-wide, all-permission token --------------------


def test_an_agent_job_with_an_org_wide_unscoped_token_fires_both_rules(tmp_path: Path) -> None:
    text = _job(
        "  issue_comment:\n    types: [created]\n",
        _TOKEN + "        id: app\n        with:\n" + _KEYS
        + "          owner: ${{ github.repository_owner }}\n"
        + _AGENT + "        with:\n          github_token: ${{ steps.app.outputs.token }}\n",
    )
    got = _run(tmp_path, text)
    assert sorted(got) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:8"),
        (_OWNER, "high", ".github/workflows/ci.yml:13"),
    ]


def test_the_same_job_scoped_to_named_repositories_and_permissions_is_silent(tmp_path: Path) -> None:
    text = _job(
        "  issue_comment:\n    types: [created]\n",
        _TOKEN + "        with:\n" + _KEYS
        + "          owner: ${{ github.repository_owner }}\n"
        + "          repositories: ${{ github.event.repository.name }}\n"
        + "          permission-contents: write\n"
        + "          permission-pull-requests: write\n"
        + _AGENT,
    )
    assert _rules(tmp_path, text) == []


# ---- rule A: owner without repositories ------------------------------------------------------


def test_no_owner_means_the_current_repository_and_rule_a_is_silent(tmp_path: Path) -> None:
    text = _job("  push:\n", _TOKEN + "        with:\n" + _KEYS)
    assert _rules(tmp_path, text) == []


def test_owner_in_an_unexposed_job_is_medium(tmp_path: Path) -> None:
    text = _job("  push:\n    tags: ['v*']\n", _TOKEN + "        with:\n" + _KEYS + "          owner: my-org\n")
    got = _run(tmp_path, text)
    assert got == [(_OWNER, "medium", ".github/workflows/ci.yml:12")]


def test_owner_on_an_untrusted_trigger_is_high_with_no_agent(tmp_path: Path) -> None:
    text = _job(
        "  pull_request_target:\n",
        _TOKEN + "        with:\n" + _KEYS + "          owner: my-org\n          permission-issues: write\n",
    )
    assert _run(tmp_path, text) == [(_OWNER, "high", ".github/workflows/ci.yml:11")]


def test_an_empty_owner_is_treated_as_absent(tmp_path: Path) -> None:
    for i, empty in enumerate(('""', "''", "")):
        sub = tmp_path / f"e{i}"
        sub.mkdir()
        assert _rules(sub, _job("  push:\n", _TOKEN + "        with:\n" + _KEYS + f"          owner: {empty}\n")) == []


def test_an_empty_repositories_does_not_scope_the_token(tmp_path: Path) -> None:
    text = _job("  push:\n", _TOKEN + "        with:\n" + _KEYS + "          owner: my-org\n          repositories: ''\n")
    assert _rules(tmp_path, text) == [_OWNER]


def test_a_block_scalar_repositories_list_scopes_the_token(tmp_path: Path) -> None:
    text = _job(
        "  push:\n",
        _TOKEN + "        with:\n" + _KEYS + "          owner: my-org\n          repositories: |\n"
        "            repo-a\n            repo-b\n",
    )
    assert _rules(tmp_path, text) == []


def test_an_empty_block_scalar_repositories_does_not(tmp_path: Path) -> None:
    text = _job(
        "  push:\n",
        _TOKEN + "        with:\n" + _KEYS + "          owner: my-org\n          repositories: |\n"
        "      - run: echo next step\n",
    )
    assert _rules(tmp_path, text) == [_OWNER]


def test_a_flow_mapping_with_is_read(tmp_path: Path) -> None:
    fires = _job("  push:\n", _TOKEN + "        with: {client-id: x, private-key: y, owner: my-org}\n")
    assert _run(tmp_path, fires) == [(_OWNER, "medium", ".github/workflows/ci.yml:8")]
    scoped = tmp_path / "scoped"
    scoped.mkdir()
    silent = _job("  push:\n", _TOKEN + '        with: {owner: my-org, repositories: "a,b"}\n')
    assert _rules(scoped, silent) == []


def test_a_commented_out_owner_is_not_read(tmp_path: Path) -> None:
    text = _job("  push:\n", _TOKEN + "        with:\n" + _KEYS + "          # owner: my-org\n")
    assert _rules(tmp_path, text) == []


def test_owner_under_env_is_not_an_input(tmp_path: Path) -> None:
    text = _job("  push:\n", _TOKEN + "        with:\n" + _KEYS + "        env:\n          owner: my-org\n")
    assert _rules(tmp_path, text) == []


def test_inputs_do_not_leak_between_steps(tmp_path: Path) -> None:
    # The second step's `repositories:` must not scope the first step's token.
    text = _job(
        "  push:\n",
        _TOKEN + "        with:\n" + _KEYS + "          owner: my-org\n"
        "      - uses: some/other-action@v1\n        with:\n          repositories: a\n",
    )
    assert _rules(tmp_path, text) == [_OWNER]


def test_another_action_with_an_owner_input_is_silent(tmp_path: Path) -> None:
    text = _job("  push:\n", "      - uses: some/create-github-app-token-fork@v1\n        with:\n          owner: o\n")
    assert _rules(tmp_path, text) == []


# ---- rule B: no permission-* in an exposed job -----------------------------------------------


def test_an_unscoped_token_on_pull_request_target_fires_rule_b(tmp_path: Path) -> None:
    text = _job("  pull_request_target:\n    types: [opened]\n", _TOKEN + "        with:\n" + _KEYS)
    got = _run(tmp_path, text)
    assert got == [(_PERMS, "medium", ".github/workflows/ci.yml:8")]


def test_workflow_run_is_an_untrusted_trigger_here(tmp_path: Path) -> None:
    text = _job("  workflow_run:\n    workflows: [ci]\n    types: [completed]\n", _TOKEN + "        with:\n" + _KEYS)
    assert _rules(tmp_path, text) == [_PERMS]


def test_a_flow_sequence_on_reaches_issue_comment(tmp_path: Path) -> None:
    text = "on: [push, issue_comment]\njobs:\n  a:\n    runs-on: x\n    steps:\n" + _TOKEN + "        with:\n" + _KEYS
    assert _rules(tmp_path, text) == [_PERMS]


def test_one_permission_input_scopes_the_token(tmp_path: Path) -> None:
    text = _job(
        "  pull_request_target:\n",
        _TOKEN + "        with:\n" + _KEYS + "          permission-contents: ${{ inputs.level }}\n",
    )
    assert _rules(tmp_path, text) == []


def test_a_quoted_on_key_reaches_the_trigger(tmp_path: Path) -> None:
    # YAML dumpers quote `on` to dodge the YAML 1.1 boolean reading (#1288 R1 M1).
    for i, key in enumerate(('"on"', "'on'")):
        sub = tmp_path / f"q{i}"
        sub.mkdir()
        text = f"{key}:\n  issue_comment:\njobs:\n  a:\n    runs-on: x\n    steps:\n" + _TOKEN
        assert _rules(sub, text) == [_PERMS]


def test_a_quoted_on_key_with_a_safe_trigger_stays_silent(tmp_path: Path) -> None:
    text = '"on":\n  push:\n  # pull_request_target:\njobs:\n  a:\n    runs-on: x\n    steps:\n' + _TOKEN
    assert _rules(tmp_path, text) == []


def test_a_trigger_name_after_the_on_section_is_not_a_trigger(tmp_path: Path) -> None:
    # Only the `on:` block counts: an `if:` naming an event further down is not a trigger.
    text = _job(
        "  push:\n",
        "      - if: github.event_name != 'pull_request_target' && github.event_name != 'workflow_run'\n"
        "        run: echo safe\n" + _TOKEN + "        with:\n" + _KEYS,
    )
    assert _rules(tmp_path, text) == []


def test_an_unscoped_token_on_push_without_an_agent_is_not_reported(tmp_path: Path) -> None:
    text = _job("  push:\n  pull_request:\n", _TOKEN + "        with:\n" + _KEYS)
    assert _rules(tmp_path, text) == []


def test_a_trigger_named_only_in_a_comment_is_not_reached(tmp_path: Path) -> None:
    text = _job("  push:\n  # pull_request_target: (disabled)\n", _TOKEN + "        with:\n" + _KEYS)
    assert _rules(tmp_path, text) == []


def test_an_agent_cli_in_a_run_block_exposes_the_job(tmp_path: Path) -> None:
    text = _job(
        "  push:\n",
        _TOKEN + "        with:\n" + _KEYS
        + "      - run: |\n          npm i -g @anthropic-ai/claude-code\n          claude -p \"$PROMPT\"\n",
    )
    assert _rules(tmp_path, text) == [_PERMS]


def test_an_agent_cli_installed_but_not_run_headless_does_not(tmp_path: Path) -> None:
    text = _job(
        "  push:\n",
        _TOKEN + "        with:\n" + _KEYS + "      - run: |\n          npm i -g @anthropic-ai/claude-code\n          claude --version\n",
    )
    assert _rules(tmp_path, text) == []


def test_an_agent_in_another_job_does_not_expose_this_one(tmp_path: Path) -> None:
    text = (
        "on:\n  push:\njobs:\n"
        "  release:\n    runs-on: x\n    steps:\n" + _TOKEN + "        with:\n" + _KEYS
        + "  review:\n    runs-on: x\n    steps:\n" + _AGENT
    )
    assert _rules(tmp_path, text) == []


def test_an_agent_job_on_push_is_exposed(tmp_path: Path) -> None:
    text = _job("  push:\n", _TOKEN + "        with:\n" + _KEYS + "      - uses: openai/codex-action@v1\n")
    assert _rules(tmp_path, text) == [_PERMS]


def test_a_step_with_no_with_block_still_inherits_every_permission(tmp_path: Path) -> None:
    text = _job("  pull_request_target:\n", _TOKEN)
    assert _rules(tmp_path, text) == [_PERMS]


# ---- parser shapes ----------------------------------------------------------------------------


def test_uses_after_the_step_dash_is_anchored_on_its_own_line(tmp_path: Path) -> None:
    text = _job(
        "  pull_request_target:\n",
        "      - name: Mint\n        id: app\n        uses: 'actions/create-github-app-token@v2'\n"
        "        with:\n" + _KEYS + "          owner: my-org\n",
    )
    assert sorted(_run(tmp_path, text)) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:9"),
        (_OWNER, "high", ".github/workflows/ci.yml:13"),
    ]


def test_four_space_indentation_is_read(tmp_path: Path) -> None:
    text = (
        "on:\n    pull_request_target:\njobs:\n    a:\n        runs-on: x\n        steps:\n"
        "            -   uses: actions/create-github-app-token@v2\n"
        "                with:\n                    owner: my-org\n"
    )
    assert _rules(tmp_path, text) == [_PERMS, _OWNER]


def test_a_sha_pinned_uses_is_matched(tmp_path: Path) -> None:
    text = _job(
        "  push:\n",
        "      - uses: actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0\n"
        "        with:\n          owner: my-org\n",
    )
    assert _rules(tmp_path, text) == [_OWNER]


def test_input_names_are_case_insensitive(tmp_path: Path) -> None:
    # The runner passes inputs as INPUT_<NAME> upper-cased, so `Owner:` is `owner:` to the action.
    text = _job("  push:\n", _TOKEN + "        with:\n          Owner: my-org\n")
    assert _rules(tmp_path, text) == [_OWNER]
    scoped = tmp_path / "scoped"
    scoped.mkdir()
    silent = _job("  push:\n", _TOKEN + "        with:\n          owner: my-org\n          Repositories: a\n")
    assert _rules(scoped, silent) == []


def test_a_bare_dash_step_is_read(tmp_path: Path) -> None:
    # `-` alone on its line opens a step too (#1288 R1 H1); it was silently skipped.
    text = _job(
        "  issue_comment:\n",
        "      -\n        name: Mint\n        uses: actions/create-github-app-token@v2\n"
        "        with:\n          owner: my-org\n",
    )
    assert sorted(_run(tmp_path, text)) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:9"),
        (_OWNER, "high", ".github/workflows/ci.yml:11"),
    ]
    scoped = tmp_path / "scoped"
    scoped.mkdir()
    silent = _job(
        "  issue_comment:\n",
        "      -\n        uses: actions/create-github-app-token@v2\n        with:\n"
        "          owner: my-org\n          repositories: a\n          permission-issues: write\n",
    )
    assert _rules(scoped, silent) == []


def test_a_bare_dash_step_does_not_overwrite_the_previous_step(tmp_path: Path) -> None:
    # The token step's `uses:` used to land on the agent step, erasing the agent (HIGH -> MEDIUM).
    text = _job(
        "  push:\n",
        _AGENT + "      -\n        uses: actions/create-github-app-token@v2\n        with:\n          owner: my-org\n",
    )
    assert sorted(_run(tmp_path, text)) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:9"),
        (_OWNER, "high", ".github/workflows/ci.yml:11"),
    ]


def test_a_new_step_closes_the_previous_steps_with(tmp_path: Path) -> None:
    # Opening a step ends the previous step's `with:` whatever the new step's key indent (#1288 R2
    # M1): a bare `-` with deeper keys, and a `-   key:` with wider dash spacing than the step above.
    bare = (
        "on:\n  issue_comment:\njobs:\n  a:\n    runs-on: x\n    steps:\n"
        "    - uses: actions/checkout@v4\n      with:\n        x: 1\n"
        "    -\n        uses: actions/create-github-app-token@v2\n        with:\n          owner: o\n"
    )
    assert sorted(_run(tmp_path, bare)) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:11"),
        (_OWNER, "high", ".github/workflows/ci.yml:13"),
    ]
    wide = tmp_path / "wide"
    wide.mkdir()
    spaced = (
        "on:\n  issue_comment:\njobs:\n  a:\n    runs-on: x\n    steps:\n"
        "      - uses: actions/checkout@v4\n        with:\n          x: 1\n"
        "      -   uses: actions/create-github-app-token@v2\n          with:\n            owner: o\n"
    )
    assert sorted(_run(wide, spaced)) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:10"),
        (_OWNER, "high", ".github/workflows/ci.yml:12"),
    ]


def test_compact_dash_indentation_is_read(tmp_path: Path) -> None:
    text = (
        "on:\n  pull_request_target:\njobs:\n  a:\n    runs-on: x\n    steps:\n"
        "    - uses: actions/create-github-app-token@v2\n      with:\n        owner: my-org\n"
        "    - run: echo next\n"
    )
    assert sorted(_run(tmp_path, text)) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:7"),
        (_OWNER, "high", ".github/workflows/ci.yml:9"),
    ]


def test_a_workflow_outside_the_workflows_dir_is_not_read(tmp_path: Path) -> None:
    sub = tmp_path / ".github" / "workflows" / "old"
    sub.mkdir(parents=True)
    (sub / "x.yml").write_text(
        _job("  pull_request_target:\n", _TOKEN + "        with:\n          owner: my-org\n"), encoding="utf-8"
    )
    assert ActionsAppTokenBroadScopeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


def test_a_job_level_steps_key_after_other_keys_still_counts(tmp_path: Path) -> None:
    text = (
        "on:\n  pull_request_target:\njobs:\n  a:\n    runs-on: x\n    permissions:\n      contents: read\n"
        "    steps:\n" + _TOKEN + "        with:\n          owner: o\n          permission-issues: write\n"
        "    timeout-minutes: 5\n  b:\n    runs-on: x\n    steps:\n      - run: echo hi\n"
    )
    assert _rules(tmp_path, text) == [_OWNER]


# ---- opt-out + border with actions-default-permissions-risky-event -------------------------------


def test_the_file_pragma_suppresses(tmp_path: Path) -> None:
    text = "# security: allow-actions-app-token-broad-scope\n" + _job(
        "  pull_request_target:\n", _TOKEN + "        with:\n          owner: my-org\n"
    )
    assert _rules(tmp_path, text) == []


def test_the_pragma_inside_a_string_does_not(tmp_path: Path) -> None:
    text = _job(
        "  pull_request_target:\n",
        "      - run: echo 'security: allow-actions-app-token-broad-scope'\n"
        + _TOKEN + "        with:\n          owner: my-org\n",
    )
    assert _rules(tmp_path, text) == [_PERMS, _OWNER]


def test_the_github_token_on_a_risky_trigger_is_the_sibling_guards_not_ours(tmp_path: Path) -> None:
    text = _job("  pull_request_target:\n", "      - run: gh pr comment 1 --body hi\n")
    assert _rules(tmp_path, text) == []
    sibling = ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))
    assert sibling, "the sibling guard owns the GITHUB_TOKEN-defaults case"


def test_an_explicit_permissions_block_does_not_scope_an_app_token(tmp_path: Path) -> None:
    # `permissions:` limits GITHUB_TOKEN only; the App token is minted from the installation.
    text = (
        "on:\n  pull_request_target:\npermissions:\n  contents: read\n"
        "jobs:\n  a:\n    runs-on: x\n    steps:\n" + _TOKEN + "        with:\n" + _KEYS
    )
    assert _rules(tmp_path, text) == [_PERMS]
    assert ActionsDefaultPermissionsRiskyEventGuard().run(tmp_path, mkprofile(tmp_path, features={"python"})) == []


# ---- tibdex/github-app-token (deprecated, same installation token, different inputs) ------------
# Inputs per its action.yml: v1 `app_id`, `private_key`, `installation_id`, `repository`,
# `permissions`, `github_api_url`; v2 drops `installation_id`/`repository` and adds `repositories`,
# `installation_retrieval_mode`/`_payload` and `revoke`. With no `repositories` (v1 has none at all)
# the token covers every repository the installation can access; with no `permissions` it inherits
# every permission. There is no `owner` input and no `permission-<name>` inputs.

_TIB = "      - uses: tibdex/github-app-token@v2\n"
_TIB_KEYS = (
    "          app_id: ${{ vars.APP_ID }}\n"
    "          private_key: ${{ secrets.APP_PRIVATE_KEY }}\n"
)
_TIB_REPOS = "          repositories: >-\n            [\"my-org/repo-a\"]\n"
_TIB_PERMS = "          permissions: >-\n            {\"contents\": \"read\"}\n"


def _findings(tmp_path: Path, text: str) -> list[Finding]:
    _wf(tmp_path, text)
    return ActionsAppTokenBroadScopeGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}))


def test_tibdex_with_only_app_credentials_in_an_agent_job_fires_both_rules(tmp_path: Path) -> None:
    text = _job("  issue_comment:\n", _TIB + "        id: app\n        with:\n" + _TIB_KEYS + _AGENT)
    assert sorted(_run(tmp_path, text)) == [
        (_PERMS, "medium", ".github/workflows/ci.yml:7"),
        (_OWNER, "high", ".github/workflows/ci.yml:7"),
    ]


def test_tibdex_unscoped_in_an_unexposed_job_is_medium_for_its_repository_reach(tmp_path: Path) -> None:
    # Unlike actions/create-github-app-token, tibdex's default is every repository, no `owner:` needed.
    text = _job("  push:\n", _TIB + "        with:\n" + _TIB_KEYS)
    assert _run(tmp_path, text) == [(_OWNER, "medium", ".github/workflows/ci.yml:7")]


def test_tibdex_with_permissions_but_no_repositories_fires_rule_a_only(tmp_path: Path) -> None:
    text = _job("  pull_request_target:\n", _TIB + "        with:\n" + _TIB_KEYS + _TIB_PERMS)
    assert _run(tmp_path, text) == [(_OWNER, "high", ".github/workflows/ci.yml:7")]


def test_tibdex_with_repositories_but_no_permissions_fires_rule_b_only(tmp_path: Path) -> None:
    text = _job("  issue_comment:\n", _TIB + "        with:\n" + _TIB_KEYS + _TIB_REPOS)
    assert _run(tmp_path, text) == [(_PERMS, "medium", ".github/workflows/ci.yml:7")]


def test_tibdex_v1_has_no_repositories_input_so_it_does_not_scope(tmp_path: Path) -> None:
    # v1 only picks the installation (`repository`, `installation_id`); a `repositories:` key is
    # ignored by the runner, so the token still reaches the whole installation.
    for i, ref in enumerate(("v1", "v1.9.0", "V1.8")):
        sub = tmp_path / f"v{i}"
        sub.mkdir()
        text = _job(
            "  push:\n",
            f"      - uses: tibdex/github-app-token@{ref}\n        with:\n" + _TIB_KEYS
            + "          repository: my-org/repo-a\n" + _TIB_REPOS + _TIB_PERMS,
        )
        assert _rules(sub, text) == [_OWNER], ref


def test_tibdex_sha_pin_and_mixed_case_name_are_matched(tmp_path: Path) -> None:
    text = _job(
        "  push:\n",
        "      - uses: Tibdex/GitHub-App-Token@abababababababababababababababababababab # v2\n"
        "        with:\n" + _TIB_KEYS,
    )
    assert _rules(tmp_path, text) == [_OWNER]
    scoped = tmp_path / "scoped"
    scoped.mkdir()
    silent = _job(
        "  push:\n",
        "      - uses: tibdex/github-app-token@abababababababababababababababababababab\n"
        "        with:\n" + _TIB_KEYS + _TIB_REPOS,
    )
    assert _rules(scoped, silent) == []


def test_an_owner_input_does_not_scope_a_tibdex_token(tmp_path: Path) -> None:
    # tibdex has no `owner` input: it is not scoping, and the finding is anchored on `uses:`.
    text = _job("  push:\n", _TIB + "        with:\n" + _TIB_KEYS + "          owner: my-org\n" + _TIB_PERMS)
    fs = _findings(tmp_path, text)
    assert [(f.rule, f.severity, f.location.replace("\\", "/")) for f in fs] == [
        (_OWNER, "medium", ".github/workflows/ci.yml:7"),
    ]
    assert "owner: my-org" not in fs[0].message


def test_actions_inputs_do_not_scope_a_tibdex_token_and_vice_versa(tmp_path: Path) -> None:
    tib = _job(
        "  issue_comment:\n",
        _TIB + "        with:\n" + _TIB_KEYS + _TIB_REPOS + "          permission-contents: read\n",
    )
    assert _rules(tmp_path, tib) == [_PERMS]
    act = tmp_path / "act"
    act.mkdir()
    # `permissions:` is tibdex's input; on actions/create-github-app-token it scopes nothing.
    text = _job("  issue_comment:\n", _TOKEN + "        with:\n" + _KEYS + _TIB_PERMS)
    assert _rules(act, text) == [_PERMS]


def test_an_empty_tibdex_repositories_or_permissions_does_not_scope(tmp_path: Path) -> None:
    text = _job(
        "  issue_comment:\n",
        _TIB + "        with:\n" + _TIB_KEYS + "          repositories: ''\n          permissions: \"\"\n",
    )
    assert _rules(tmp_path, text) == [_PERMS, _OWNER]


def test_a_tibdex_finding_says_the_action_is_deprecated(tmp_path: Path) -> None:
    text = _job("  issue_comment:\n", _TIB + "        with:\n" + _TIB_KEYS)
    fs = _findings(tmp_path, text)
    assert len(fs) == 2
    for f in fs:
        assert "tibdex/github-app-token" in f.message
        assert "deprecated" in f.remediation
        assert "actions/create-github-app-token" in f.remediation
        assert "permission-<name>" in f.remediation
    owner = next(f for f in fs if f.rule == _OWNER)
    assert "`owner:`" in owner.remediation and "`repositories:`" in owner.remediation


# FP-bait: each of these stays silent.


def test_tibdex_scoped_by_repositories_and_permissions_is_silent(tmp_path: Path) -> None:
    text = _job("  issue_comment:\n", _TIB + "        with:\n" + _TIB_KEYS + _TIB_REPOS + _TIB_PERMS + _AGENT)
    assert _rules(tmp_path, text) == []
    flow = tmp_path / "flow"
    flow.mkdir()
    one_line = _job(
        "  issue_comment:\n",
        _TIB + "        with: {app_id: x, private_key: y, repositories: '[\"o/a\"]', "
        "permissions: '{\"issues\": \"write\"}'}\n",
    )
    assert _rules(flow, one_line) == []


def test_near_miss_tibdex_action_names_are_silent(tmp_path: Path) -> None:
    fired = []
    for i, name in enumerate(("tibdex/github-app-token-docs@v2", "someone/tibdex-github-app-token@v2")):
        sub = tmp_path / f"n{i}"
        sub.mkdir()
        text = _job("  issue_comment:\n", f"      - uses: {name}\n        with:\n" + _TIB_KEYS + _AGENT)
        fired += [name] if _rules(sub, text) else []
    assert fired == []


def test_a_commented_out_tibdex_step_is_silent(tmp_path: Path) -> None:
    text = _job(
        "  issue_comment:\n",
        "      # - uses: tibdex/github-app-token@v2\n      #   with:\n      #     app_id: 1\n"
        "      - run: echo hi\n",
    )
    assert _rules(tmp_path, text) == []
