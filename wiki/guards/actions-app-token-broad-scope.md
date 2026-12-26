---
type: Guard
title: "actions-app-token-broad-scope"
description: "A workflow mints a GitHub App token that reaches more repositories or permissions than the job needs."
timestamp: "2026-12-25T12:00:00+00:00"
guard_id: "actions-app-token-broad-scope"
checklist_section: ["1"]
standards: ["CWE-522", "OWASP-LLM:LLM06"]
---

# A workflow mints a GitHub App token broader than the job needs

_Author: Dean, 2026-12-21. Rule RT008 of the agent runtime posture set proposed by Søren Isaksen,
ITMC Ltd, on #1195._

---

## The threat

`actions/create-github-app-token` turns an App's private key into an installation token that the
rest of the job holds. The action's README [2] states its two defaults:

- with `owner:` set and `repositories:` empty, the token is scoped to **every repository in that
  owner's installation**; with neither set, it is scoped to the current repository only;
- with no `permission-<name>` input, the token **inherits every permission the installation has**.

So a job that sets `owner: ${{ github.repository_owner }}` to reach one sibling repository holds a
token for the whole organisation's installation, and a job that sets no `permission-*` input holds
whatever the App was granted, often `contents: write`, `workflows: write` or administration.

The deprecated `tibdex/github-app-token` [6], whose repository is archived but which still sits in
thousands of workflows, mints the same installation token with a broader default: with no
`repositories:` input the token covers **every repository the installation can access**, no `owner:`
needed, and with no `permissions:` input it inherits every permission. Its v1 has no `repositories`
input at all, so a v1 token is never repository-scoped.

That matters most when something untrusted drives the job. A headless coding agent reads issue and
pull-request text, so a prompt injection can turn the agent's tool calls against the token it was
handed. A workflow on `pull_request_target`, `issue_comment` or `workflow_run` runs with the base
repository's secrets on an event an outsider controls. In either case the token's reach is the blast
radius: one steered step writes to every repository the App can reach, not just this one.

## Why this guard fits the stack

agentsec audits agent stacks, and the agent stack's CI is where coding agents run unattended:
`anthropics/claude-code-action`, `openai/codex-action`, `run-gemini-cli`, or a CLI in a `run:`
block. These agents are routinely given an App token so their commits and comments trigger other
workflows, which the default `GITHUB_TOKEN` cannot do. `actions-default-permissions-risky-event`
already checks the `GITHUB_TOKEN`'s scope on the same triggers; nothing checked the App token, which
`permissions:` does not limit at all.

## Scope

Workflow files directly in `.github/workflows/` (GitHub runs no others), every stack. Each step whose
`uses:` is `actions/create-github-app-token` or `tibdex/github-app-token` at any ref (tag, branch or
SHA pin; the action name compared case-insensitively) is read for its `with:` inputs; each job is read for a headless agent step; the workflow's `on:` is read for an
untrusted trigger.

## Detection design

Two rules. A step can carry both: they are different defects with different fixes.

**`owner-without-repositories`**, anchored on the `owner:` line: a token step with a non-empty
`owner:` and no non-empty `repositories:`.

- **HIGH** when the job is exposed: it runs a headless coding agent, or the workflow is on an
  untrusted trigger (both as defined for the next rule).
- **MEDIUM** elsewhere. A release workflow on `push` with an org-wide token is one compromised step
  (a dependency, a poisoned action) away from every repository, but nothing untrusted drives it.

The plan proposed HIGH everywhere. The public sample (below) showed 23 of the 27 hits are release
or sync jobs on `push`/`workflow_dispatch`, which is the README's own documented example; HIGH there
would rank a hygiene gap above proven exploitable findings, so the tier follows exposure.

**`no-permission-scope`** (MEDIUM), anchored on the step's `uses:` line: a token step with no
`permission-*` input, reported only when the job is exposed.

- **Agent**: any step in the same job matches `HEADLESS_AGENT_RES` (the shared base.py set) on its
  `uses:` or `run:` text. Job-scoped: an agent in another job holds no reference to this token,
  because the action revokes it in its post step and it cannot be passed between jobs.
- **Untrusted trigger**: the workflow's `on:` reaches `pull_request_target` or `issue_comment` (the
  set `actions-default-permissions-risky-event` uses, its regex imported from it, comments stripped
  first; unlike that guard, a quoted `"on":` key is read too), or
  `workflow_run`, which runs with the base repository's secrets after a fork's workflow. That one
  addition is RT008's; it is not added to the sibling, whose rule is about `GITHUB_TOKEN` defaults.

Elsewhere an unscoped token is not reported: on `push` with no agent, the installation's grant is
the owner's own decision.

**`tibdex/github-app-token`.** The same two rules, the same claims and the same tiers, read with
tibdex's own inputs (its `action.yml` at v1 and v2 [6]). Both findings anchor on the step's `uses:`
line, as tibdex has no `owner:` line to point at.

- `owner-without-repositories` (HIGH exposed, MEDIUM elsewhere) when no non-empty `repositories:`
  is set, or the ref is `v1` / `v1.x`, which has no `repositories` input. The rule id names the
  `actions/` trigger; the claim, a token that reaches the whole installation, is the same.
- `no-permission-scope` (MEDIUM, exposed jobs only) when no non-empty `permissions:` is set.
- Inputs are never read across actions: `owner:` and `permission-*` scope nothing on a tibdex step
  (tibdex has neither), and `permissions:` scopes nothing on an `actions/` step.
- The remediation says tibdex is deprecated and points to `actions/create-github-app-token` with
  `owner:`/`repositories:` and `permission-<name>` inputs, then gives the in-place v2 fix
  (`repositories:` as a JSON array, `permissions:` as a JSON object).
- `installation_retrieval_mode` / `installation_retrieval_payload` (v2) and `repository` /
  `installation_id` (v1) only choose which installation to mint from, so they are not scoping.

**Reading rules.** Comments are stripped first. Jobs, steps and `with:` are found by indentation of
any width; a step opens on `- key:` or on a bare `-` line, and `uses:` may sit on any line of the
step, not only the dash line. The `on:` key is read quoted (`"on":`, `'on':`) or not. `with:` is read as a
block mapping or a one-line flow mapping. A block-scalar input (`repositories: |`) is non-empty when
a deeper line has text. Quoted values are unquoted, so `owner: ""` counts as absent. A `${{ ... }}`
value counts as set, since the guard cannot evaluate it. Input names are compared case-insensitively,
as the runner does. A keyword under `env:` or any other step key is not an input.

**Opt-out.** `# security: allow-actions-app-token-broad-scope` anywhere in the file, as a comment
(`pragma_present`, YAML dialect); the same text inside a string does not count.

## When NOT to flag

- No `owner:` on an `actions/` step: the token is scoped to the current repository. (On a tibdex
  step the default is the opposite, so there the absence of `repositories:` is what fires.)
- A tibdex v2 step with non-empty `repositories:` and `permissions:`.
- A near-miss action name (`tibdex/github-app-token-docs`, `someone/tibdex-github-app-token`) or a
  commented-out step.
- `repositories:` lists what the job needs, as a value or a block list.
- Any `permission-*` input: one is enough to stop the inherit-everything default. Whether the chosen
  level is too broad is a judgment the guard does not make.
- A token minted on `push`, `pull_request`, `schedule` or `workflow_dispatch` with no agent in the job
  (rule B only; rule A still reports an org-wide token at MEDIUM).
- `permissions:` blocks: they limit `GITHUB_TOKEN` only and do not excuse an App token (pinned by a
  test, so a future "permissions present, skip" shortcut fails it).

## Measurement

**Public sample** (2026-12-21): every workflow file GitHub code search returned for
`create-github-app-token` with `path:.github/workflows`, 303 files in 257 repositories, 373 token
steps.

| | count |
|---|---|
| token steps with `owner:` | 127 |
| ... of which also set `repositories:` | 100 |
| token steps with any `permission-*` input | 130 |
| `owner-without-repositories` | 27 in 21 repos (4 HIGH, 23 MEDIUM) |
| `no-permission-scope` | 117 in 92 repos (56 in a `claude-code-action` job, 57 on `pull_request_target`, 2 on `issue_comment`, 2 on `workflow_run`) |

Every one of the 144 findings was checked for a parser miss: no flagged rule-B step has a
`permission-` input in the 15 lines after its `uses:`, and no flagged rule-A step has a
`repositories:` key within 10 lines of its `owner:`. The sample is skewed by
construction: every file in it uses the action, so the rates describe users of the action, not
workflows in general.

**Local corpus** (21 repositories, 311 workflow files, including the flagship and Archon): 2
findings, both real. `langchain-ai/langchain`'s PR labeller on `pull_request_target` mints a token
with no `permission-*` input (MEDIUM); `run-llama/llama_index`'s release mints `owner: run-llama` to
dispatch to one repository, which `repositories: workflows-py` would scope (MEDIUM). The flagship,
Archon and agentsec itself: 0.

## Tests

`tests/guards/test_actions_app_token_broad_scope.py`.

| Test | What it checks |
|---|---|
| `test_an_agent_job_with_an_org_wide_unscoped_token_fires_both_rules` | Positive (**verified_by**): an `issue_comment` job feeding the token to `claude-code-action` fires rule A HIGH on `owner:` and rule B MEDIUM on `uses:`. |
| `test_the_same_job_scoped_to_named_repositories_and_permissions_is_silent` | FP-bait twin of the headline. |
| `test_owner_in_an_unexposed_job_is_medium` / `test_owner_on_an_untrusted_trigger_is_high_with_no_agent` | Rule A's two tiers. |
| `test_an_empty_owner_is_treated_as_absent` / `test_an_empty_repositories_does_not_scope_the_token` | `""`, `''` and bare empty values. |
| `test_a_block_scalar_repositories_list_scopes_the_token` / `test_an_empty_block_scalar_repositories_does_not` | Block scalars, both directions. |
| `test_a_flow_mapping_with_is_read` | `with: {owner: x}` fires; with `repositories` it is silent. |
| `test_owner_under_env_is_not_an_input` / `test_inputs_do_not_leak_between_steps` | Input scoping. |
| `test_workflow_run_is_an_untrusted_trigger_here` / `test_a_flow_sequence_on_reaches_issue_comment` | The trigger set. |
| `test_an_unscoped_token_on_push_without_an_agent_is_not_reported` / `test_a_trigger_named_only_in_a_comment_is_not_reached` | Rule B's FP-bait. |
| `test_an_agent_cli_in_a_run_block_exposes_the_job` / `test_an_agent_cli_installed_but_not_run_headless_does_not` | The `run:` agent path, both directions. |
| `test_an_agent_in_another_job_does_not_expose_this_one` | Job scoping. |
| `test_uses_after_the_step_dash_is_anchored_on_its_own_line` / `test_four_space_indentation_is_read` | Parser shapes. |
| `test_the_github_token_on_a_risky_trigger_is_the_sibling_guards_not_ours` | Border: the `GITHUB_TOKEN` case belongs to `actions-default-permissions-risky-event`. |
| `test_an_explicit_permissions_block_does_not_scope_an_app_token` | Border: `permissions:` silences the sibling but not this guard. |
| `test_the_file_pragma_suppresses` / `test_the_pragma_inside_a_string_does_not` | The opt-out. |
| `test_tibdex_with_only_app_credentials_in_an_agent_job_fires_both_rules` / `test_tibdex_unscoped_in_an_unexposed_job_is_medium_for_its_repository_reach` | tibdex's default (every repository, every permission) fires both rules, at the same tiers. |
| `test_tibdex_with_permissions_but_no_repositories_fires_rule_a_only` / `test_tibdex_with_repositories_but_no_permissions_fires_rule_b_only` / `test_an_empty_tibdex_repositories_or_permissions_does_not_scope` | Each tibdex input scopes only its own rule. |
| `test_tibdex_v1_has_no_repositories_input_so_it_does_not_scope` / `test_tibdex_sha_pin_and_mixed_case_name_are_matched` | Refs: `v1`, `v1.x`, SHA pin, case. |
| `test_an_owner_input_does_not_scope_a_tibdex_token` / `test_actions_inputs_do_not_scope_a_tibdex_token_and_vice_versa` | No cross-reading of the two actions' inputs. |
| `test_a_tibdex_finding_says_the_action_is_deprecated` | The remediation names the migration. |
| `test_tibdex_scoped_by_repositories_and_permissions_is_silent` / `test_near_miss_tibdex_action_names_are_silent` / `test_a_commented_out_tibdex_step_is_silent` | tibdex FP-bait. |

## Known bypasses

- A composite action or reusable workflow (`uses: ./...`, `uses: org/repo/.github/workflows/x.yml`)
  that mints the token internally is not read.
- Other token-minting actions (`peter-murray/workflow-application-token-action`, a hand-rolled JWT
  exchange in `run:`) are not read.
- A tibdex step pinned to a SHA is read as v2, so a SHA of a v1 release with a (runtime-ignored)
  `repositories:` input is taken as scoped. A `repositories:` JSON array that is empty (`[]`) is
  taken as set.
- `enterprise:` (mutually exclusive with `owner:`) mints an enterprise-wide token and is not read.
- `skip-token-revoke: true` lets the token outlive the job; not reported.
- Triggers an outsider can also fire but outside the imported set (`issues`, `discussion`,
  `pull_request_review_comment`) expose a job only through the agent path.
- An agent the shared `HEADLESS_AGENT_RES` set does not recognise (GitHub Agentic Workflows'
  `.lock.yml` Copilot engine, for one) does not expose the job.
- A `${{ ... }}` `repositories:` or `owner:` that evaluates to empty at run time is taken as set.
- Three rare YAML shapes are not parsed: a `with: {` flow mapping spread over several lines (only
  its first line is read), a quoted input key (`'owner': o`), and a whole step written as one flow
  mapping (`- {uses: ..., with: {...}}`). None occurs in the public sample.

## What this guard does NOT prove

It reads the workflow, not the App. A token with no `permission-*` input is only as broad as the
installation's grant, which may already be narrow; an `owner:` token reaches only the repositories
the installation was given, which may be one. The finding says the workflow did not bound the token;
the App's settings page says whether that mattered.

# Examples

Fires (rule A HIGH, rule B MEDIUM):

```yaml
on: issue_comment
jobs:
  agent:
    steps:
      - uses: actions/create-github-app-token@v2
        id: app
        with:
          client-id: ${{ vars.APP_CLIENT_ID }}
          private-key: ${{ secrets.APP_PRIVATE_KEY }}
          owner: ${{ github.repository_owner }}
      - uses: anthropics/claude-code-action@v1
        with:
          github_token: ${{ steps.app.outputs.token }}
```

Fires on a deprecated tibdex step (rule A HIGH, rule B MEDIUM, both on the `uses:` line), with
no `owner:` needed:

```yaml
on: issue_comment
jobs:
  agent:
    steps:
      - uses: tibdex/github-app-token@v2
        id: app
        with:
          app_id: ${{ vars.APP_ID }}
          private_key: ${{ secrets.APP_PRIVATE_KEY }}
      - uses: anthropics/claude-code-action@v1
        with:
          github_token: ${{ steps.app.outputs.token }}
```

Silent:

```yaml
      - uses: actions/create-github-app-token@v2
        with:
          client-id: ${{ vars.APP_CLIENT_ID }}
          private-key: ${{ secrets.APP_PRIVATE_KEY }}
          owner: ${{ github.repository_owner }}
          repositories: ${{ github.event.repository.name }}
          permission-contents: write
          permission-pull-requests: write
```

Silent on tibdex v2, though the better fix is moving to `actions/create-github-app-token`:

```yaml
      - uses: tibdex/github-app-token@v2
        with:
          app_id: ${{ vars.APP_ID }}
          private_key: ${{ secrets.APP_PRIVATE_KEY }}
          repositories: >-
            ["my-org/repo-a"]
          permissions: >-
            {"contents": "read"}
```

# Citations

[1] GitHub issue #1195, "Guard idea: agent runtime posture" (Søren Isaksen, ITMC Ltd).
[2] `actions/create-github-app-token` README, v3.5.0, read 2026-12-21: the `owner`/`repositories`
    scoping rules, the `permission-<name>` inheritance default, `enterprise`, and
    `skip-token-revoke`.
[3] agentsec checklist item `1-actions-app-token-scoped` (§1).
[4] CWE-522, Insufficiently Protected Credentials.
[5] OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency.
[6] `tibdex/github-app-token` `action.yml` at the `v1` and `v2` tags, its v2 `src/parse-options.ts`,
    and its README (deprecation notice), read 2026-12-25 via the GitHub API: v1 inputs `app_id`,
    `installation_id`, `github_api_url`, `permissions`, `private_key`, `repository`; v2 inputs
    `app_id`, `github_api_url`, `installation_retrieval_mode`, `installation_retrieval_payload`,
    `permissions`, `private_key`, `repositories`, `revoke`. `repositories` "Defaults to all
    repositories that the installation can access"; `permissions` "Defaults to all permissions
    granted to the GitHub app". The repository is archived.
