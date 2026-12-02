---
type: Guard
title: "actions-persisted-credential-leak"
description: "GitHub Actions checkout persists a repo-write credential that an artifact upload can ship off the runner."
timestamp: "2026-12-02T00:00:00Z"
guard_id: "actions-persisted-credential-leak"
checklist_section: ["1"]
standards: ["OWASP:A02", "CWE-522"]
---

# GitHub Actions checkout persists a credential that an artifact upload can leak

_Author — 2026-11-11_

---

## The threat

**`actions/checkout` defaults to `persist-credentials: true`.** With that default, the job's
`GITHUB_TOKEN` (or a configured PAT, if the checkout step is given one) is written to disk —
`.git/config` on checkout action versions before v6, `$RUNNER_TEMP` on v6+ — for the rest of the
job's steps to find. Any step that can read the filesystem and ship data off the runner can
exfiltrate it.

The most direct path is an `actions/upload-artifact` step whose `path:` covers the checkout root
(the whole value is `.`, `./`, `..`, `../`, or `${{ github.workspace }}`):

```yaml
jobs:
  build:
    steps:
      - uses: actions/checkout@v4          # persists the token on disk (no opt-out set)
      - run: make build
      - uses: actions/upload-artifact@v4
        with:
          name: build-output
          path: .                          # ships the whole checkout -- including the token
```

- **Who reaches it:** anyone who can trigger this workflow and download its artifacts — on a
  public repo, that includes anyone who can open a PR (artifacts from `pull_request` runs are
  downloadable); on a private repo, any collaborator with read access to the Actions tab.
- **Privilege required:** none beyond triggering the workflow and reading the Actions UI.
- **Effect:** the job's `GITHUB_TOKEN` is a workflow-write-scoped credential — depending on the
  workflow's own `permissions:` block, it can push commits, open PRs, or more. Even without a
  later artifact upload, the persisted credential is a standing exposure: it sits on disk for
  every subsequent step in the job, including any the workflow adds later.

This exact gap was independently named in a prior documentation review of this project's own CI
(filed upstream as an open issue) without ever becoming an enforced check — this guard closes
that gap.

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this — it has nothing to do with the
detected application stack (FastAPI, React, LLM/RAG). The CI pipeline is part of the attack
surface regardless of what the pipeline builds.

## Detection design

1. `applies()` always returns `True` — a `.github/workflows/` directory can exist in any repo,
   mirroring `actions-sha-pin.py`'s and `actions-script-injection.py`'s own scoping.
2. Scans every `.yml`/`.yaml` file directly under `.github/workflows/` (not recursively — GitHub
   only executes files placed directly there).
3. Strips YAML comments (`strip_hash_comments`, quote-aware), then reads the file once, line by
   line, in `_parse_workflow`: it tracks the `jobs:` mapping, each job key, the job's `steps:`
   list and each `- ` step at the list's own dash indent, matching keys per line so text in an
   unrelated field (`name:`) is never read as a path. Within a job:
   - A `checkout` step whose own `persist-credentials` is not `false` (quoted or bare) is
     "vulnerable."
   - An `upload-artifact` step whose `path:` value (or any line of a `path: |` block scalar) is
     wholly `.`/`./`/`..`/`../` or `${{ github.workspace }}` is "leaking."
   - One reverse pass over the job's steps records, for every step, whether a leaking upload comes
     after it, so a job costs time linear in its step count. A vulnerable checkout with a leaking
     upload after it in the SAME job emits the HIGH `persisted-credential-artifact-leak` rule;
     otherwise it emits the MEDIUM `unscoped-persisted-credential` rule alone.
4. The opt-out is a `# security: allow-actions-persisted-credential-leak` comment anywhere in the
   file (`hash`/`yaml` dialect via `pragma_present`), silencing both rules for that file.
5. Severities: MEDIUM (`actions-persisted-credential-leak/unscoped-persisted-credential`) for an
   unscoped checkout alone; HIGH (`actions-persisted-credential-leak/persisted-credential-artifact-leak`)
   when paired with a leaking artifact upload in the same job. Standards: `OWASP:A02`, `CWE-522`.

This guard does not attempt to reason about checkout action version (v6+ moves the credential to
`$RUNNER_TEMP` instead of `.git/config`, which narrows but does not close the artifact-upload
path) or resolve whether a non-root upload path "probably" excludes the credential file — the
real-world zizmor audit this was cross-checked against does both, at the cost of a live GitHub API
call to resolve a checkout ref to a release tag. agentsec's guards are offline-static, so this one
stays on the conservative side of that trade: only an explicit `persist-credentials: false`
silences the MEDIUM rule (quoted `'false'` counts; a comment mentioning it does not).

A second explicit trade: `actions/upload-artifact` v4.4+ defaults `include-hidden-files` to
false, so `path: .` on a recent version does not ship the hidden `.git/config`. The guard does not
model the action version or that input, so HIGH on such an upload is a hardening finding rather
than a proven leak. An upload `path` counts as dangerous only when the whole value is
`.`/`./`/`..`/`../` or `${{ github.workspace }}` (any line of a `path: |` block scalar counts);
`${{ github.workspace }}/dist` stays at MEDIUM. Job and step indentation of any width is read.

## When NOT to flag

- A checkout step that explicitly sets `persist-credentials: false` — the documented fix, and the
  only thing this guard recognizes as closing the gap.
- An `upload-artifact` step whose path is scoped to a build-output subdirectory (`dist/`,
  `build/`), not the checkout root — this still leaves the standalone MEDIUM hygiene finding (the
  credential is still persisted, even if this particular upload doesn't ship it), suppress with
  `# security: allow-actions-persisted-credential-leak` if the persisted credential is genuinely
  needed by a later step (e.g. a `git push` using the job's own token) and the exposure is
  reviewed and accepted.

## Tests

| Test | What it checks |
|---|---|
| `test_unscoped_checkout_fires_medium` | A bare checkout with no later upload fires MEDIUM only. |
| `test_checkout_plus_upload_artifact_dot_path_fires_high` | Checkout + `path: .` upload fires HIGH. |
| `test_checkout_plus_upload_artifact_github_workspace_expr_fires_high` | Checkout + a `github.workspace` path expression fires HIGH. |
| `test_upload_artifact_before_checkout_does_not_correlate` | An upload BEFORE the checkout can't leak that checkout's (not-yet-persisted) credential — falls back to MEDIUM. |
| `test_persist_credentials_false_silences_both_rules` | FP-bait: the documented fix silences both rules. |
| `test_upload_artifact_narrow_path_stays_silent` | FP-bait: an upload scoped to a build subdirectory doesn't correlate to HIGH (MEDIUM still fires for the unscoped checkout itself). |
| `test_no_checkout_step_stays_silent` | FP-bait: no checkout step at all. |
| `test_pragma_silences_both_rules` | The suppress pragma silences both rules. |
| `test_applies_gate` | `applies()` is unconditional. |
| `test_narrowed_workspace_path_is_not_a_leak` | FP-bait: `${{ github.workspace }}/dist` and deeper paths stay at MEDIUM. |
| `test_workspace_substring_in_another_field_is_not_a_leak` | FP-bait: a `name:` mentioning the workspace is not a path. |
| `test_whole_workspace_path_still_fires_high` | Still fires: the bare and quoted workspace-root forms are HIGH. |
| `test_quoted_false_silences` | Quoted and bare `false` both silence. |
| `test_comment_mentioning_persist_false_does_not_silence` | Still fires: a comment is not configuration. |
| `test_quoted_uses_is_recognised` | A quoted `uses:` value is still a checkout. |
| `test_block_scalar_path_with_workspace_root_fires_high` | A `path: |` block scalar line of `.` fires HIGH. |
| `test_block_scalar_path_with_only_narrow_dirs_stays_medium` | FP-bait: a block scalar of build directories stays at MEDIUM. |
| `test_four_space_job_indent_is_read` | Four-space job indentation is parsed. |
| `test_path_before_uses_inside_the_upload_step_still_fires` | Key order inside the upload step does not matter. |
| `test_path_key_of_a_non_upload_step_is_not_a_leak` | FP-bait: `path: .` on a cache step is not an upload. |
| `test_padded_path_line_is_linear` | A long padded `path:` line scans in linear time. |
| `test_trailing_comment_on_dangerous_path_still_leaks` | Still fires: `path: . # note` is the workspace root. |
| `test_trailing_comment_on_persist_false_still_silences` | `persist-credentials: false # note` still counts as the fix. |
| `test_many_checkout_steps_scan_linearly` | Thousands of checkout steps scan in linear time. |

## Known bypasses

- A checkout step whose `persist-credentials: false` is set via an expression this guard can't
  evaluate (e.g. `persist-credentials: ${{ inputs.persist }}`) is treated as unscoped (fail-safe,
  not a bypass in the exploitable direction — it can only over-report, never miss a real case).
- An artifact leak via a mechanism other than `actions/upload-artifact` (a custom step that
  uploads the workspace to an external service, a cache action with an overly broad key) is not
  detected — this guard is scoped to the specific, most common `upload-artifact` path.
- A dangerous path expressed through a variable indirection this guard's parser doesn't recognize
  (e.g. `path: ${{ env.UPLOAD_PATH }}` where `UPLOAD_PATH` is set elsewhere to `.`) is not
  resolved — the guard reads the literal `path:` value's text, not the workflow's full expression
  semantics.
- A step opened by a bare `-` on its own line, with `uses:` on the next line, is not read as a
  step, so its checkout or upload is missed. Real workflows put the first key on the dash line.

## What this guard does NOT prove

- That the persisted credential was never actually exfiltrated — this is a static configuration
  check, not a runtime trace of what ran during any specific job.
- That `persist-credentials: false` is sufficient on its own — a later step with a different,
  explicitly-passed PAT (via `with: { token: ... }` on the checkout, or a separate `git config`)
  is a different exposure this guard does not model.

# Citations

[1] agentsec checklist item `1-actions-persisted-credential-leak` (§1)
[2] OWASP:A02
[3] CWE-522
[4] zizmor (zizmorcore/zizmor) `artipacked` audit — the real-world detection this guard's static
    subset was cross-checked against: `crates/zizmor/src/audit/artipacked.rs`
