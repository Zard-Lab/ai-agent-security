---
type: Guard
title: "actions-pr-self-hosted-runner"
description: "A self-hosted GitHub Actions runner is used in a job reachable from a pull_request trigger."
timestamp: "2026-12-02T00:00:00Z"
guard_id: "actions-pr-self-hosted-runner"
checklist_section: ["1"]
standards: ["OWASP:A01", "CWE-284"]
---

# Self-hosted runner used in a pull_request-triggered job

_Author — 2026-11-11_

---

## The threat

A self-hosted runner used for a public-repo, fork-reachable `pull_request` workflow lets anyone
who can open a PR run arbitrary code on that runner's compute — no vulnerability needed, just the
organization's own Actions runner configuration allowing self-hosted runners on public repos.
From there, privilege escalation on the runner (most allow `sudo`) or state that isn't reset
between jobs can lead to exfiltration or lateral movement into the rest of the org's
infrastructure. **Who reaches it:** anyone who can open a PR. **Effect:** arbitrary code
execution on org-owned compute — the root cause of the documented PyTorch and TensorFlow
supply-chain compromises.

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this, independent of the application
stack.

## Detection design

1. `applies()` always returns `True` (mirrors `actions-sha-pin.py`).
2. Scans `.yml`/`.yaml` files directly under `.github/workflows/`.
3. Only workflows whose `on:` section includes `pull_request`/`pull_request_target` are
   considered.
4. Per job slice, comments are stripped (quote-aware `strip_hash_comments`) and lines left empty
   are dropped, then the guard fires when `runs-on:` literally includes `self-hosted` in any of
   three shapes: a scalar (`runs-on: self-hosted`), a flow list (`[self-hosted, linux]`) or a
   block list (`runs-on:` then `- self-hosted` on a later line, possibly after other labels or
   after a comment or blank line). A commented-out `runs-on:` or `- self-hosted` does not count.
   Each skipped block-list item has exactly one parse (`[ \t]*-[^\n]*\n`), so the match is
   linear in the number of labels after one `runs-on:` start. The pattern is not anchored, so a
   job made of many repeated `runs-on:` lines is still quadratic in the number of starts
   (tracked in #1230; not a regression, the earlier pattern was exponential there). An item
   pattern that let the space after `-` go to either of two quantifiers backtracked 2^N ways on
   a hosted-only list (PR #1186 round-4 review).
   A dynamic `runs-on:` (e.g. a matrix expression) is NOT resolved and is NOT flagged —
   fail-safe, mirroring poutine's own documented limitation (it currently looks for explicit
   self-hosted usage only, not the org-level runner configuration that is the deeper root cause).
5. Suppress: `# security: allow-actions-pr-self-hosted-runner` anywhere in the file. Severity
   MEDIUM. Standards: `OWASP:A01`, `CWE-284`.

## When NOT to flag

- A GitHub-hosted runner label (`ubuntu-*`, `windows-*`, `macos-*`).
- A self-hosted runner used only on a `push`/`schedule`-triggered workflow, never reachable from
  a PR.

## Tests

| Test | What it checks |
|---|---|
| `test_self_hosted_on_pull_request_fires_medium` | The core pattern. |
| `test_self_hosted_on_pull_request_target_fires` | `pull_request_target` also triggers it. |
| `test_self_hosted_array_form_fires` | `runs-on: [self-hosted, linux, x64]` array form. |
| `test_github_hosted_runner_stays_silent` | FP-bait: a normal hosted runner. |
| `test_self_hosted_without_pr_trigger_stays_silent` | FP-bait: push-only workflow. |
| `test_matrix_expression_runs_on_stays_silent` | Known bypass: an unresolvable expression. |
| `test_pragma_silences` | The suppress pragma. |
| `test_applies_gate` | `applies()` is unconditional. |
| `test_self_hosted_block_list_form_fires` | The block-list form, `- self-hosted` first. |
| `test_self_hosted_later_in_block_list_fires` | `- self-hosted` after another label. |
| `test_block_list_of_hosted_labels_stays_silent` | FP-bait: hosted-only block list, a step mentions the word. |
| `test_commented_runs_on_self_hosted_stays_silent` | FP-bait: a commented-out `runs-on: self-hosted`. |
| `test_commented_block_list_item_stays_silent` | FP-bait: a commented-out `- self-hosted` item. |
| `test_comment_line_between_block_list_labels_still_fires` | Still fires across a comment line between labels. |
| `test_blank_line_between_block_list_labels_still_fires` | Still fires across a blank line between labels. |
| `test_long_hosted_block_list_stays_fast` | A 26-label hosted list stays under a 5s TimingBudget (about 19s with the backtracking regex). |

## Known bypasses

- A custom runner label that isn't the literal string `self-hosted` (e.g. an org-specific label
  like `runs-on: [my-custom-runner]`) is not recognized — this guard only matches the literal
  `self-hosted` keyword, not an allowlist of known-hosted labels, to avoid false-positiving on
  legitimate custom hosted-runner naming it can't distinguish from a real self-hosted label.

## What this guard does NOT prove

- That the org's Actions runner settings actually permit self-hosted runners on this repo — this
  guard sees only the workflow file, not the org/repo configuration.

# Citations

[1] agentsec checklist item `1-actions-pr-self-hosted-runner` (§1)
[2] OWASP:A01, CWE-284
[3] poutine (boostsecurityio/poutine) `pr_runs_on_self_hosted` rule —
    `docs/content/en/rules/pr_runs_on_self_hosted.md`
