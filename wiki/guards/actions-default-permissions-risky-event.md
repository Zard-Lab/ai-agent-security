---
type: Guard
title: "actions-default-permissions-risky-event"
description: "A workflow triggered by pull_request_target/issue_comment declares no explicit permissions block."
timestamp: "2026-11-11T00:00:00Z"
guard_id: "actions-default-permissions-risky-event"
checklist_section: ["1"]
standards: ["OWASP:A01", "CWE-276"]
---

# Workflow on a risky trigger declares no permissions: block

_Author — 2026-11-11_

---

## The threat

A workflow with no `permissions:` key — neither workflow-level nor on any individual job —
inherits whatever default `GITHUB_TOKEN` permissions the repo/org has configured. For
organizations created before February 2023, that default used to be read-write across the whole
repo, and new repos under an old org still inherit that legacy default unless explicitly
tightened. `pull_request_target` and `issue_comment` are both triggers that can run with
base-repo context and secrets even when driven by a fork PR or an untrusted comment — exactly
the triggers where an over-broad inherited token turns a workflow bug into a real compromise.
**Who reaches it:** anyone who can trigger the risky event. **Effect:** whatever the inherited
default token scope allows (often repo write).

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this, independent of the application
stack.

## Detection design

1. `applies()` always returns `True` (mirrors `actions-sha-pin.py`).
2. Scans `.yml`/`.yaml` files directly under `.github/workflows/`.
3. Fires when the file's `on:` section includes `pull_request_target` or `issue_comment` AND the
   file has no `permissions:` key anywhere — a conservative, file-wide check: a `permissions:`
   block declared ANYWHERE in the file silences it, since per-job inherited-vs-declared
   correlation is out of scope (see "Known limitation").
4. Suppress: `# security: allow-actions-default-permissions-risky-event` anywhere in the file.
   Severity MEDIUM. Standards: `OWASP:A01`, `CWE-276`.

## Known limitation

This guard does not verify that an existing `permissions:` block is itself minimal (e.g.
`permissions: write-all` at the workflow level silences the finding while being just as broad as
the inherited default) — it only checks that SOME explicit declaration exists, on the theory
that an explicit grant was at least a conscious choice. A separate check for an overly-broad
explicit grant is out of scope here.

## When NOT to flag

- A workflow-level `permissions:` block exists.
- A job-level `permissions:` block exists (even if only on one job in the file).
- The workflow doesn't use `pull_request_target`/`issue_comment` at all.

## Tests

| Test | What it checks |
|---|---|
| `test_pull_request_target_no_permissions_fires` | The core pattern. |
| `test_issue_comment_no_permissions_fires` | `issue_comment` also triggers it. |
| `test_workflow_level_permissions_silences` | FP-bait: workflow-level `permissions:`. |
| `test_job_level_permissions_silences` | FP-bait: job-level `permissions:`. |
| `test_non_risky_trigger_stays_silent` | FP-bait: plain `pull_request`. |
| `test_pragma_silences` | The suppress pragma. |
| `test_applies_gate` | `applies()` is unconditional. |

## Known bypasses

- A `permissions:` block that is itself overly broad (`write-all`) silences this finding —
  documented above as the accepted scope limitation.

## What this guard does NOT prove

- What the repo/org's actual configured default permission is — this guard only proves that the
  workflow didn't declare its own, not what it inherited.

# Citations

[1] agentsec checklist item `1-actions-default-permissions-risky-event` (§1)
[2] OWASP:A01, CWE-276
[3] poutine (boostsecurityio/poutine) `default_permissions_on_risky_events` rule —
    `docs/content/en/rules/default_permissions_on_risky_events.md`
