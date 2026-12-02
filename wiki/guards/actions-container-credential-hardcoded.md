---
type: Guard
title: "actions-container-credential-hardcoded"
description: "A GitHub Actions workflow job's container:/services: block has a hardcoded registry password."
timestamp: "2026-12-02T00:00:00Z"
guard_id: "actions-container-credential-hardcoded"
checklist_section: ["1"]
standards: ["OWASP:A02", "CWE-798"]
---

# GitHub Actions container/services block has a hardcoded registry password

_Author — 2026-11-11_

---

## The threat

A workflow job (or a `services:` entry within one) can run a container pulled from a private
registry, authenticated via a `credentials:` block:

```yaml
jobs:
  test:
    container:
      image: registry.example.com/app:latest
      credentials:
        username: deploy
        password: hunter2hunter2        # hardcoded, committed in cleartext
```

If `password` is a literal string rather than a `${{ secrets.* }}` expression, the real
credential ships in plaintext in the workflow YAML — readable by anyone with repo read access,
and preserved forever in git history even after the password is rotated on the registry side.

- **Who reaches it:** anyone with read access to the repository (or, if public, anyone at all).
- **Privilege required:** none — reading a committed file.
- **Effect:** a working registry credential, reusable to pull (and, depending on the registry's
  own permission model, sometimes push) images under that account.

This is a distinct surface from a Dockerfile's own `docker login`/`HEALTHCHECK` credential
exposure (`dockerfile-credential-in-instruction`) — that guard reads `Dockerfile` instructions;
this one reads the GitHub Actions workflow YAML's own job-container schema, which has nothing to
do with any Dockerfile in the repo.

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this, independent of the detected
application stack — a CI job pulling a private-registry image for integration tests (a Postgres
variant, an internal base image) is common regardless of what the job is testing.

## Detection design

1. `applies()` always returns `True`, mirroring the other workflow-YAML guards.
2. Scans every `.yml`/`.yaml` file directly under `.github/workflows/`.
3. Walks the file line by line (comments stripped first), tracking the enclosing keys of every
   line with one indentation stack (linear in the file's length), and accepts a `credentials:` key only
   when its enclosing keys are `jobs.<job>.container` or `jobs.<job>.services.<name>`, the only
   places the job-container schema lives. A `credentials:` key under a step's `env:` or `with:`
   stays silent even when the same file has `services:` elsewhere.
4. Reads the `password:` field from that block (indentation-bounded), or from a one-line flow
   mapping `credentials: {username: u, password: p}`.
5. A `password:` value is "hardcoded" unless it matches a `${{ ... }}` expression (optionally
   quoted, with any trailing `# comment` ignored) — mirrors zizmor's own `ExplicitExpr::from_curly(password).is_none()` check.
6. Fires HIGH, rule `actions-container-credential-hardcoded/hardcoded-registry-password`.
   Standards: `OWASP:A02`, `CWE-798`.
7. The opt-out is a `# security: allow-actions-container-credential-hardcoded` comment anywhere
   in the file.

## When NOT to flag

- `password: ${{ secrets.REGISTRY_PASSWORD }}` (or any `${{ ... }}` expression, quoted or not) —
  the documented fix.
- A `credentials:` key whose enclosing keys are not `jobs.<job>.container` or
  `jobs.<job>.services.<name>`, for example one nested under a step's `env:` or `with:` block. It
  stays silent even when the same file has a real `container:` or `services:` block elsewhere: the
  gate is the block's own ancestors, not the file.

## Tests

| Test | What it checks |
|---|---|
| `test_job_container_hardcoded_password_fires` | A job-level `container:` block's literal password fires. |
| `test_services_entry_hardcoded_password_fires` | A `services:` entry's literal password fires. |
| `test_expression_password_stays_silent` | FP-bait: a `${{ secrets.* }}` expression. |
| `test_quoted_expression_password_stays_silent` | FP-bait: a quoted expression is still an expression. |
| `test_unrelated_credentials_key_without_container_or_services_stays_silent` | FP-bait: a `credentials:`-shaped key with no `container:`/`services:` anywhere in the file. |
| `test_no_password_field_stays_silent` | FP-bait: a credentials block with `username:` but no `password:`. |
| `test_pragma_silences_finding` | The suppress pragma works. |
| `test_applies_gate` | `applies()` is unconditional. |
| `test_unrelated_credentials_block_next_to_services_stays_silent` | FP-bait: a step's `env: credentials:` in a file that has `services:`. |
| `test_credentials_under_a_step_with_input_stays_silent_when_container_key_exists` | FP-bait: a `with:` input named `credentials` next to a real `container:`. |
| `test_credentials_block_still_fires_when_services_and_stray_credentials_coexist` | Still fires: the real block fires next to a stray one. |
| `test_expression_with_trailing_comment_stays_silent` | A `${{ }}` password with a trailing comment stays silent. |
| `test_literal_password_with_trailing_comment_still_fires` | Still fires: a literal with a trailing comment. |
| `test_four_space_indentation_still_fires` | Four-space indentation is parsed. |
| `test_flow_mapping_literal_password_fires` | A one-line flow mapping with a literal fires. |
| `test_flow_mapping_expression_password_stays_silent` | FP-bait: a one-line flow mapping with an expression. |
| `test_services_entry_credentials_still_fires_after_ancestor_gate` | Still fires: a `services.<name>.credentials` block passes the ancestor gate. |
| `test_padded_credentials_line_is_linear` | A long padded `password:` line scans in linear time. |
| `test_many_sibling_credentials_lines_scan_linearly` | Thousands of sibling `credentials:` lines scan in linear time. |

## Known bypasses

- A password built from string concatenation or a matrix/input variable this guard's regex
  doesn't resolve (e.g. `password: ${{ format('{0}', inputs.pw) }}`) is still an expression by
  this guard's own literal-vs-expression test, so it stays silent either way — not a miss in the
  exploitable direction (a real hardcoded value stays hardcoded regardless of how it's wrapped).
- A flow mapping split over several lines (`credentials: {` ... `}`) is not read: a silent miss.
- A `credentials:` block indented inconsistently (tabs mixed with spaces in a way that defeats the
  indentation-bounded block match) could be missed. Real-world workflow YAML is consistently
  space-indented; not exercised here.
- A fully inline block, `container: {image: r/a, credentials: {username: u, password: p}}` or a
  `services:` entry written the same way, is not read: a silent miss. Only a `credentials:` key on
  its own line (block or one-line flow mapping) is.
- A password that is an expression plus a literal suffix (`password: ${{ secrets.X }}-v2`) fires
  HIGH, because only a value that is wholly one `${{ ... }}` expression counts as an expression.
  The suffix is committed in cleartext, so this over-reports rather than misses.

## What this guard does NOT prove

- That the credential is still valid — only that it was committed in plaintext at some point
  (and remains in git history regardless of later rotation or removal).
- Anything about a `username:` field — only `password:` is checked, matching the real-world
  impact asymmetry (a username alone authenticates nothing).

# Citations

[1] agentsec checklist item `1-actions-container-credential-hardcoded` (§1)
[2] OWASP:A02
[3] CWE-798
[4] zizmor (zizmorcore/zizmor) `hardcoded_container_credentials` audit — the real-world detection
    this guard was cross-checked against: `crates/zizmor/src/audit/hardcoded_container_credentials.rs`
