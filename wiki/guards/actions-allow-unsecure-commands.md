---
type: Guard
title: "actions-allow-unsecure-commands"
description: "GitHub Actions workflow sets ACTIONS_ALLOW_UNSECURE_COMMANDS to a truthy value."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "actions-allow-unsecure-commands"
checklist_section: ["1"]
standards: ["CWE-94", "OWASP:A03"]
---

# GitHub Actions workflow re-enables the deprecated set-env/add-path commands

---

## The threat

The `set-env` and `add-path` workflow commands were disabled by GitHub because any text that reaches a step's stdout can issue them: a log line, a tool message or a filename containing `::set-env name=NODE_OPTIONS::...` lets whoever controls that text set environment variables or PATH for the rest of the job, which is code execution with the job's secrets. Setting `ACTIONS_ALLOW_UNSECURE_COMMANDS` truthy at workflow, job or step level turns them back on. CWE-94, OWASP:A03.

Mined from checkov's `AllowUnsecureCommandsOnJob` (CKV_GHA_1), also present in KICS.

```yaml
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true
```

## Detection design

1. `applies()` is universal; scans top-level `.github/workflows/*.yml|yaml` only (subdirectories are never executed by GitHub).
2. Line-based: `ACTIONS_ALLOW_UNSECURE_COMMANDS` followed by `:` or `=` and a literal truthy value (`true`, `1`, `yes`, `on`, quoted or not). The `=` form covers `echo "...=true" >> $GITHUB_ENV`.
3. Comment lines and trailing comments are ignored; a `# security: allow-actions-unsecure-commands` comment on the line suppresses it.
4. Severity `high`, rule `actions-allow-unsecure-commands/unsecure-commands-enabled`.
5. The optional companion rule from the research (a literal `::set-env` / `::add-path` in a `run:` block) was not built: it duplicates the intent without adding a separate exploit path.

## When NOT to flag

- `false`, `"false"`, `0`, `no`, an empty value, a `${{ }}` expression, a mention in a comment.
- Workflow files in subdirectories of `.github/workflows/`.

## Tests

| Test | What it checks |
|---|---|
| `test_workflow_level_env_fires` | Positive across truthy spellings and line number (**verified_by**). |
| `test_job_and_step_level_fire` / `test_github_env_shell_form_fires` | Job, step and shell-assignment forms. |
| `test_non_truthy_values_silent` / `test_comment_and_unrelated_silent` | FP-bait. |
| `test_pragma_silences` / `test_subdirectory_workflows_ignored` | Pragma and scope. |

## Known bypasses

- A value supplied through an expression (`${{ vars.X }}`) cannot be resolved statically.
- The variable set from a reusable workflow's caller is not followed.

## What this guard does NOT prove

A silent guard does not confirm the deployed manifest matches this source or that a templating
layer does not introduce the pattern at deploy time. This is a presence-based, source-only check.

# Citations

[1] agentsec checklist item `1-actions-unsecure-commands-enabled` (§1)
[2] CWE-94
[3] OWASP:A03
