---
type: Research
title: CI/CD Pipeline Security Patterns — poutine Reference Audit
description: Statically-detectable GitHub Actions CI/CD pipeline security patterns distilled from poutine's rule catalog, mapped to agentsec coverage and guard candidates.
tags: [research, github-actions, ci-cd, secrets, supply-chain]
status: stable
generated: { by: agent:research-cycle, at: 2026-11-11T00:00:00Z }
stale_after: 2027-02-09
---

# CI/CD Pipeline Security Patterns — poutine Reference Audit

## What this covers

A documentation-driven CI/CD security rule catalog (rather than a single-format engine)
published detailed GitHub Actions workflow misconfiguration patterns. This page distills the
patterns that are statically detectable from workflow YAML alone and maps each to agentsec
coverage. Pure reference — no tool-specific details.

## Trust and authorization patterns

| Pattern | What it catches | Detection |
|---|---|---|
| Confused-deputy auto-merge | A `pull_request_target`-triggered job gates a privileged merge/approve action on `github.actor` alone, with no check on the PR's actual fork origin and no trusted verification action | `if:` actor-equality check + no fork check + a `gh pr merge`/`gh pr review --approve` command in the same job |
| Default permissions on risky triggers | A `pull_request_target`/`issue_comment` workflow declares no `permissions:` block anywhere, inheriting the repo/org default (read-write for pre-2023 orgs) | Risky-trigger presence + absence of any `permissions:` key in the file |
| Self-hosted runner on a PR trigger | A job reachable from `pull_request`/`pull_request_target` runs on a self-hosted runner, letting anyone who opens a PR run arbitrary code on org-owned compute | `runs-on:` containing the literal `self-hosted` label (string or array form) |
| Malformed `if:` concatenation | Two or more `${{ }}` expression blocks in one `if:` condition get stringified and concatenated by GitHub into an always-truthy non-empty string, silently defeating the gate | Count of `${{ }}` blocks on an `if:` line |

## Secret-exposure patterns

| Pattern | What it catches | Detection |
|---|---|---|
| Bulk secret serialization | `${{ toJSON(secrets) }}` exposes every repo/org secret to a job instead of the one it needs | Literal `toJSON(secrets)` match |
| Dynamic secret indexing | `secrets[<computed-key>]` forces every secret to be made available, since the key isn't known until evaluation | `secrets[` not followed by a single literal quoted string |
| Debug logging enabled | `ACTIONS_RUNNER_DEBUG`/`ACTIONS_STEP_DEBUG` set to `true` increases log verbosity, raising the chance a secret gets printed into job logs | Literal `true` value on either env var |

## Unverified script execution

| Pattern | What it catches | Detection |
|---|---|---|
| curl/wget piped to a shell in a CI step | A `run:` step downloads a script and pipes it directly into an interpreter with no inspection, checksum, or signature verification | `curl`/`wget` in command position piped into `bash`/`sh`/`python`/etc., scanned in both inline and block-scalar `run:` forms |

## Coverage summary

| Category | agentsec coverage |
|---|---|
| Confused-deputy auto-merge | Covered (`actions-confused-deputy-merge`) |
| Default permissions on risky triggers | Covered (`actions-default-permissions-risky-event`) |
| Self-hosted runner on PR trigger | Covered (`actions-pr-self-hosted-runner`) |
| Malformed `if:` concatenation | Covered, narrow slice (`actions-if-always-true` — the specific multi-block pattern, not a full expression-grammar parse) |
| Bulk/dynamic secret exposure | Covered (`actions-job-all-secrets`) |
| Debug logging enabled | Covered (`actions-debug-enabled`) |
| Unverified script execution in CI | Covered (`curl-pipe-to-shell`'s GitHub Actions `run:` scope, extended from its prior Dockerfile/shell-script/Python scopes) |
