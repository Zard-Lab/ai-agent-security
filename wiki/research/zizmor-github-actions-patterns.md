---
type: Research
title: GitHub Actions Workflow Security Patterns — zizmor Reference Audit
description: Statically-detectable GitHub Actions / CI workflow security patterns distilled from community audit tooling, mapped to agentsec coverage and guard candidates.
tags: [research, github-actions, ci-cd, supply-chain, credentials]
status: stable
generated: { by: agent:research-cycle, at: 2026-11-11T00:00:00Z }
stale_after: 2027-02-09
---

# GitHub Actions Workflow Security Patterns — zizmor Reference Audit

## What this covers

Community CI/CD security tooling has published detailed audit rules for GitHub Actions workflow
files. This page distills the patterns that are statically detectable from workflow YAML alone
(no live GitHub API access) and maps each to agentsec coverage. Pure reference — no tool-specific
details.

## Cache and artifact trust-boundary patterns

A cache or artifact written by one workflow run can be read back by a later run with different
trust — this is the common thread across the three patterns below.

| Pattern | What it catches | Detection |
|---|---|---|
| Cache poisoning across trigger types | A cache restored in a run triggered by `workflow_run` or `issue_comment` (both can be driven by untrusted actors) is later reused by a trusted run | Trigger-type check on jobs that restore a cache, not limited to `pull_request`/`pull_request_target` |
| Persisted-credential leak via artifact upload | `actions/checkout` without `persist-credentials: false` leaves `.git/config` (with an embedded token) on disk; a later `actions/upload-artifact` step that doesn't exclude `.git` leaks it into a downloadable artifact | Same-job pairing check: unscoped checkout → artifact upload step without a `.git` exclusion |
| Hardcoded container registry credentials | A workflow's `container:`/`services:` block has a literal (non-`${{ secrets. }}`) password/token value instead of a secret reference | Literal-credential match inside `container:`/`services:` blocks |

## Commit and action provenance (requires live API — reference only, not statically detectable)

These patterns are real and worth knowing, but neither is reachable by a static-only pipeline —
both depend on a live call against GitHub's own API rather than anything present in the workflow
file itself.

| Pattern | What it is | Why it's not statically detectable |
|---|---|---|
| Impostor commit | A pinned commit SHA used in `uses:` doesn't actually belong to the referenced org/repo's history | Requires a live ref-comparison API call against GitHub to confirm ancestry |
| Known-vulnerable action | The referenced action version has a publicly disclosed advisory | Requires querying GitHub's Security Advisories API as the source of truth |

## Coverage summary

| Category | Detectability | Notes |
|---|---|---|
| Cache/trigger trust boundary | Static | Trigger-type widening beyond `pull_request`/`pull_request_target` |
| Checkout → artifact credential leak | Static | Same-job step-pairing check |
| Hardcoded container/service credentials | Static | Literal-value match in `container:`/`services:` blocks |
| Impostor commits | Requires live API | Out of scope for a static-only tool |
| Known-vulnerable actions | Requires live API | Out of scope for a static-only tool; overlaps with dependency-advisory tooling generally |

## Recommended extension path

The two live-API-dependent categories (impostor commits, known-vulnerable actions) are only
reachable by a tool with network access to GitHub's REST API and a cached advisory database — a
different shape of check than a purely static guard. Worth a look only if an online/API-backed
check tier is ever added; not a near-term gap in a static pipeline.
