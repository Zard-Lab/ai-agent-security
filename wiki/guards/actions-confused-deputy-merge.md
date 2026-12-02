---
type: Guard
title: "actions-confused-deputy-merge"
description: "An actor-only identity check gates a privileged merge/approve action on a pull_request_target-triggered job."
timestamp: "2026-11-11T00:00:00Z"
guard_id: "actions-confused-deputy-merge"
checklist_section: ["1"]
standards: ["OWASP:A01", "CWE-863"]
---

# Actor-only check gates a pull_request_target auto-merge (confused deputy)

_Author — 2026-11-11_

---

## The threat

`pull_request_target` runs with the BASE repo's context and secrets, even for a PR opened from a
fork — unlike `pull_request`, which runs sandboxed. A workflow that gates a privileged action
(auto-merging or auto-approving the PR) on `github.actor` alone proves only WHO triggered the
run, not that the PR's own content came from that trusted actor:

```yaml
on:
  pull_request_target:
jobs:
  dependabot:
    if: ${{ github.actor == 'dependabot[bot]' }}
    steps:
      - run: gh pr merge --auto --squash ${{ github.event.pull_request.html_url }}
```

An attacker who can get Dependabot (or Renovate) to trigger this workflow on a malicious fork PR
— a known "Pwn Request" / Dependabot-confusion technique, documented in real supply-chain
writeups — gets their changes auto-merged into the base repo. **Who reaches it:** anyone who can
open a PR the bot will process. **Effect:** arbitrary code merged into the protected branch.

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this, independent of the application
stack — the CI pipeline is part of the attack surface regardless of what it builds.

## Detection design

1. `applies()` always returns `True` (mirrors `actions-sha-pin.py`).
2. Scans `.yml`/`.yaml` files directly under `.github/workflows/`.
3. Only workflows whose `on:` section includes `pull_request_target` are considered.
4. Splits the file into per-job slices (the same job-slicing regex `actions_script_injection.py`
   uses). A job fires when ALL of: it checks `github.actor` or `github.event.pull_request.user.login` against a known bot
   name (`dependabot[bot]`, `renovate[bot]`); it has NO `head.repo.fork` check; it uses NO
   trusted verification action (`dependabot/fetch-metadata`, `actions-cool/check-user-permission`,
   `fastify/github-action-merge-dependabot`); and it runs `gh pr merge` or `gh pr review
   --approve`.
5. Suppress: `# security: allow-actions-confused-deputy-merge` anywhere in the file. Severity
   HIGH. Standards: `OWASP:A01`, `CWE-863`.

## When NOT to flag

- The job also checks `!github.event.pull_request.head.repo.fork`.
- The job uses a trusted verification action before merging.
- The actor check is present but no privileged merge/approve command follows.

## Tests

| Test | What it checks |
|---|---|
| `test_actor_only_gate_with_merge_fires_high` | The documented anti-pattern fires HIGH. |
| `test_renovate_actor_also_fires` | A second known bot name also fires. |
| `test_fork_check_present_stays_silent` | FP-bait: the documented fix (fork check). |
| `test_trusted_verification_action_stays_silent` | FP-bait: the documented fix (verification action). |
| `test_no_merge_command_stays_silent` | FP-bait: actor check with no merge action. |
| `test_pull_request_not_target_stays_silent` | FP-bait: plain `pull_request`, not `_target`. |
| `test_pr_user_login_bot_check_fires` | The `pull_request.user.login` form fires too. |
| `test_commented_fork_check_does_not_silence` | A `head.repo.fork` mention in a comment does not suppress. |
| `test_commented_merge_command_stays_silent` | FP-bait: a commented-out `gh pr merge`. |
| `test_pr_user_login_with_fork_check_stays_silent` | FP-bait: the `user.login` gate next to a fork check. |
| `test_pragma_silences` | The suppress pragma. |
| `test_applies_gate` | `applies()` is unconditional. |

## Known bypasses

- A bot-actor check written differently from the two literal names matched here (a different
  bot) is not detected. The comparison may use `github.actor` or
  `github.event.pull_request.user.login`; the check is matched anywhere in the comment-stripped job
  text, not only on an `if:` line, and a fork check or trusted action anywhere in the job silences
  the finding: fail-safe, not exploitable in the missed direction (it can only under-report).
- A privileged action other than `gh pr merge`/`gh pr review --approve` (e.g. a direct `git push
  --force` to the target branch) is out of this guard's pattern set.

## What this guard does NOT prove

- That the PR's actual diff is malicious — this is a static configuration check of the gating
  logic, not a content analysis of any specific PR.

# Citations

[1] agentsec checklist item `1-actions-confused-deputy-merge` (§1)
[2] OWASP:A01, CWE-863
[3] poutine (boostsecurityio/poutine) `confused_deputy_auto_merge` rule —
    `docs/content/en/rules/confused_deputy_auto_merge.md`
