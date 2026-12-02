---
type: Guard
title: "actions-debug-enabled"
description: "ACTIONS_RUNNER_DEBUG/ACTIONS_STEP_DEBUG is set to true in a workflow, increasing runner log verbosity."
timestamp: "2026-11-11T00:00:00Z"
guard_id: "actions-debug-enabled"
checklist_section: ["1"]
standards: ["CWE-532"]
---

# GitHub Actions debug logging enabled in workflow

_Author — 2026-11-11_

---

## The threat

Setting `ACTIONS_RUNNER_DEBUG`/`ACTIONS_STEP_DEBUG` to `true` increases runner log verbosity.
Verbose debug logs increase the chance that a secret, token, or other sensitive value gets
printed somewhere in the extra noise — not an exploit primitive by itself, which is why poutine
rates this its lowest severity (`note`); agentsec maps that to LOW. **Who reaches it:** anyone
who can read the job log once debug output is enabled. **Effect:** increased chance of
information exposure in logs, not a direct compromise.

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this, independent of the application
stack.

## Detection design

1. `applies()` always returns `True` (mirrors `actions-sha-pin.py`).
2. Scans `.yml`/`.yaml` files directly under `.github/workflows/`, line by line.
3. Fires on `ACTIONS_RUNNER_DEBUG: true` or `ACTIONS_STEP_DEBUG: true` (quoted or bare) as a
   literal value in the file.
4. Suppress: `# security: allow-actions-debug-enabled` on the offending line. Severity LOW.
   Standards: `CWE-532`.

## Known limitation

These variables can also be set via a repo/org *secret* or *variable* of the same name, which
this static scan of the workflow file alone cannot see — a clean result here does not guarantee
debug logging is actually off, the same caveat poutine documents for its own rule. Check the
repository and organization secrets and variables for those names separately.

## When NOT to flag

- The variable is explicitly set to `false`.
- The name appears only inside a `run:` script line (for example `echo ACTIONS_STEP_DEBUG:true`);
  only a YAML mapping key assignment fires.
- A different, unrelated env var happens to be named `DEBUG`.

## Tests

| Test | What it checks |
|---|---|
| `test_actions_step_debug_true_fires` | The core pattern. |
| `test_actions_runner_debug_true_quoted_fires` | A quoted `"true"` value also fires. |
| `test_debug_false_stays_silent` | FP-bait: explicitly `false`. |
| `test_unrelated_env_var_stays_silent` | FP-bait: an unrelated `DEBUG` var. |
| `test_pragma_silences` | The suppress pragma. |
| `test_applies_gate` | `applies()` is unconditional. |
| `test_debug_name_inside_run_script_stays_silent` | FP-bait: the name inside a `run:` script line. |
| `test_debug_flow_mapping_env_fires` | A flow mapping `env: { ACTIONS_STEP_DEBUG: true }` fires. |
| `test_debug_list_item_mapping_fires` | A key opening a block-sequence item (`- ACTIONS_STEP_DEBUG: true`) fires. |
| `test_remediation_does_not_claim_to_check_secrets` | The remediation does not promise a secrets check. |

## Known false positive

- The flow-mapping branch accepts a `,` anywhere on the line as a key separator, so a script line
  such as `- run: echo a, ACTIONS_STEP_DEBUG:true` still fires. Rare in practice; suppress it with
  the line pragma.

## Known bypasses

- Debug mode enabled via a repo/org secret/variable rather than a literal value in the workflow
  file — documented above as the shared, accepted limitation with poutine's own rule.

## What this guard does NOT prove

- That debug logging is actually disabled when this guard is silent — see "Known limitation."

# Citations

[1] agentsec checklist item `1-actions-debug-enabled` (§1)
[2] CWE-532
[3] poutine (boostsecurityio/poutine) `debug_enabled` rule —
    `docs/content/en/rules/debug_enabled.md`
