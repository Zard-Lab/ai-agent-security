---
type: Guard
title: "actions-if-always-true"
description: "A job/step if: condition concatenates multiple expression blocks, which GitHub evaluates as a non-empty, always-truthy string."
timestamp: "2026-11-11T00:00:00Z"
guard_id: "actions-if-always-true"
checklist_section: ["1"]
standards: ["CWE-697"]
---

# if: condition concatenates multiple expression blocks (always truthy)

_Author — 2026-11-11_

---

## The threat

A single `${{ EXPR }}` block in an `if:` condition is evaluated as a boolean. But
`if: ${{ a }} && ${{ b }}` is NOT a boolean AND of two expressions — GitHub stringifies EACH
`${{ }}` block to `"true"`/`"false"` first, then concatenates them with the literal text in
between (here, the literal string `" && "`), producing a string like `"true && false"`. A
non-empty string is always truthy in an `if:` context, so the condition ALWAYS evaluates true
regardless of what either expression actually says — silently defeating whatever security gate
the condition was meant to enforce. **Who reaches it:** whoever can trigger the job/step at all,
since the gate no longer gates anything. **Effect:** a step or job meant to run only under a
narrow, trusted condition runs unconditionally.

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this, independent of the application
stack.

## Detection design

1. `applies()` always returns `True` (mirrors `actions-sha-pin.py`).
2. Scans `.yml`/`.yaml` files directly under `.github/workflows/`, line by line.
3. Matches any `if:` line (job- or step-level — syntactically identical, just at different
   indentation) and counts `${{ ... }}` blocks in its value. Two or more on one line fires.
4. Suppress: `# security: allow-actions-if-always-true` on the offending line. Severity HIGH
   (can silently defeat a security gate). Standards: `CWE-697`.

## Known limitation

This is a narrow, high-confidence slice of the broader "if condition contains extra characters"
class poutine's own rule describes — it catches the specific, well-documented
multi-block-concatenation anti-pattern via a plain count of `${{ }}` occurrences, not a full
GitHub Actions expression-grammar parse. Other malformed-expression shapes (e.g. stray trailing
characters after a single properly-closed block) are not covered; a general parser was judged
not worth the added false-positive/negative surface for this guard's effort budget.

## When NOT to flag

- A single `${{ }}` block, with the boolean operator INSIDE it (`if: ${{ a && b }}`).
- A bare, unwrapped expression (`if: success()`), which GitHub treats as a normal boolean
  expression on its own.

## Tests

| Test | What it checks |
|---|---|
| `test_two_expression_blocks_fires_high` | Step-level `if:`, two blocks. |
| `test_job_level_if_two_blocks_fires` | Job-level `if:`, two blocks. |
| `test_single_expression_block_stays_silent` | FP-bait: the correct one-block form. |
| `test_bare_function_if_stays_silent` | FP-bait: a plain `if: success()`. |
| `test_pragma_silences` | The suppress pragma. |
| `test_applies_gate` | `applies()` is unconditional. |

## Known bypasses

- A single `${{ }}` block whose internal expression is itself malformed in some other way (not
  the multiple-block pattern this guard specifically targets) is not detected.

## What this guard does NOT prove

- That the gate the condition was meant to enforce was actually security-critical — this guard
  flags the syntactic anti-pattern regardless of what the condition was protecting.

# Citations

[1] agentsec checklist item `1-actions-if-always-true` (§1)
[2] CWE-697
[3] poutine (boostsecurityio/poutine) `if_always_true` rule —
    `docs/content/en/rules/if_always_true.md`
