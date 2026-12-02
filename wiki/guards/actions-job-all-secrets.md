---
type: Guard
title: "actions-job-all-secrets"
description: "A GitHub Actions job serializes or dynamically indexes the whole secrets context."
timestamp: "2026-11-11T00:00:00Z"
guard_id: "actions-job-all-secrets"
checklist_section: ["1"]
standards: ["OWASP:A02", "CWE-200"]
---

# Job serializes or dynamically indexes the whole secrets context

_Author — 2026-11-11_

---

## The threat

`${{ secrets.MY_SECRET }}` exposes exactly one named secret to a step's environment. Two
patterns instead expose EVERY secret configured on the repo/org:

```yaml
env:
  ALL_SECRETS: ${{ toJSON(secrets) }}                       # serializes everything
  GH_TOKEN: ${{ secrets[format('GH_PAT_%s', matrix.env)] }} # dynamic key forces all secrets in
```

`toJSON(secrets)` serializes the entire context to a string — anything that later logs, echoes,
or forwards that string leaks every secret at once. Indexing `secrets` with a computed key forces
the runtime to make every secret available, since the actual key isn't known until the
expression evaluates. **Who reaches it:** any step in the job this env/expression is defined in.
**Effect:** every org/repo secret is exposed to a job that may have needed only one.

## Why this guard fits the stack

Any repo with a `.github/workflows/` directory can hit this, independent of the application
stack.

## Detection design

1. `applies()` always returns `True` (mirrors `actions-sha-pin.py`).
2. Scans `.yml`/`.yaml` files directly under `.github/workflows/`, line by line.
3. Each line is comment-stripped (quote-aware `strip_hash_comments`) first. Two rules:
   `to-json-secrets` fires on `toJSON(secrets)` anywhere; `dynamic-secret-key` fires on
   `secrets[` followed by anything other than a single literal quoted string (a literal
   `secrets['NAME']` is an alternate static-reference syntax, not a dynamic index, and stays
   silent). The dynamic key is only searched inside a `${{ ... }}` span, and `secrets` needs a
   left boundary, so a script-level `my_secrets[k]` or a property `x.secrets[i]` is not the
   Actions context. The spans are found with a linear `str.find` scan (a `${{` to the first
   `}}` after it); the lazy regex it replaced was quadratic on a line of unclosed `${{`.
4. Suppress: `# security: allow-actions-job-all-secrets` on the offending line. Severity MEDIUM.
   Standards: `OWASP:A02`, `CWE-200`.

## When NOT to flag

- A named secret reference, `${{ secrets.NAME }}`.
- A literal-string bracket reference, `${{ secrets['NAME'] }}`.

## Tests

| Test | What it checks |
|---|---|
| `test_to_json_secrets_fires` | `toJSON(secrets)` fires. |
| `test_dynamic_secret_key_with_format_fires` | `secrets[format(...)]` fires. |
| `test_dynamic_secret_key_with_bare_variable_fires` | `secrets[matrix.env]` fires. |
| `test_named_secret_reference_stays_silent` | FP-bait: a single named secret. |
| `test_literal_string_key_stays_silent` | FP-bait: `secrets['NAME']`. |
| `test_pragma_silences` | The suppress pragma. |
| `test_applies_gate` | `applies()` is unconditional. |
| `test_script_level_secrets_index_stays_silent` | FP-bait: `my_secrets[k]` in a `run:` script. |
| `test_property_named_secrets_inside_expression_stays_silent` | FP-bait: `matrix.my_secrets[...]` inside `${{ }}`. |
| `test_dynamic_key_inside_expression_still_fires_next_to_script_index` | Still fires on `${{ secrets[matrix.env] }}` next to a script index. |
| `test_many_unclosed_expression_openers_on_one_line_is_linear` | A line of unclosed `${{` scans in linear time. |

## Known bypasses

- An expression split across two lines is not matched: the scan is per line.
- `fromJSON(secrets.SOME_JSON_SECRET)` — parsing a single secret that happens to hold JSON — is
  not matched (`fromJSON`, not `toJSON`, and not `secrets[`), correctly, since it still exposes
  only one named secret.

## What this guard does NOT prove

- That the exposed secrets were actually misused downstream — this is a static check of the
  exposure surface, not a data-flow trace of what a later step does with the value.

# Citations

[1] agentsec checklist item `1-actions-job-all-secrets` (§1)
[2] OWASP:A02, CWE-200
[3] poutine (boostsecurityio/poutine) `job_all_secrets` rule —
    `docs/content/en/rules/job_all_secrets.md`
