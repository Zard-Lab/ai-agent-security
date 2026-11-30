---
type: Guard
title: "ansible-risky-octal-mode"
description: "Ansible file task sets mode as an unquoted number that is not read as octal."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "ansible-risky-octal-mode"
checklist_section: ["2b"]
standards: ["CWE-732"]
---

# Ansible file task sets `mode` as an unquoted number that is not read as octal

_Author — 2026-11-21_

---

## The threat

`mode: 644` is not `0644`. YAML reads the bare `644` as the decimal integer 644, which Ansible then
applies as octal 1204, so a key file meant to be `600` ends up with the wrong, often looser or
broken, permissions. Quoting (`"0600"`) or a leading zero (`0600`) gives the intended octal. Mined
from ansible-lint's `risky-octal` rule. CWE-732.

## Why this guard fits the stack

Part of the Ansible coverage that gates on the `ansible` stack feature (see
`ansible-no-log-disabled-on-secret-task.md`). `ansible-setuid-binary-creation` only matches a
leading 4-7 followed by three more digits, so `mode: 644` and `mode: 600` were invisible to it.

## Detection design

1. `applies()` gates on `"ansible" in profile.features`.
2. Scans `.yml`/`.yaml` files outside non-product paths; comments are stripped first.
3. Tasks are split by indentation (shared with the no-log guard). A task is in scope when its
   module is `file`, `copy`, `template`, `lineinfile`, `replace`, `assemble`, `unarchive`,
   `synchronize` or `ini_file` (any collection prefix).
4. Fires MEDIUM, per `mode:` line in the module arguments (or `args:`), when the value is an
   unquoted `[1-7][0-7]{2,3}` with no leading zero. Rule `ansible-risky-octal-mode/unquoted-decimal-mode`,
   `["CWE-732"]`. The message states the octal value Ansible will really apply.
5. Inline opt-out: `# security: allow-ansible-risky-octal-mode` anywhere in the file (file-scoped: it silences every task in that file).

## When NOT to flag

`"0600"`, `'0644'`, `0600`, `0o600`, symbolic modes (`u=rw,g=,o=`, `u+rwx`), `preserve`, templated
values, values containing 8 or 9, and a `mode:` under `vars:` or inside loop data.

## Tests

| Test | What it checks |
|---|---|
| `test_unquoted_decimal_looking_mode_fires` / `test_all_listed_modules_fire` / `test_mode_under_args_fires` | Planted violations across values and modules |
| `test_correct_or_irrelevant_modes_are_safe` | FP-bait: quoted, leading-zero, symbolic, `preserve`, templated |
| `test_other_modules_are_out_of_scope` / `test_mode_in_loop_data_or_vars_is_safe` | FP-bait: other modules, vars, loop data |
| `test_second_task_after_safe_first_is_reported_on_its_own_line` | Line attribution |
| `test_pragma_suppresses` / `test_nonproduct_path_skipped` / `test_not_applies_without_ansible_feature` | Suppression and gating |

## Known bypasses

- A `mode` in the inline `key=value` module string is not checked (Ansible parses it as a string,
  which is read as octal, so it is not the same defect).
- A mode produced by a Jinja expression or from a variable file is not resolved.
- Modules outside the list (`get_url`, `unarchive` variants in other collections) are not checked.

## What this guard does NOT prove

Silence does not prove file permissions are correct, only that no unquoted decimal-looking `mode`
appears on these modules.

# Citations

[1] agentsec checklist item `2b-ansible-risky-octal-mode` (§2b)
[2] ansible-lint `risky-octal` rule
[3] CWE-732 (Incorrect Permission Assignment for Critical Resource)
