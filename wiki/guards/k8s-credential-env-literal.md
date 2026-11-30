---
type: Guard
title: "k8s-credential-env-literal"
description: "Kubernetes container env var with a credential-shaped name and a literal value."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "k8s-credential-env-literal"
checklist_section: ["6c"]
standards: ["CIS:Kubernetes", "CWE-798", "OWASP:A02"]
---

# Kubernetes container env var with a credential-shaped name holds a literal value

---

## The threat

A container `env[]` entry such as `DB_PASSWORD` with a literal `value:` ships the secret in the manifest. It is readable by anyone with `get` on the workload, persisted in git history, shown by `kubectl describe` and visible in the process environment. The supported pattern is `valueFrom: secretKeyRef` or a mounted Secret file. CWE-798, OWASP:A02.

Mined from kube-linter's `env-var-secret` check, whose own name regex is only `secret`. This guard reuses the credential-name vocabulary and exemption logic of `compose-credential-env-literal` (PASSWORD, SECRET, TOKEN, API_KEY, PRIVATE_KEY, ...), so it is the Kubernetes sibling of that guard.

```yaml
env:
  - name: DB_PASSWORD
    value: hunter2
```

## Detection design

1. `applies()` gate: `"k8s" in profile.features`.
2. Scans `.yaml` / `.yml`, `---`-split into Pod-shaped workload documents via `k8s_manifest_documents()`.
3. Indent-tracked walk of each `env:` list (block and flow `{name: X, value: Y}` entries). An entry with `valueFrom` is skipped.
4. The name must match the compose guard's credential patterns and not its exemptions (`*_FILE`, flag keys, quantity knobs such as `TOKEN_TTL`). Names that point at a secret rather than hold one (`*_NAME`, `*_REF`, `*_PATH`, `*_DIR`, `*_NAMESPACE`) are also skipped.
5. The value must be a non-empty literal: references (`$(VAR)`, `${VAR}`, Helm `{{ }}`), placeholders (`changeme`, `CHANGE_ME`, `<...>`, `your-...`), flag values, userinfo-free URLs, absolute multi-segment file paths (`/etc/credentials/key.json`) and UPPER_SNAKE substitution markers ending `_VAL`, `_VALUE` or `_PLACEHOLDER` are skipped. Other bare words, including all-letter passphrases (`correct-horse-battery`) and `SUPER_SECRET_ADMIN`, still fire.
6. Pragma `# security: allow-k8s-credential-env-literal` in the document.
7. Severity `high`, rule `k8s-credential-env-literal/literal-credential`.

## When NOT to flag

- `SECRET_NAME: my-secret`, `PASSWORD_FILE: /run/secrets/pw`, `valueFrom: secretKeyRef`.
- Empty values, references and obvious placeholders.
- A ConfigMap or other non-workload document.

## Tests

| Test | What it checks |
|---|---|
| `test_literal_credential_fires` | Positive across name shapes (**verified_by**). |
| `test_flow_style_entry_fires` / `test_second_document_and_two_entries` | Flow entries, multi-document files, line numbers. |
| `test_benign_entries_silent` | FP-bait: reference names, files, empty, references, placeholders, quantities, URLs. |
| `test_value_from_secret_key_ref_silent` | `valueFrom` is silent. |
| `test_comment_silent` / `test_non_workload_document_silent` / `test_pragma_silences` / `test_applies_gate` | Comments, other kinds, pragma, gate. |

## Known bypasses

- Credentials in a `ConfigMap`, in `args:` or in `command:` are not read.
- A secret with a non-credential-shaped name (`SESSION=abc123`) is not flagged.
- A placeholder-looking real value (starting with `your`, `example`, `todo`) is skipped.

## What this guard does NOT prove

A silent guard does not confirm the deployed manifest matches this source or that a templating
layer does not introduce the pattern at deploy time. This is a presence-based, source-only check.

# Citations

[1] agentsec checklist item `6c-k8s-credential-env-literal` (§6c)
[2] CIS:Kubernetes
[3] CWE-798
[4] OWASP:A02
