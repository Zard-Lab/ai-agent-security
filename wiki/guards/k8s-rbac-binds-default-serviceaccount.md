---
type: Guard
title: "k8s-rbac-binds-default-serviceaccount"
description: "Kubernetes RBAC binding whose subject is the default ServiceAccount."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "k8s-rbac-binds-default-serviceaccount"
checklist_section: ["6c"]
standards: ["CIS:Kubernetes", "CWE-269", "OWASP:A01"]
---

# Kubernetes RBAC binding grants a role to the default ServiceAccount

---

## The threat

The `default` ServiceAccount exists in every namespace and is what every pod without a `serviceAccountName` runs as. A RoleBinding or ClusterRoleBinding to it grants the role to every such pod, including workloads that never asked for it and any pod an attacker manages to start in that namespace. CWE-269, OWASP:A01.

Mined from checkov's `DefaultServiceAccountBinding` (CKV_K8S_42). `k8s-automount-serviceaccount-token` covers the pod side only.

```yaml
subjects:
  - kind: ServiceAccount
    name: default
```

## Detection design

1. `applies()` gate: `"k8s" in profile.features`.
2. Reuses `k8s_rbac_binding_documents()`.
3. Indent-tracked walk of `subjects:`; an entry with `kind: ServiceAccount` and `name: default` fires (any field order, quoted, or flow-style `{kind: ServiceAccount, name: default}`).
4. Pragma `# security: allow-k8s-rbac-binds-default-serviceaccount` in the document.
5. Severity `medium`, rule `k8s-rbac-binds-default-serviceaccount/subject-is-default-sa`.

## When NOT to flag

- A named ServiceAccount, `default-editor`, or a `Group` / `User` subject called `default`.
- Commented-out subjects.

## Tests

| Test | What it checks |
|---|---|
| `test_default_sa_fires` | RoleBinding and ClusterRoleBinding (**verified_by**). |
| `test_field_order_quotes_and_flow_forms_fire` | Field order, quoting, flow style. |
| `test_named_sa_silent` / `test_group_or_user_named_default_silent` / `test_default_prefixed_sa_silent` | FP-bait. |
| `test_comment_silent` / `test_pragma_silences` / `test_applies_gate` | Comments, pragma, gate. |

## Known bypasses

- Role bindings built by Helm templates at render time are not resolved.
- The role being granted is not weighed: a read-only role still fires (the finding is about who inherits it).

## What this guard does NOT prove

A silent guard does not confirm the deployed manifest matches this source or that a templating
layer does not introduce the pattern at deploy time. This is a presence-based, source-only check.

# Citations

[1] agentsec checklist item `6c-k8s-rbac-default-serviceaccount-binding` (§6c)
[2] CIS:Kubernetes
[3] CWE-269
[4] OWASP:A01
