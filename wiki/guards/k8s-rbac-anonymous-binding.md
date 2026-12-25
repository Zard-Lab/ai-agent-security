---
type: Guard
title: "k8s-rbac-anonymous-binding"
description: "Kubernetes RBAC binding grants a role to the anonymous user."
timestamp: "2026-07-13T16:30:23+08:00"
guard_id: "k8s-rbac-anonymous-binding"
checklist_section: ["6c"]
standards: ["CIS:Kubernetes", "OWASP:A01"]
---

# Kubernetes RBAC binding grants a role to the anonymous user

_Author — 2026-07-13_

---

## The threat

A `ClusterRoleBinding`/`RoleBinding` whose `subjects` list includes `system:anonymous` grants
whatever that role can do to ANYONE who can reach the API server without authenticating at all —
one of the most severe Kubernetes RBAC misconfigurations possible, since it defeats authentication
entirely rather than merely over-authorizing an already-authenticated identity (real-world
incidents involving `system:anonymous` cluster-admin bindings have led to full cluster takeover).
Standards: `OWASP:A01`, `CIS:Kubernetes`.

## Why this guard fits the stack

Sourced from kubesec's `BindingsToSystemAnonymous` rule (`pkg/rules/bindingsToSystemAnonymous.go`),
verified against the real Go source — a plain `subjects[].name` substring check.

This guard targets a DIFFERENT manifest family than every other `k8s-*` guard: `ClusterRoleBinding`/
`RoleBinding` documents, not Pod-shaped workload manifests. It required extending
`agentsec/k8s.py` with a SECOND document recognizer, `k8s_rbac_binding_documents()` — RBAC bindings
carry a `subjects` list, never a pod spec, so they can't reuse `k8s_manifest_documents()`'s
Pod/Deployment/StatefulSet/... `kind:` allowlist. `is_k8s_manifest_text()` (the function `detect.py`
calls to set the `"k8s"` stack feature) was updated to recognize EITHER document family, so a repo
shipping only RBAC manifests (e.g. a Helm chart's `templates/rbac.yaml`, with workloads defined
elsewhere) still turns the feature on.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Scans `.yaml`/`.yml` files, matches RBAC-binding-shaped documents via
   `k8s_rbac_binding_documents()` (requires `apiVersion:` + `kind: ClusterRoleBinding|RoleBinding`).
3. Within a matched document (hash-comments stripped), checks for a `name:` value line equal to
   `system:anonymous` (optionally quoted) anywhere in the document — this is the `subjects[].name`
   value in a real manifest's YAML indentation, matched here without full indentation-tree awareness
   (see "What this guard does NOT prove").
4. Inline opt-out: `# security: allow-k8s-rbac-anonymous-binding` anywhere in the document.
5. Severity: `critical`. Rule: `k8s-rbac-anonymous-binding/subject-is-system-anonymous`.
   Standards: `["OWASP:A01", "CIS:Kubernetes"]`.

## When NOT to flag

A `subjects` list naming a `ServiceAccount`/`User`/`Group` other than `system:anonymous` must stay
silent — only that exact literal name fires. A non-RBAC-shaped manifest (Service, ConfigMap, a Pod)
containing the string `system:anonymous` anywhere (e.g. in a comment or unrelated field) must also
stay silent, since `k8s_rbac_binding_documents()` gates on the document's `kind:` first.

**The two bindings every cluster ships.** `system:public-info-viewer` (a ClusterRole bound to
`system:unauthenticated`, serving `/healthz`, `/livez`, `/readyz` and `/version`) and
`kubeadm:bootstrap-signer-clusterinfo` (a Role in `kube-public` bound to `system:anonymous`, reading
the `cluster-info` ConfigMap that `kubeadm join` discovery needs) are skipped, because a repo that
commits its cluster bootstrap manifests carries copies of both. The skip is keyed on the binding's
`roleRef` kind and name, not on the binding's own name: a binding named `system:public-info-viewer`
that points at `cluster-admin`, or a `Role` (not ClusterRole) called `system:public-info-viewer`,
still fires. The Role form is skipped only when the binding's own `metadata.namespace` is
`kube-public` (a subject's `namespace` does not count): the same names in `prod`, or with no
namespace, fire. A built-in binding that also lists another subject is still skipped, since both
roles are read-only. The `system:masters` rule is never skipped. Mined from appvia/krane's
`unauthenticated-subject-access`, which carries the same exclusion. If the built-in role itself is
redefined in the repo with wider rules, the role-definition guards (`k8s-rbac-dangerous-verb`,
`k8s-rbac-wildcard-rule`) read that document.

## system:masters subject

A `subjects` entry named `system:masters` fires a second critical rule,
`k8s-rbac-anonymous-binding/subject-is-system-masters`. The API server maps that group to
unrestricted cluster-admin and skips RBAC authorization for it, so a binding naming it is an
unrevokable super-user path. Mined from Kyverno's `restrict-binding-system-groups`. Only the
`subjects` block is read, and only an exact `name: system:masters` match counts, so
`metadata.name: system:masters-reader` or a binding merely named `system:masters` stays silent.
The `- name: ...` first-key list form and inline `subjects: [{...}]` flow form are both handled
(and the `- name:` form is now also honoured for `system:anonymous`).

## Tests

| Test | What it checks |
|---|---|
| `test_k8s_rbac_anonymous_binding_fires` | `system:anonymous` in a ClusterRoleBinding fires critical |
| `test_k8s_rbac_anonymous_binding_fires_rolebinding` | also fires on a namespaced RoleBinding |
| `test_k8s_rbac_anonymous_binding_passes_service_account_subject` | a normal ServiceAccount subject stays silent |
| `test_k8s_rbac_anonymous_binding_silent_on_non_rbac_manifest` | a Service manifest isn't mistaken for an RBAC binding |
| `test_k8s_rbac_anonymous_binding_pragma_opt_out` | the inline pragma suppresses |
| `test_k8s_rbac_system_masters_*` | system:masters subject fires (block, first-key and flow forms); look-alike names stay silent |
| `test_k8s_rbac_anonymous_binding_not_applicable_without_k8s_feature` | `applies()` gates correctly |
| `test_built_in_anonymous_bindings_are_silent` | FP-bait: the two built-in bindings, block, inline and quoted `roleRef` forms |
| `test_lookalikes_of_the_built_in_bindings_still_fire` | the built-in's binding name over a `cluster-admin` roleRef, the right name with the wrong kind, and a roleRef with no name still fire |
| `test_built_in_role_does_not_hide_system_masters` | a `system:masters` subject on a built-in roleRef still fires |

Also added `test_detect_k8s_feature_from_rbac_binding_only` to `tests/test_detect.py`, confirming
the `"k8s"` stack feature turns on from an RBAC-only manifest with no workload manifest present.

## Known bypasses

A `name:` value built via a Helm template expression, or `system:anonymous` referenced indirectly
through a `Group` binding to `system:unauthenticated` (a distinct-but-related built-in group this
guard does NOT check — kubesec's own rule only checks the literal `system:anonymous` string).

## What this guard does NOT prove

Does not check the `roleRef` the binding grants — a `system:anonymous` binding to a narrowly-scoped
role (e.g. read-only access to one ConfigMap) is a much smaller risk than binding it to
`cluster-admin`, but this guard fires at the same severity regardless of what the role itself
grants (matching kubesec's own binary check — it doesn't inspect the referenced Role's rules
either).

# Citations

[1] agentsec checklist item `6c-k8s-rbac-anonymous-binding` (§6c)
[2] CIS:Kubernetes
[3] OWASP:A01
