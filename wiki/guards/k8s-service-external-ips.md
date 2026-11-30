---
type: Guard
title: "k8s-service-external-ips"
description: "Kubernetes Service sets spec.externalIPs."
timestamp: "2026-11-21T09:00:00Z"
guard_id: "k8s-service-external-ips"
checklist_section: ["6c"]
standards: ["OWASP:A05", "CWE-284"]
---

# Kubernetes Service sets spec.externalIPs

_Author — 2026-11-21_

---

## The threat

`spec.externalIPs` makes every node's kube-proxy accept traffic for the listed addresses and route
it to the Service. Nothing checks that the cluster owns those addresses, so anyone who can create
or edit a Service can claim an IP and intercept traffic bound for it, including in-cluster traffic
to a real service. This is the man-in-the-middle class tracked as CVE-2020-8554. Standards:
`OWASP:A05`, `CWE-284`.

## Why this guard fits the stack

The existing `k8s-*` guards only recognize pod-shaped workloads and RBAC objects, so a Service
manifest was invisible to all of them. Mined from gatekeeper-library's `k8sexternalips` template,
which forbids the field at admission time. This guard catches it earlier, in the repo.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Scans `.yaml`/`.yml` files and matches core `v1` Service documents via the new
   `agentsec.k8s.k8s_service_documents()` (a fourth document family; Knative/Istio `kind: Service`
   CRDs do not match because they use a different `apiVersion`).
3. In a matched document (hash comments stripped) looks for an `externalIPs:` key with at least
   one non-empty entry: inline (`[1.2.3.4]`) or block list (items at the key's indent or deeper).
4. Inline opt-out: `# security: allow-k8s-service-external-ips` anywhere in the document.
5. Severity `high`. Rule: `k8s-service-external-ips/external-ips-set`.

## When NOT to flag

`externalIPs: []`, `null`, an empty key, the key appearing only in a comment, and Helm-templated
entries (`{{ ... }}`) all stay silent, as does any non-core Service document.

## Tests

| Test | What it checks |
|---|---|
| `test_external_ips_inline_list_fires` | inline list fires high |
| `test_external_ips_block_list_fires` | block list, both indent styles |
| `test_external_ips_fires_in_multidoc_after_deployment` | Service behind another document still fires |
| `test_external_ips_empty_or_absent_is_silent` | `[]`, empty, `null` and absent stay silent |
| `test_external_ips_only_in_comment_is_silent` | commented key is ignored |
| `test_external_ips_templated_entry_is_silent` | Helm template entry is ignored |
| `test_external_ips_ignores_non_service_documents` | Knative Service CRD is ignored |
| `test_external_ips_pragma_opt_out` | pragma suppresses |
| `test_external_ips_not_applicable_without_k8s_feature` | `applies()` gating |

## Known bypasses

A value rendered only at deploy time by Helm/Kustomize is invisible to a literal-text scan. The
field can also be set by a patch applied outside the repo.

## What this guard does NOT prove

It does not prove the addresses are attacker-controlled, only that the field is in use at all,
which upstream guidance says to forbid. Whether the cluster blocks the field with an admission
controller is not visible from the manifest.

# Citations

[1] agentsec checklist item `6c-k8s-service-external-ips` (§6c)
[2] gatekeeper-library `general/externalip` ConstraintTemplate (`k8sexternalips`)
[3] CVE-2020-8554 (Kubernetes man-in-the-middle using LoadBalancer or ExternalIPs)
