---
type: Guard
title: "k8s-service-nodeport"
description: "Kubernetes Service is exposed as a NodePort."
timestamp: "2026-11-21T09:10:00Z"
guard_id: "k8s-service-nodeport"
checklist_section: ["6c"]
standards: ["OWASP:A05", "CWE-284"]
---

# Kubernetes Service is exposed as a NodePort

_Author — 2026-11-21_

---

## The threat

A `type: NodePort` Service opens the same high port (30000-32767 by default) on every node. That
bypasses the TLS, authentication and WAF an Ingress or load balancer would enforce and exposes the
workload directly on the node network. Standards: `OWASP:A05`, `CWE-284`.

## Why this guard fits the stack

Service documents were invisible to every existing `k8s-*` guard. Mined from gatekeeper-library's
`k8sblocknodeport` template. Graded `low` on purpose: NodePort is routine in local/dev/kind
manifests and on-prem clusters fronted by an external load balancer, so this is a "confirm the
exposure is intended" nudge, not an alarm.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Scans `.yaml`/`.yml` and matches core `v1` Service documents via
   `agentsec.k8s.k8s_service_documents()`.
3. Fires when a hash-comment-stripped line reads `type: NodePort` (quotes allowed).
4. Inline opt-out: `# security: allow-k8s-service-nodeport` anywhere in the document.
5. Severity `low`. Rule: `k8s-service-nodeport/nodeport-service`.

## When NOT to flag

`ClusterIP`, `LoadBalancer`, `ExternalName`, a missing or Helm-templated type, a commented
`type: NodePort`, a bare `nodePort:` port field on another Service type, and non-Service
documents all stay silent.

## Tests

| Test | What it checks |
|---|---|
| `test_nodeport_fires_low` | NodePort fires low |
| `test_nodeport_quoted_and_trailing_comment_fires` | quoted value, type after ports |
| `test_nodeport_other_types_are_silent` | ClusterIP/LoadBalancer/ExternalName |
| `test_nodeport_port_field_alone_is_silent` | `nodePort:` and comments |
| `test_nodeport_templated_type_is_silent` | Helm-templated type |
| `test_nodeport_ignores_non_service_documents` | other kinds |
| `test_nodeport_pragma_opt_out` | pragma suppresses |
| `test_nodeport_not_applicable_without_k8s_feature` | `applies()` gating |

## Known bypasses

A type rendered only at deploy time (Helm values, Kustomize patches) is invisible to a literal scan.

## What this guard does NOT prove

It does not prove the node network is reachable from untrusted networks, only that the Service asks
for a node-level port.

# Citations

[1] agentsec checklist item `6c-k8s-service-nodeport` (§6c)
[2] gatekeeper-library `general/block-nodeport-services` ConstraintTemplate (`k8sblocknodeport`)
