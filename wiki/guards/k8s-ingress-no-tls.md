---
type: Guard
title: "k8s-ingress-no-tls"
description: "Kubernetes Ingress defines no TLS."
timestamp: "2026-11-21T09:30:00Z"
guard_id: "k8s-ingress-no-tls"
checklist_section: ["6c"]
standards: ["OWASP:A02", "CWE-319"]
---

# Kubernetes Ingress defines no TLS

_Author — 2026-11-21_

---

## The threat

An Ingress with no `spec.tls` serves its hosts over plain HTTP at the ingress controller, so
cookies, tokens and request bodies cross the network unencrypted. Standards: `OWASP:A02`,
`CWE-319`.

## Why this guard fits the stack

Ingress documents were invisible to every existing `k8s-*` guard. Mined from gatekeeper-library's
`k8shttpsonly` template. Its GCE-specific `allow-http` annotation check is not copied (controller
specific and noisy). Graded `low`: many clusters terminate TLS in front of the Ingress and omit
the block by design, and dev manifests routinely do.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Matches `networking.k8s.io`/`extensions` Ingress documents via
   `agentsec.k8s.k8s_ingress_documents()`.
3. Skips documents containing `{{` (Helm usually wraps `tls` in a conditional the checked-in text
   cannot show).
4. Skips documents with an upstream-TLS annotation: AWS ALB `certificate-arn`, GKE
   `pre-shared-cert` / `managed-certificates`, nginx `ssl-passthrough: "true"`, cert-manager
   `issuer` / `cluster-issuer`.
5. Otherwise fires unless a non-empty `tls:` key exists (inline or block; `tls: []` or a bare key
   with no list items counts as absent).
6. Inline opt-out: `# security: allow-k8s-ingress-no-tls` anywhere in the document.
7. Severity `low`. Rule: `k8s-ingress-no-tls/tls-not-configured`.

## When NOT to flag

A real `tls` block anywhere in the Ingress, a templated document, an upstream-termination
annotation, a commented-out `tls`, and non-Ingress documents.

## Tests

| Test | What it checks |
|---|---|
| `test_no_tls_fires_low` | no tls fires low |
| `test_empty_tls_counts_as_absent` | `tls: []` and bare key |
| `test_tls_in_comment_does_not_count` | commented block |
| `test_tls_block_is_silent` | block and inline forms |
| `test_tls_after_rules_is_silent` | key order |
| `test_templated_document_is_silent` | Helm template |
| `test_upstream_tls_annotations_are_silent` | five annotation conventions |
| `test_non_ingress_documents_are_ignored` | IngressClass, IngressRoute |
| `test_no_tls_pragma_opt_out` | pragma suppresses |
| `test_no_tls_not_applicable_without_k8s_feature` | `applies()` gating |

## Known bypasses

TLS terminated by infrastructure with no annotation convention above (an unannotated cloud load
balancer, a CDN) is a false positive the pragma handles. A `tls` block with a missing secret is not
checked.

## What this guard does NOT prove

It does not prove traffic is actually encrypted when a `tls` block exists, nor that a redirect from
HTTP is enforced.

# Citations

[1] agentsec checklist item `6c-k8s-ingress-no-tls` (§6c)
[2] gatekeeper-library `general/httpsonly` ConstraintTemplate (`k8shttpsonly`)
