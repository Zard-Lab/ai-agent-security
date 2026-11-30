---
type: Guard
title: "k8s-ingress-wildcard-host"
description: "Kubernetes Ingress routes a wildcard host."
timestamp: "2026-11-21T09:20:00Z"
guard_id: "k8s-ingress-wildcard-host"
checklist_section: ["6c"]
standards: ["OWASP:A05", "CWE-284"]
---

# Kubernetes Ingress routes a wildcard host

_Author — 2026-11-21_

---

## The threat

A wildcard `spec.rules[].host` (`*.example.com`, or a bare `*`) sends every matching subdomain to
one backend. Forgotten or attacker-registered names then reach the service, which defeats per-host
TLS and auth separation and eases subdomain takeover and host-header abuse. Standards: `OWASP:A05`,
`CWE-284`.

## Why this guard fits the stack

Ingress documents were invisible to every existing `k8s-*` guard. Mined from gatekeeper-library's
`K8sBlockWildcardIngress` template. Its blank-host check is deliberately not copied: a rule with no
host is a normal default-backend Ingress.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Matches `networking.k8s.io`/`extensions` Ingress documents via
   `agentsec.k8s.k8s_ingress_documents()` (not `IngressRoute`/`IngressClass`).
3. In the comment-stripped document, a `host:` mapping key (alone or as `- host:`) whose value
   contains `*`. The plural `hosts:` key (TLS certificate names) never matches.
4. Inline opt-out: `# security: allow-k8s-ingress-wildcard-host` anywhere in the document.
5. Severity `medium`. Rule: `k8s-ingress-wildcard-host/wildcard-host`; one finding per document.

## When NOT to flag

An explicit host, a blank or missing host, a wildcard only under `tls[].hosts`, a commented host,
and non-Ingress documents stay silent.

## Tests

| Test | What it checks |
|---|---|
| `test_wildcard_host_fires` | quoted wildcard fires medium |
| `test_wildcard_host_variants_fire` | unquoted, bare `*`, key order, legacy apiVersion |
| `test_explicit_host_is_silent` | normal host |
| `test_blank_or_missing_host_is_silent` | default backend |
| `test_wildcard_only_in_tls_hosts_is_silent` | TLS name list |
| `test_wildcard_in_comment_is_silent` | commented host |
| `test_ignores_non_ingress_documents` | IngressRoute |
| `test_wildcard_host_pragma_opt_out` | pragma suppresses |
| `test_wildcard_host_not_applicable_without_k8s_feature` | `applies()` gating |

## Known bypasses

Hosts built from Helm values at render time are invisible. Annotation-based host aliases
(controller-specific) are not read.

## What this guard does NOT prove

It does not prove a wildcard is unintended; a deliberate multi-tenant platform may need one, which
the pragma covers.

# Citations

[1] agentsec checklist item `6c-k8s-ingress-wildcard-host` (§6c)
[2] gatekeeper-library `general/block-wildcard-ingress` ConstraintTemplate (`K8sBlockWildcardIngress`)
