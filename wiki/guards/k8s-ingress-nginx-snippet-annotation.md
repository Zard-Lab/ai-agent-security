---
type: Guard
title: "k8s-ingress-nginx-snippet-annotation"
description: "NGINX Ingress carries a snippet annotation that injects raw nginx configuration."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "k8s-ingress-nginx-snippet-annotation"
checklist_section: ["6c"]
standards: ["CIS:Kubernetes", "CWE-94", "OWASP:A03"]
---

# NGINX Ingress uses a snippet annotation (raw nginx config injection)

---

## The threat

The NGINX ingress controllers accept annotations such as `configuration-snippet`, `server-snippet`, `stream-snippet`, `auth-snippet` and `location-snippet(s)` whose value is pasted verbatim into the generated nginx.conf. Anyone who can create or edit an Ingress can then inject arbitrary nginx directives, read the controller's service-account token and from there every Secret the controller can see (CVE-2021-25742). CWE-94, OWASP:A03.

Mined from checkov's `NginxIngressCVE202125742` checks (CKV_K8S_152, 153 and 154), merged into one rule.

```yaml
kind: Ingress
metadata:
  annotations:
    nginx.ingress.kubernetes.io/configuration-snippet: |
      more_set_headers "X-Frame-Options: DENY";
```

## Detection design

1. `applies()` is universal: the shared k8s stack detector does not recognise an Ingress-only repo, so the guard decides per document.
2. Own minimal text-level Ingress recogniser: a `---`-separated document with `apiVersion:` and `kind: Ingress` (it does not touch `agentsec/k8s.py`).
3. Indent-tracked read of `metadata.annotations`; a key under `nginx.ingress.kubernetes.io/` or `nginx.org/` containing `snippet` fires. Quoted keys and block-scalar values are handled.
4. Severity `high`; `critical` when the value contains `lua_`, an `alias` directive or `kubernetes.io`.
5. Pragma `# security: allow-k8s-ingress-nginx-snippet-annotation` in the document.
6. Rule `k8s-ingress-nginx-snippet-annotation/snippet-annotation`.

## When NOT to flag

- `snippet` in `labels:`, in an annotation without an NGINX prefix, or in a comment.
- Other NGINX annotations (`proxy-body-size`, `ssl-redirect`).
- Non-Ingress kinds.

## Tests

| Test | What it checks |
|---|---|
| `test_snippet_annotation_fires_high` | Positive over all snippet keys (**verified_by**). |
| `test_block_scalar_and_quoted_key_fire` | Block scalars, quoted keys, line number. |
| `test_dangerous_value_is_critical` | `lua_`, `alias`, `kubernetes.io` raise severity. |
| `test_snippet_word_in_labels_silent` / `test_non_nginx_snippet_annotation_silent` | FP-bait. |
| `test_commented_snippet_silent` / `test_non_ingress_kind_silent` / `test_pragma_silences` | Comments, kinds, pragma. |

## Known bypasses

- Snippets set through the controller's own ConfigMap are not read.
- Helm templates that build the annotation key at render time are not resolved.

## What this guard does NOT prove

A silent guard does not confirm the deployed manifest matches this source or that a templating
layer does not introduce the pattern at deploy time. This is a presence-based, source-only check.

# Citations

[1] agentsec checklist item `6c-k8s-ingress-nginx-snippet-annotation` (§6c)
[2] CIS:Kubernetes
[3] CWE-94
[4] OWASP:A03
