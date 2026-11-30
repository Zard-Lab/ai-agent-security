---
type: Guard
title: "k8s-image-mutable-tag"
description: "Kubernetes container image has no tag or uses :latest."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "k8s-image-mutable-tag"
checklist_section: ["6c"]
standards: ["OWASP:A06", "CWE-1104", "CIS:Kubernetes"]
---

# Kubernetes container image has no tag or uses :latest

_Author — 2026-11-21_

---

## The threat

An image reference with no tag resolves to `:latest`, and `:latest` is a moving pointer. The same manifest can pull different code on each node or restart, a compromised or careless upstream push changes what runs with no change in the repo, and a rollback cannot reproduce the old bits. Standards: `OWASP:A06`, `CWE-1104`, `CIS:Kubernetes`.

## Why this guard fits the stack

Mined from Kyverno's `disallow-latest-tag` ("An image tag is required"). The sibling guards `docker-latest-base-tag` (Dockerfile `FROM`) and `compose-image-digest-missing` (compose `image:`) cover the other two surfaces; no guard read `image:` in Kubernetes manifests.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Scans `.yaml`/`.yml` files, matching Pod-shaped documents via `k8s_manifest_documents()`.
3. Reads every `image:` scalar (own line or list first key), strips quotes and comments. Skips templated refs (`{{`, `${`, `{%`) and digest refs (`@`). The tag is read only from the final path segment, so a registry `host:port/` colon is never taken for a tag. No tag means rule `no-tag`; a `latest` tag (any case) means `latest-tag`.
4. Inline opt-out: `# security: allow-k8s-image-mutable-tag` as a YAML comment anywhere in the document.
5. One finding per rule per document (the message lists the first images). Severity `medium`. Rules `k8s-image-mutable-tag/no-tag` and `k8s-image-mutable-tag/latest-tag`. Standards `["OWASP:A06", "CWE-1104", "CIS:Kubernetes"]`.

## When NOT to flag

A version tag (`nginx:1.25.3`), a digest (`nginx@sha256:...`, with or without a tag), a registry-with-port reference that is tagged (`registry:5000/app:1.2`), and templated values (`{{ .Values.image }}`, `${IMAGE}`) stay silent. Other moving tags such as `stable` or `edge` are not flagged; only the absent tag and `latest` are.

## Tests

| Test | What it checks |
|---|---|
| `test_k8s_image_no_tag_fires` | an untagged image fires `no-tag` |
| `test_k8s_image_latest_fires_including_case_and_quotes` | `:latest` in any case or quoting fires `latest-tag` |
| `test_k8s_image_registry_port_without_tag_fires` | `registry:5000/app` is untagged, not tagged `5000` |
| `test_k8s_image_pinned_forms_stay_silent` | version tags, digests, port refs and templates stay silent |
| `test_k8s_image_both_rules_one_finding_each_per_document` | one finding per rule per document |
| `test_k8s_image_ignores_non_pod_documents` | compose and ConfigMap `image:` keys are ignored |
| `test_k8s_image_pragma_opt_out` | the inline pragma suppresses |
| `test_k8s_image_not_applicable_without_k8s_feature` | `applies()` gates correctly |

## Known bypasses

An image set by templating or by a Kustomize `images:` transformer is not in the scanned file. A bare untagged name is skipped only when a skaffold `build.artifacts[].image` or a kustomize `images[]` entry names it and pins it with `newTag` (not `latest`) or `digest`; a `newName`-only entry pins nothing, so that name still fires; other bare names still fire, and an empty `images:` suppresses nothing. A mutable but non-`latest` tag (`stable`, `main`) is accepted. An `image:` inside a CRD with a Pod-shaped `kind` the recognizer does not know is not seen.

# Examples

```yaml
# Fires: k8s-image-mutable-tag/no-tag
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: registry.example/app
```

# Citations

[1] agentsec checklist item `6c-k8s-image-mutable-tag` (§6c)
[2] Kyverno `disallow-latest-tag` (kyverno/policies, best-practices)
[3] CIS:Kubernetes
