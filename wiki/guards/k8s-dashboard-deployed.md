---
type: Guard
title: "k8s-dashboard-deployed"
description: "Kubernetes Dashboard deployed."
timestamp: "2026-11-21T10:00:00+08:00"
guard_id: "k8s-dashboard-deployed"
checklist_section: ["6c"]
standards: ["CIS:Kubernetes", "CWE-306", "OWASP:A05"]
---

# Kubernetes Dashboard deployed

## The threat

The Kubernetes Dashboard is a web UI that acts on the cluster with the permissions of the
service account or token behind it. Deployed with a broad service account, or exposed without
authentication in front, it gives an attacker cluster control; an exposed dashboard was the
entry point in a well-known 2018 cryptojacking incident.

```yaml
containers:
- name: kubernetes-dashboard
  image: kubernetesui/dashboard:v2.7.0
```

Mined from KICS's `dashboard_is_enabled` query [4] (Checkov's CKV_K8S_33 is the same check).
This is a LOW-confidence review signal: the upstream manifest is often deployed on purpose with
an authenticating proxy in front, and a static scan cannot see that.

## Detection design

1. `applies()` gate: `"k8s" in profile.features`.
2. For each Pod-shaped workload document (`k8s_manifest_documents`) with comments stripped,
   fires when a container `image:` contains `kubernetes-dashboard` or comes from
   `kubernetesui/` (the `metrics-scraper` image is excluded), or when an `app`, `k8s-app` or
   `app.kubernetes.io/name` label equals `kubernetes-dashboard`.
3. One LOW finding per document. Non-product paths (tests, fixtures, vendor) are skipped.
4. Inline opt-out: `# security: allow-k8s-dashboard-deployed`. Rule id:
   `k8s-dashboard-deployed/dashboard-image-or-label`.

## When NOT to flag

- A mention only in a comment.
- The dashboard's metrics-scraper image.
- Non-workload documents (Service, ServiceAccount, Ingress).
- A reviewed deployment carrying the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_k8s_dashboard_flags_kubernetesui_image` | Positive: `kubernetesui/dashboard` (**verified_by**). |
| `test_k8s_dashboard_flags_legacy_registry_and_quoted_image` | Bypass: mirrored registry path, quoted value. |
| `test_k8s_dashboard_flags_label_only` | The label form. |
| `test_k8s_dashboard_silent_on_metrics_scraper_and_ordinary_image` | FP-bait. |
| `test_k8s_dashboard_silent_on_comment_mention` | Comment-only mention. |
| `test_k8s_dashboard_pragma_silences` | Suppress pragma. |
| `test_k8s_dashboard_not_applicable_without_k8s_feature` | `applies()` gate. |

## Known bypasses

- A dashboard installed by Helm values or a remote manifest URL is not visible.
- A renamed or privately mirrored image with no dashboard label is not detected.

## What this guard does NOT prove

It does not show the dashboard is reachable or over-privileged; it only asks that someone
confirm it is meant to be there.

# Examples

```yaml
# Flags
image: kubernetesui/dashboard:v2.7.0

# Silent
image: nginx:1.27
```

# Citations

[1] agentsec checklist item `6c-k8s-dashboard-deployed` (§6c)
[2] CWE-306
[3] OWASP:A05
[4] KICS, `assets/queries/k8s/dashboard_is_enabled`, https://github.com/Checkmarx/kics
