---
type: Guard
title: "k8s-networkpolicy-gap"
description: "Kubernetes workload is selected by none of its namespace's NetworkPolicies."
timestamp: "2026-12-23T00:00:00Z"
guard_id: "k8s-networkpolicy-gap"
checklist_section: ["6c"]
standards: ["OWASP:A01", "CIS:Kubernetes"]
---

# Kubernetes workload is selected by none of its namespace's NetworkPolicies

Kubernetes allows all traffic to and from a pod until some NetworkPolicy selects it. A repo that
ships NetworkPolicies has decided its namespaces should be locked down, so a workload none of them
selects is the one pod in that namespace that every other pod can reach on every port, and that can
reach every other pod itself.

## The threat

Network policy is additive and opt-in per pod: a policy restricts only the pods its `podSelector`
matches. When a team writes a policy per service (`app: web`, `app: api`) and later adds a worker,
a debug pod or a cron job with a new label, that workload runs with no restriction at all. A
compromised pod anywhere in the namespace can reach it directly, and the unrestricted workload can
itself reach the database or the cloud metadata endpoint the other services were fenced away from.
Nothing in `kubectl apply` warns about it, because a pod no policy selects is valid and simply
unrestricted.

## Why this guard fits the stack

The `k8s` feature already turns on for a repo that commits its workload manifests. The agent and
RAG backends this project targets often run a worker or an ingestion job next to the API: exactly
the late-added workload a per-service policy set misses.

## Detection design

Mined from kube-score's `podHasNetworkPolicy` (zegl/kube-score,
`score/networkpolicy/networkpolicy.go`), narrowed to the gap. kube-score scores every pod with no
policy, which on a repo that ships no policies is every pod, and policies are often managed
elsewhere (Helm values, a platform repo, a service mesh). This guard fires only in a namespace the
repo already writes policies for.

1. **`applies()` gate:** `"k8s" in profile.features`.
2. **Inputs:** every `.yaml`/`.yml` file. `networking.k8s.io/v1` `NetworkPolicy` documents give,
   per namespace, the list of pod selectors. Pod-shaped workloads (Pod, Deployment, StatefulSet,
   DaemonSet, Job, CronJob, ReplicaSet, via `k8s_manifest_documents`) give their namespace and pod
   labels (`metadata.labels` for a Pod, `spec.jobTemplate.spec.template.metadata.labels` for a
   CronJob, `spec.template.metadata.labels` otherwise).
3. **Selectors:** `podSelector: {}` or an empty `podSelector:` selects every pod in the namespace.
   The flow form `podSelector: {matchLabels: {app: web}}` is read as its labels, like the block
   form. A leading byte-order mark does not hide the file's first document. The finding names the
   workload's file, not a line.
   `matchLabels` selects a pod whose labels include every pair. A selector this reader cannot
   evaluate (`matchExpressions`, a templated `{{ ... }}` value) is treated as selecting everything,
   so an unreadable policy can only hide a finding, never cause one.
4. **Namespaces:** matched by `metadata.namespace`. Documents with none share one bucket (the
   `kubectl apply -n` / kustomize `namespace:` case).
5. **Fires** MEDIUM once per workload document whose namespace has at least one policy and whose
   pod labels no policy selects. A workload with templated or no pod labels is skipped.
6. **Reader:** no PyYAML (agentsec is dependency-free). A small indentation reader resolves each
   key only as a DIRECT child of the previous one, so `spec.podSelector` never matches the
   `podSelector` of an `ingress[].from[]` peer. Block and flow (`{app: web}`) mappings are read.
7. **Pragma:** `# security: allow-k8s-networkpolicy-gap` anywhere in the workload document,
   including the comment line right after a `---` separator (the shared separator regex in
   `agentsec/k8s.py` used `\s*`, which crossed the newline and swallowed that line as part of the
   separator; it now stops at the line end, for every k8s guard).
8. **Severity/standards:** `medium`, `["OWASP:A01", "CIS:Kubernetes"]`. Rule id
   `k8s-networkpolicy-gap/workload-not-selected`. `attack_stage = "blast_radius"`.

## When NOT to flag

- **No NetworkPolicy in the repo, or none in the workload's namespace.** Policy is not managed here.
- **A namespace-wide policy** (`podSelector: {}`), which covers every pod.
- **A selector that cannot be read** (`matchExpressions`, templated values).
- **Workload labels that cannot be read in full**: a templated value, or any line in the label
  block that is not a `key: value` pair (`{{- include "chart.labels" . | nindent 8 }}`, a `<<:`
  merge key). Either may supply the label a policy selects, so the workload is skipped.

## Tests

| Test | What it checks |
|---|---|
| `test_workload_no_policy_selects_fires` | a Deployment `app: worker` beside a policy for `app: web` fires medium, naming the workload and its labels |
| `test_policy_and_workload_in_one_multi_document_file` | policy and workload in one `---` file |
| `test_other_controllers_fire` / `test_bare_pod_and_cronjob_labels_are_read` | StatefulSet, DaemonSet, Job, a bare Pod and a CronJob's job template |
| `test_a_superset_of_the_policy_labels_is_selected` | FP-bait: a pod with extra labels is still selected |
| `test_selectors_that_cover_everything_are_silent` | FP-bait: `{}`, an empty selector, `matchExpressions`, a templated `matchLabels` |
| `test_a_second_policy_selecting_the_workload_silences_it` | FP-bait: one of several policies selects it |
| `test_no_policy_anywhere_is_silent` / `test_a_policy_in_another_namespace_does_not_count` | FP-bait: policy not managed in this repo or this namespace |
| `test_unnamespaced_documents_share_one_bucket` | documents with no namespace are compared together |
| `test_ingress_peer_selector_is_not_read_as_the_policy_selector` | an `ingress[].from[].podSelector` naming the worker does not count as selecting it |
| `test_templated_or_missing_workload_labels_are_skipped` | FP-bait: a Helm-templated label and a workload with no labels |
| `test_flow_style_labels_and_selector` | flow mappings on both sides |
| `test_pragma_silences_the_document` / `test_not_applicable_without_k8s` | the pragma, and the `applies()` gate |

## Known bypasses

- **Policies outside the repo.** A namespace whose only policies live in another repo or a Helm
  values file is not read; neither are Cilium, Calico or Istio policy kinds. A workload covered
  only by a `CiliumClusterwideNetworkPolicy` or a Calico `GlobalNetworkPolicy` default-deny still
  fires when a plain NetworkPolicy exists in its namespace.
- **Namespace from tooling.** Two folders applied to different namespaces by kustomize or `-n`,
  with no `metadata.namespace`, are compared as one bucket.
- **Labels set by an overlay.** A kustomize `commonLabels` or a patch that adds the label a policy
  selects is not applied before matching (a false positive; the pragma is the answer).

## What this guard does NOT prove

- That a policy which selects the workload restricts anything useful: an allow-all ingress rule
  selects the pod and silences this guard.
- That the cluster enforces NetworkPolicy at all: a CNI without policy support ignores every
  policy, selected or not.
- That ingress is restricted: a pod selected only by a `policyTypes: [Egress]` policy counts as
  selected, though its ingress stays open.

# Examples

```yaml
# Fires: k8s-networkpolicy-gap/workload-not-selected (worker is not app=web)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web-only, namespace: shop}
spec:
  podSelector:
    matchLabels: {app: web}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: worker, namespace: shop}
spec:
  template:
    metadata:
      labels: {app: worker}
```

```yaml
# Silent: a namespace default deny selects every pod
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: shop}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
```

# Citations

- kube-score, `podHasNetworkPolicy`: https://github.com/zegl/kube-score
- Kubernetes, Network Policies: https://kubernetes.io/docs/concepts/services-networking/network-policies/
- CIS Kubernetes Benchmark, "Ensure that all Namespaces have NetworkPolicies defined"
