---
type: Guard
title: "k8s-hostport"
description: "Kubernetes container binds a hostPort."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "k8s-hostport"
checklist_section: ["6c"]
standards: ["OWASP:A05", "CIS:Kubernetes"]
---

# Kubernetes container binds a hostPort

_Author — 2026-11-21_

---

## The threat

A non-zero `hostPort` publishes a container's port directly on the node's own IP, outside the Service/Ingress path. That traffic bypasses NetworkPolicy enforcement in most CNIs, is reachable on every interface of the node, and pins the pod to nodes where the port is free. Standards: `OWASP:A05`, `CIS:Kubernetes`.

## Why this guard fits the stack

Mined from Kyverno's `disallow-host-ports` (a Pod Security Standards Baseline control: the field must be unset or `0`). agentsec's K8s guards already cover host namespaces (`k8s-host-namespace-sharing`) and privileged mode, but nothing read `hostPort`.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Scans `.yaml`/`.yml` files, matching Pod-shaped documents via `k8s_manifest_documents()`; a docker-compose `ports:` list is never a Pod-shaped document so it is never read.
3. Within a matched document (hash comments stripped), finds `hostPort:` values as a plain line, a list first key, or inside a flow mapping, and fires when any is a non-zero integer. `hostPort: 0` and templated values never match.
4. Inline opt-out: `# security: allow-k8s-hostport` as a YAML comment anywhere in the document.
5. Severity `medium`. Rule `k8s-hostport/host-port-set`. Standards `["OWASP:A05", "CIS:Kubernetes"]`.

## When NOT to flag

`hostPort: 0` (the unset default), a templated value such as `{{ .Values.port }}`, a plain `containerPort`, and docker-compose `ports:` mappings stay silent. A node-level agent (a CNI or ingress DaemonSet) that genuinely needs the node port is the intended use of the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_k8s_hostport_fires` | a non-zero hostPort fires medium |
| `test_k8s_hostport_fires_on_first_key_flow_and_quoted_forms` | list-first-key, flow mapping and quoted spellings fire |
| `test_k8s_hostport_zero_and_unset_stay_silent` | `hostPort: 0` and a missing hostPort stay silent |
| `test_k8s_hostport_templated_value_stays_silent` | a Helm template value stays silent |
| `test_k8s_hostport_ignores_compose_ports` | compose `ports:` is not a K8s document |
| `test_k8s_hostport_pragma_opt_out` | the inline pragma suppresses |
| `test_k8s_hostport_pragma_quoted_in_scalar_does_not_opt_out` | a pragma phrase inside a quoted scalar does not suppress |
| `test_k8s_hostport_not_applicable_without_k8s_feature` | `applies()` gates correctly |

## Known bypasses

A port value built by templating (`{{ }}`, `${ }`) is invisible. A `hostPort` set through a Helm `values.yaml` rather than the rendered manifest is not seen. A `hostNetwork: true` pod exposes ports without any `hostPort` field; that is `k8s-host-namespace-sharing`'s concern.

# Examples

```yaml
# Fires: k8s-hostport/host-port-set
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  containers:
  - name: app
    image: nginx:1.25
    ports:
    - containerPort: 80
      hostPort: 8080
```

# Citations

[1] agentsec checklist item `6c-k8s-hostport` (§6c)
[2] Kyverno `disallow-host-ports` (kyverno/policies, pod-security baseline)
[3] CIS:Kubernetes
