---
type: Guard
title: "k8s-hostpath-sensitive-path"
description: "Kubernetes hostPath volume targets a sensitive node directory."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "k8s-hostpath-sensitive-path"
checklist_section: ["6c"]
standards: ["OWASP:A05", "CIS:Kubernetes"]
---

# Kubernetes hostPath volume targets a sensitive node directory

_Author — 2026-11-21_

---

## The threat

A `hostPath` volume of `/`, `/etc`, `/proc`, `/sys`, `/root`, `/var/lib/kubelet` or `/var/run` hands the container a view of the node itself: node configuration and credentials, kernel interfaces, the kubelet's pod secrets and service-account tokens, or the runtime state directory. Read-only access is already enough to disclose credentials. Standards: `OWASP:A05`, `CIS:Kubernetes`.

## Why this guard fits the stack

Mined from Kyverno's `limit-hostpath-vols` and the Pod Security Standards Baseline `disallow-host-path`. `k8s-hostpath-writable-mount` only fires when a hostPath is mounted without `readOnly: true`; a read-only mount of `/etc` or `/var/lib/kubelet` produced no finding at all.

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Scans `.yaml`/`.yml` files, matching Pod-shaped documents via `k8s_manifest_documents()`.
3. Reads the `path:` value under each `hostPath:` key (block form, list-first-key form, or inline `{path: ...}`), normalizes a trailing slash with `normalize_host_path()` from the compose root-mount guard, and matches the EXACT path against the seven sensitive directories. A `path:` that is not under `hostPath` (an HTTP probe path) is never read.
4. Inline opt-out: `# security: allow-k8s-hostpath-sensitive-path` as a YAML comment anywhere in the document.
5. Severity `high`, one finding per sensitive path per document. Rules `k8s-hostpath-sensitive-path/<root-filesystem|etc|proc|sys|root-home|kubelet|var-run>`. Standards `["OWASP:A05", "CIS:Kubernetes"]`.

## When NOT to flag

Exact matches only. Subpaths such as `/etc/ssl/certs`, `/sys/fs/cgroup`, `/var/lib/kubelet/pods` and `/var/log` are the usual narrow read-only mounts of CA bundles, log shippers and CSI drivers and stay silent, as do application paths. The docker, containerd, CRI-O and cri-dockerd sockets are `k8s-docker-sock-mount`'s concern and a writable mount is `k8s-hostpath-writable-mount`'s, so one volume gets one finding per concern. Node-level monitoring agents (cAdvisor, node-exporter) legitimately mount `/`, `/sys` or `/proc` read-only; suppress those with `# security: allow-k8s-hostpath-sensitive-path`.

## Tests

| Test | What it checks |
|---|---|
| `test_sensitive_hostpath_fires_for_each_path` | each of the seven paths fires its own rule at high |
| `test_sensitive_hostpath_fires_regardless_of_readonly` | a readOnly mount of `/etc` still fires |
| `test_sensitive_hostpath_bypass_forms_fire` | trailing slash, quoting, flow mapping and list-first-key forms fire |
| `test_benign_hostpaths_stay_silent` | subpaths, app paths and runtime sockets stay silent |
| `test_sensitive_path_outside_hostpath_stays_silent` | a probe `path: /etc` is not a hostPath |
| `test_sensitive_hostpath_pragma_opt_out` | the inline pragma suppresses |
| `test_sensitive_hostpath_not_applicable_without_k8s_feature` | `applies()` gates correctly |

## Known bypasses

A subpath that is itself dangerous (`/etc/kubernetes`, `/var/lib/kubelet/pki`) is not matched because the guard is exact-path by design. A path built by templating is invisible. A symlinked directory elsewhere that points at a sensitive one is not followed.

# Examples

```yaml
# Fires: k8s-hostpath-sensitive-path/etc
apiVersion: v1
kind: Pod
metadata:
  name: agent
spec:
  containers:
  - name: app
    image: agent:1.0
    volumeMounts:
    - name: host-etc
      mountPath: /host-etc
      readOnly: true
  volumes:
  - name: host-etc
    hostPath:
      path: /etc
```

# Citations

[1] agentsec checklist item `6c-k8s-hostpath-sensitive-path` (§6c)
[2] Kyverno `limit-hostpath-vols` and `disallow-host-path` (kyverno/policies)
[3] CIS:Kubernetes
