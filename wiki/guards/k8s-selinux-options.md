---
type: Guard
title: "k8s-selinux-options"
description: "Kubernetes workload sets a non-baseline SELinux type, user or role."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "k8s-selinux-options"
checklist_section: ["6c"]
standards: ["OWASP:A05", "CIS:Kubernetes"]
---

# Kubernetes workload sets a non-baseline SELinux type, user or role

_Author — 2026-11-21_

---

## The threat

On SELinux nodes the container's SELinux type is what confines it. The Pod Security Standards Baseline allows only `container_t`, `container_init_t`, `container_kvm_t` and `container_engine_t`; any other `seLinuxOptions.type` (the unconfined `spc_t`, for example) removes that confinement, and setting a `user` or `role` selects a different SELinux identity. Standards: `OWASP:A05`, `CIS:Kubernetes`.

## Why this guard fits the stack

Mined from Kyverno's `disallow-selinux`. Existing K8s guards cover seccomp/AppArmor (`k8s-seccomp-apparmor-unconfined`) but nothing read `seLinuxOptions`. Low priority: only relevant on SELinux-enforcing nodes (RHEL/OpenShift/Bottlerocket families).

## Detection design

1. `applies()` gates on `"k8s" in profile.features`.
2. Scans `.yaml`/`.yml` files, matching Pod-shaped documents via `k8s_manifest_documents()`.
3. Reads the `type`/`user`/`role`/`level` fields nested under each `seLinuxOptions:` key (block form or inline flow mapping). `type` outside the four allowed values fires `type-not-allowed`; any `user` or `role` fires `user-or-role-set`. `level` (MCS categories) is never flagged; templated values are skipped.
4. Inline opt-out: `# security: allow-k8s-selinux-options` as a YAML comment anywhere in the document.
5. Severity `medium`. Rules `k8s-selinux-options/type-not-allowed` and `k8s-selinux-options/user-or-role-set`. Standards `["OWASP:A05", "CIS:Kubernetes"]`.

## When NOT to flag

A baseline `type`, a `level` such as `s0:c123,c456`, templated values, and a `type:` key that belongs to another block (for example `seccompProfile.type`) stay silent. A node-agent that genuinely needs `spc_t` is the intended use of the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_selinux_type_not_allowed_fires` | `spc_t` fires `type-not-allowed` at medium |
| `test_selinux_user_and_role_fire` | `user` and `role` each fire `user-or-role-set` |
| `test_selinux_flow_and_quoted_forms_fire` | inline flow mapping and quoted values fire |
| `test_selinux_allowed_types_and_level_stay_silent` | the four baseline types and `level` stay silent |
| `test_selinux_templated_value_stays_silent` | a templated value stays silent |
| `test_selinux_type_key_outside_selinux_options_stays_silent` | `seccompProfile.type` is not an SELinux type |
| `test_selinux_pragma_opt_out` | the inline pragma suppresses |
| `test_selinux_not_applicable_without_k8s_feature` | `applies()` gates correctly |

## Known bypasses

A value built by templating is invisible. The guard cannot tell whether the target node runs SELinux at all, so on non-SELinux clusters a finding is advisory. Custom container types shipped by a distribution (for example `container_logwriter_t`) are flagged because they are outside the Baseline list.

# Examples

```yaml
# Fires: k8s-selinux-options/type-not-allowed
apiVersion: v1
kind: Pod
metadata:
  name: agent
spec:
  securityContext:
    seLinuxOptions:
      type: spc_t
  containers:
  - name: app
    image: agent:1.0
```

# Citations

[1] agentsec checklist item `6c-k8s-selinux-options` (§6c)
[2] Kyverno `disallow-selinux` (kyverno/policies, pod-security baseline)
[3] CIS:Kubernetes
