---
type: Guard
title: "compose-dangerous-host-device"
description: "Docker-compose passes a dangerous host device (block device, /dev) into a container."
timestamp: "2026-11-21T12:00:00+08:00"
guard_id: "compose-dangerous-host-device"
checklist_section: ["6c"]
standards: ["CIS:Docker", "CWE-269", "OWASP:A05"]
---

# Docker-compose passes a dangerous host device into a container

---

## The threat

A service's `devices:` list maps a host device node into the container. Mapping a block
device (`/dev/sd*`, `/dev/nvme*`, `/dev/vd*`, `/dev/xvd*`, `/dev/mmcblk*`, `/dev/md*`,
`/dev/dm-*`, `/dev/mapper/*`, `/dev/disk/*`, `/dev/loop*`), the whole `/dev` directory,
`/dev/zfs`, `/dev/kmsg`, or `/dev/mem` / `/dev/kmem` gives the container raw read/write
access to host storage or kernel memory. The container can mount the disk and read or
rewrite any host file, bypassing filesystem permissions. `device_cgroup_rules:` is the same
grant made through the device cgroup: a `b` (block) rule, an `a` (all) rule, or the
all-character-devices rule `c *:*` with `r` or `w` permission. CWE-269, OWASP:A05.

```yaml
services:
  app:
    devices:
      - /dev/sda:/dev/xvda
    device_cgroup_rules:
      - 'b 8:* rwm'
```

## Why this guard fits the stack

`compose-sensitive-host-mount` inspects `volumes:` only, so a device passed through
`devices:` or opened through `device_cgroup_rules:` was invisible to every existing guard.
Mined from compose-lint's dangerous-devices rule, re-derived without a dependency.

## Detection design

1. `applies()` gate: `"docker" in profile.features`.
2. Scans every Docker Compose file (`compose.yaml` included) via `iter_compose_files`, skipping
   `is_dev_compose_file` files.
3. `iter_compose_services()` plus an indent-tracked read of the `devices:` and
   `device_cgroup_rules:` keys: block lists, inline flow lists, and the long form
   (`source:` / `permissions:`).
4. The host path is normalised first (`//dev/./sda` becomes `/dev/sda`) and matched against
   the dangerous set; partitions (`/dev/sda1`, `/dev/nvme0n1p2`) count.
5. A grant whose permissions contain neither `r` nor `w` (`m` only) is skipped. Cgroup rules
   fire for type `b` or `a` with read/write, and for `c *:*`.
6. Inline opt-out: `# security: allow-dangerous-host-device` anywhere in the file (file-scoped: it silences every service in that file).
7. Severity `high`, rule `compose-dangerous-host-device/dangerous-device`.
   Standards: `["OWASP:A05", "CWE-269", "CIS:Docker"]`.

## When NOT to flag

- Ordinary hardware passthrough: `/dev/dri` (GPU), `/dev/snd`, `/dev/net/tun`, `/dev/fuse`,
  `/dev/null`, `/dev/ttyUSB0`, CDI names such as `nvidia.com/gpu=all`.
- Specific character-device cgroup rules (`c 189:* rwm`).
- A mknod-only grant (`:m`).
- An audited case, suppressed with the pragma.

## Tests

| Test | What it checks |
|---|---|
| `test_dangerous_device_fires` | Positive over every dangerous family, partitions and a `//dev/./sda` bypass (**verified_by**). |
| `test_long_form_source_fires` / `test_flow_list_fires` | Long-form and inline-list entry shapes. |
| `test_cgroup_rule_fires` | `b`, `a *:*` and `c *:*` rules. |
| `test_ordinary_device_silent` | FP-bait: GPU, sound, tun, null, fuse, tty, lookalike names. |
| `test_no_read_write_permission_silent` | Permissions without r/w are silent. |
| `test_pragma_silences` / `test_applies_gate` | Pragma and gate. |

## Known bypasses

- Variable-interpolated host paths (`${DISK}:/dev/xvda`) are not resolved.
- Devices granted at runtime with `docker run --device` are not covered here.

## What this guard does NOT prove

A silent guard does not confirm the deployed compose file matches this source, or that an
override file does not add a device at deploy time.

# Citations

[1] agentsec checklist item `6c-compose-dangerous-host-device` (§6c)
[2] CIS:Docker
[3] CWE-269
[4] OWASP:A05
