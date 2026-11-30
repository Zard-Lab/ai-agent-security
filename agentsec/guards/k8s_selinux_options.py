"""Guard: a Kubernetes workload sets risky `seLinuxOptions` (§6c).

On SELinux nodes the container's SELinux type is what confines it. The Pod Security Standards
Baseline allows only the container types `container_t`, `container_init_t`, `container_kvm_t` and
`container_engine_t`; any other `seLinuxOptions.type` (for example the unconfined `spc_t`) removes
that confinement. Setting a `user` or `role` is forbidden outright because it selects a different
SELinux identity. `level` (MCS categories such as `s0:c123,c456`) is normal and never fires. Mined
from Kyverno's `disallow-selinux`.

Fires MEDIUM once per Pod-shaped K8s workload document per rule: `type-not-allowed` and
`user-or-role-set`. Templated values (`{{ ... }}`, `${...}`) stay silent.

    securityContext:
      seLinuxOptions:
        type: spc_t  # security: allow-k8s-selinux-options
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_manifest_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_ALLOWED_TYPES = frozenset({"container_t", "container_init_t", "container_kvm_t", "container_engine_t"})

_SELINUX_KEY = re.compile(r"^(?P<indent>\s*)(?:-\s*)?seLinuxOptions:\s*(?P<inline>.*)$", re.IGNORECASE)
_FIELD = re.compile(r"""^\s*(?P<key>type|user|role|level):\s*['"]?(?P<val>[^'"#\s]*)['"]?\s*$""", re.IGNORECASE)
_FLOW_FIELD = re.compile(r"""\b(?P<key>type|user|role|level):\s*['"]?(?P<val>[^'",}\s]*)['"]?""", re.IGNORECASE)
_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-selinux-options")


def _selinux_fields(lines: list[str]) -> list[tuple[str, str]]:
    """`(key, value)` for every `type`/`user`/`role`/`level` under a `seLinuxOptions:` key."""
    fields: list[tuple[str, str]] = []
    n = len(lines)
    for i, line in enumerate(lines):
        m = _SELINUX_KEY.match(line)
        if not m:
            continue
        inline = m.group("inline").strip()
        if inline:
            fields.extend((fm.group("key").lower(), fm.group("val")) for fm in _FLOW_FIELD.finditer(inline))
            continue
        base = len(m.group("indent"))
        j = i + 1
        while j < n:
            nxt = lines[j]
            if nxt.strip():
                if len(nxt) - len(nxt.lstrip()) <= base:
                    break
                fm = _FIELD.match(nxt)
                if fm:
                    fields.append((fm.group("key").lower(), fm.group("val")))
            j += 1
    return fields


def _templated(value: str) -> bool:
    return "{{" in value or "$" in value or "{%" in value


class K8sSelinuxOptionsGuard(Guard):
    id = "k8s-selinux-options"
    title = "Kubernetes workload sets a non-baseline SELinux type, user or role"
    area = "Kubernetes"

    # k8s-selinux-options.yaml: seLinuxOptions.type: spc_t -> type-not-allowed, and user: system_u
    # -> user-or-role-set. A `level:` entry is planted alongside as the silent control.
    canary_plant = CanaryPlant(
        files={
            "k8s-selinux-options.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: canary-selinux\n"
                "spec:\n"
                "  securityContext:\n"
                "    seLinuxOptions:\n"
                "      type: spc_t\n"
                "      user: system_u\n"
                "      level: s0:c123,c456\n"
                "  containers:\n"
                "  - name: app\n"
                "    image: canary-app:1.0\n"
            ),
        },
        expects=frozenset({
            "k8s-selinux-options/type-not-allowed",
            "k8s-selinux-options/user-or-role-set",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_manifest_documents(read(f)):
                fields = [
                    (k, v) for k, v in _selinux_fields(strip_hash_comments(doc).splitlines())
                    if v and not _templated(v)
                ]
                bad_types = sorted({v for k, v in fields if k == "type" and v not in _ALLOWED_TYPES})
                user_role = sorted({k for k, _ in fields if k in ("user", "role")})
                if not (bad_types or user_role):
                    continue
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                if bad_types:
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="medium",
                            title="seLinuxOptions.type is outside the baseline container types",
                            location=f"{rel(root, f)}",
                            message=(
                                f"`seLinuxOptions.type` is set to {', '.join(f'`{t}`' for t in bad_types)}. "
                                "Only `container_t`, `container_init_t`, `container_kvm_t` and "
                                "`container_engine_t` keep the container confined; other types "
                                "(such as `spc_t`) remove SELinux confinement."
                            ),
                            remediation=(
                                "Remove `seLinuxOptions.type` or use one of the baseline container "
                                "types. Suppress a reviewed case with "
                                "`# security: allow-k8s-selinux-options`."
                            ),
                            rule="k8s-selinux-options/type-not-allowed",
                            standards=["OWASP:A05", "CIS:Kubernetes"],
                        )
                    )
                if user_role:
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="medium",
                            title="seLinuxOptions sets a user or role",
                            location=f"{rel(root, f)}",
                            message=(
                                f"`seLinuxOptions` sets `{'`/`'.join(user_role)}`. Choosing the "
                                "SELinux user or role selects a different SELinux identity than "
                                "the one the runtime assigns, which the Pod Security Standards "
                                "Baseline forbids."
                            ),
                            remediation=(
                                "Remove `seLinuxOptions.user`/`role`; use `level` (MCS categories) "
                                "if separation between pods is the goal. Suppress a reviewed case "
                                "with `# security: allow-k8s-selinux-options`."
                            ),
                            rule="k8s-selinux-options/user-or-role-set",
                            standards=["OWASP:A05", "CIS:Kubernetes"],
                        )
                    )
        return out
