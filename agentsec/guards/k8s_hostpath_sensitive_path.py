"""Guard: a Kubernetes hostPath volume points at a sensitive node directory (§6c).

A `hostPath` volume of `/`, `/etc`, `/proc`, `/sys`, `/root`, `/var/lib/kubelet` or `/var/run` hands
the container a view of the node itself: node config and credentials, kernel interfaces, the
kubelet's pod secrets and tokens, or the runtime sockets. This fires regardless of `readOnly`:
read-only access to `/etc` or `/var/lib/kubelet` already discloses node credentials, which is the
gap `k8s-hostpath-writable-mount` (writable mounts of ANY hostPath) leaves. Mined from Kyverno's
`limit-hostpath-vols` and the Pod Security Standards Baseline `disallow-host-path`.

Scoping, so one volume yields one finding per concern:

* Exact path match only (a trailing slash is ignored). `/etc/ssl/certs`, `/var/log`,
  `/sys/fs/cgroup` and `/var/lib/kubelet/pods` are common read-only node-agent mounts and stay
  silent, as does every application path such as `/data`.
* The docker/containerd/CRI-O sockets are `k8s-docker-sock-mount`'s concern, and a writable mount
  is `k8s-hostpath-writable-mount`'s concern; this guard reports only the sensitive-path concern, so
  the same volume can legitimately carry one finding from each guard but never two for the same
  reason. A bare `/var/run` is not a socket, so it is reported here.

Fires HIGH once per sensitive path per Pod-shaped K8s workload document.

    volumes:
    - name: host
      hostPath:
        path: /etc  # security: allow-k8s-hostpath-sensitive-path
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_manifest_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments
from .compose_writable_host_root_mount import normalize_host_path

# path -> (rule slug, what the container gains)
_SENSITIVE: dict[str, tuple[str, str]] = {
    "/": ("root-filesystem", "the node's entire root filesystem"),
    "/etc": ("etc", "node configuration, credentials and cron/sudo/ssh settings"),
    "/proc": ("proc", "kernel interfaces such as core_pattern and every host process"),
    "/sys": ("sys", "kernel and device interfaces"),
    "/root": ("root-home", "the node root user's home, including SSH keys"),
    "/var/lib/kubelet": ("kubelet", "the kubelet's pod secrets, service-account tokens and certs"),
    "/var/run": ("var-run", "the node's runtime sockets and PID/state directory"),
}

_HOSTPATH_KEY = re.compile(r"^(?P<indent>\s*)(?:-\s*)?hostPath:\s*(?P<inline>.*)$", re.IGNORECASE)
_PATH_VALUE = re.compile(r"""^\s*path:\s*['"]?(?P<path>[^'"#\s]+)['"]?\s*$""", re.IGNORECASE)
_FLOW_PATH = re.compile(r"""\bpath:\s*['"]?(?P<path>[^'",}\s]+)['"]?""", re.IGNORECASE)
_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-hostpath-sensitive-path")


def _hostpath_paths(lines: list[str]) -> list[str]:
    """The `path:` value of every `hostPath:` volume (block form, or inline `{path: ...}`)."""
    paths: list[str] = []
    n = len(lines)
    for i, line in enumerate(lines):
        m = _HOSTPATH_KEY.match(line)
        if not m:
            continue
        inline = m.group("inline").strip()
        if inline:
            fm = _FLOW_PATH.search(inline)
            if fm:
                paths.append(fm.group("path"))
            continue
        base = len(m.group("indent"))
        j = i + 1
        while j < n:
            nxt = lines[j]
            if nxt.strip():
                indent = len(nxt) - len(nxt.lstrip())
                if indent <= base:
                    break
                pm = _PATH_VALUE.match(nxt)
                if pm:
                    paths.append(pm.group("path"))
                    break
            j += 1
    return paths


class K8sHostpathSensitivePathGuard(Guard):
    id = "k8s-hostpath-sensitive-path"
    title = "Kubernetes hostPath volume targets a sensitive node directory"
    area = "Kubernetes"
    attack_stage = "blast_radius"

    # k8s-hostpath-sensitive-path.yaml: a hostPath of /etc mounted readOnly (so the writable-mount
    # guard stays out of it) -> etc. A /var/log hostPath is the silent control.
    canary_plant = CanaryPlant(
        files={
            "k8s-hostpath-sensitive-path.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: canary-hostpath-sensitive\n"
                "spec:\n"
                "  containers:\n"
                "  - name: app\n"
                "    image: canary-app:1.0\n"
                "    volumeMounts:\n"
                "    - name: host-etc\n"
                "      mountPath: /host-etc\n"
                "      readOnly: true\n"
                "    - name: logs\n"
                "      mountPath: /logs\n"
                "      readOnly: true\n"
                "  volumes:\n"
                "  - name: host-etc\n"
                "    hostPath:\n"
                "      path: /etc\n"
                "  - name: logs\n"
                "    hostPath:\n"
                "      path: /var/log\n"
            ),
        },
        expects=frozenset({"k8s-hostpath-sensitive-path/etc"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_manifest_documents(read(f)):
                hits = {
                    normalize_host_path(p)
                    for p in _hostpath_paths(strip_hash_comments(doc).splitlines())
                }
                hits = {p for p in hits if p in _SENSITIVE}
                if not hits:
                    continue
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                for path in sorted(hits):
                    slug, grants = _SENSITIVE[path]
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="high",
                            title="hostPath volume targets a sensitive node directory",
                            location=f"{rel(root, f)}",
                            message=(
                                f"A `hostPath` volume mounts `{path}` from the node, giving the "
                                f"container {grants}. Read-only access is enough to disclose node "
                                "credentials, so `readOnly: true` does not make this safe."
                            ),
                            remediation=(
                                "Mount only the narrow subpath the workload needs (for example "
                                "`/etc/ssl/certs`), or replace the hostPath with a ConfigMap, "
                                "Secret, emptyDir or PersistentVolumeClaim. Suppress a reviewed "
                                "node-agent case with `# security: allow-k8s-hostpath-sensitive-path`."
                            ),
                            rule=f"k8s-hostpath-sensitive-path/{slug}",
                            standards=["OWASP:A05", "CIS:Kubernetes"],
                        )
                    )
        return out
