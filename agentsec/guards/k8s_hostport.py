"""Guard: a Kubernetes workload binds a container port to the node with `hostPort` (§6c).

A non-zero `hostPort` publishes the container's port directly on the node's own IP, outside the
Service/Ingress path. Traffic to it bypasses NetworkPolicy enforcement in most CNIs, ties the pod to
a node (only one such pod can schedule per node and port), and exposes the port on every interface of
the node. Mined from Kyverno's `disallow-host-ports` (a Pod Security Standards Baseline control).

Fires MEDIUM once per Pod-shaped K8s workload document containing a `hostPort:` value other than 0.
`hostPort: 0` (the unset default) and templated values (`{{ .Values.port }}`) stay silent. Compose
`ports:` mappings never reach this guard: it only reads Pod-shaped documents from
`agentsec.k8s.k8s_manifest_documents()`. See `agentsec/k8s.py`'s module docstring for the
document-scoped precision tradeoff.

    ports:
    - containerPort: 80
      hostPort: 8080  # security: allow-k8s-hostport
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_manifest_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

# `hostPort: 80` on its own line, as a list first key (`- hostPort: 80`), or inside a flow mapping
# (`{containerPort: 80, hostPort: 80}`). A leading 0 (`00`) is still zero; only 1-65535 digits that
# are not all zero count.
_HOST_PORT = re.compile(
    r"""(?:^|[\s{,])hostPort:\s*['"]?(?P<port>\d+)['"]?\s*(?:[,}]|$)""", re.IGNORECASE,
)
_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-hostport")


def _host_ports(lines: list[str]) -> list[str]:
    ports: list[str] = []
    for line in lines:
        for m in _HOST_PORT.finditer(line):
            if int(m.group("port")) != 0:
                ports.append(m.group("port"))
    return ports


class K8sHostportGuard(Guard):
    id = "k8s-hostport"
    title = "Kubernetes container binds a hostPort"
    area = "Kubernetes"

    # k8s-hostport.yaml: a container port with hostPort: 8080 -> host-port-set. A sibling
    # `hostPort: 0` is not planted here; the unit tests cover that silent case.
    canary_plant = CanaryPlant(
        files={
            "k8s-hostport.yaml": (
                "apiVersion: v1\n"
                "kind: Pod\n"
                "metadata:\n"
                "  name: canary-hostport\n"
                "spec:\n"
                "  containers:\n"
                "  - name: app\n"
                "    image: canary-app:1.0\n"
                "    ports:\n"
                "    - containerPort: 80\n"
                "      hostPort: 8080\n"
            ),
        },
        expects=frozenset({"k8s-hostport/host-port-set"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_manifest_documents(read(f)):
                ports = _host_ports(strip_hash_comments(doc).splitlines())
                if not ports:
                    continue
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                shown = ", ".join(sorted(set(ports), key=int)[:5])
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="medium",
                        title="Container binds a hostPort",
                        location=f"{rel(root, f)}",
                        message=(
                            f"A container port sets `hostPort` ({shown}), publishing it on the "
                            "node's own IP. That traffic skips the Service/Ingress path and most "
                            "NetworkPolicy enforcement, and pins the pod to nodes where the port "
                            "is free."
                        ),
                        remediation=(
                            "Remove `hostPort` and expose the workload through a Service "
                            "(ClusterIP, or NodePort/LoadBalancer when external reach is "
                            "intended). Suppress a reviewed node-agent case with "
                            "`# security: allow-k8s-hostport`."
                        ),
                        rule="k8s-hostport/host-port-set",
                        standards=["OWASP:A05", "CIS:Kubernetes"],
                    )
                )
        return out
