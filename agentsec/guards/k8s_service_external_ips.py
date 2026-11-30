"""Guard: a Kubernetes Service sets `spec.externalIPs` (§6c).

    spec:
      externalIPs:
      - 203.0.113.10

`spec.externalIPs` tells every node's kube-proxy to accept traffic for those addresses and route it
to the Service. Nothing verifies the cluster owns them, so anyone who can create or edit a Service
can claim an IP and intercept traffic bound for it, including in-cluster traffic to a real
service (the man-in-the-middle class tracked as CVE-2020-8554). Upstream's own guidance is to
forbid the field with an admission policy; mined from gatekeeper-library's `k8sexternalips`
template.

Fires HIGH once per core `v1` Service document (`agentsec.k8s.k8s_service_documents()`, a family
distinct from the pod-workload and RBAC ones) with at least one entry under `externalIPs`, inline
(`externalIPs: [1.2.3.4]`) or as a block list. An empty list (`externalIPs: []`), `null`, a key
that only appears in a comment, and a Helm-templated entry (`{{ ... }}`) stay silent. See
`agentsec/k8s.py`'s module docstring for the document-scoped precision tradeoff.

    externalIPs: [203.0.113.10]  # security: allow-k8s-service-external-ips
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_service_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-service-external-ips")
_KEY = re.compile(r"^(?P<indent>\s*)externalIPs:\s*(?P<val>.*)$")
_LIST_ITEM = re.compile(r"^\s*-\s*(?P<val>.+?)\s*$")
_EMPTY = {"", "[]", "null", "~", "{}", "[ ]"}


def _real(entry: str) -> bool:
    entry = entry.strip().strip("\"'").strip()
    return bool(entry) and entry not in _EMPTY and "{{" not in entry


def has_external_ips(lines: list[str]) -> bool:
    """True if an `externalIPs:` key has at least one non-empty, non-templated entry, inline or
    as a block list (items may sit at the key's own indent or deeper)."""
    in_block = False
    for line in lines:
        if in_block:
            if not line.strip():
                continue
            item = _LIST_ITEM.match(line)
            if item:
                if _real(item.group("val")):
                    return True
                continue
            in_block = False
        m = _KEY.match(line)
        if not m:
            continue
        val = m.group("val").strip()
        if not val:
            in_block = True
            continue
        if val.startswith("["):
            if any(_real(e) for e in val.strip("[]").split(",")):
                return True
        elif _real(val):
            return True
    return False


class K8sServiceExternalIpsGuard(Guard):
    id = "k8s-service-external-ips"
    title = "Kubernetes Service sets spec.externalIPs"
    area = "Kubernetes"

    canary_plant = CanaryPlant(
        files={
            "k8s-service-external-ips.yaml": (
                "apiVersion: v1\n"
                "kind: Service\n"
                "metadata:\n"
                "  name: canary-external-ips\n"
                "spec:\n"
                "  selector:\n"
                "    app: canary\n"
                "  ports:\n"
                "  - port: 80\n"
                "  externalIPs:\n"
                "  - 203.0.113.10\n"
            ),
        },
        expects=frozenset({"k8s-service-external-ips/external-ips-set"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_service_documents(read(f)):
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                if not has_external_ips(strip_hash_comments(doc).splitlines()):
                    continue
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="high",
                        title=self.title,
                        location=f"{rel(root, f)}",
                        message=(
                            "This Service sets `spec.externalIPs`, so every node accepts and "
                            "routes traffic for those addresses without checking the cluster owns "
                            "them. Anyone able to create a Service can claim an IP and intercept "
                            "traffic bound for it (CVE-2020-8554 class)."
                        ),
                        remediation=(
                            "Remove `externalIPs`. Expose the Service with a LoadBalancer, an "
                            "Ingress/Gateway, or a NodePort, and block the field cluster-wide "
                            "with an admission policy (the DenyServiceExternalIPs admission "
                            "controller or a Gatekeeper/Kyverno rule). Suppress a reviewed case "
                            "with `# security: allow-k8s-service-external-ips`."
                        ),
                        rule=f"{self.id}/external-ips-set",
                        standards=["OWASP:A05", "CWE-284"],
                    )
                )
        return out
