"""Guard: a Kubernetes Service is exposed as `type: NodePort` (§6c).

    spec:
      type: NodePort

A NodePort Service opens the same high port (30000-32767 by default) on every node in the cluster,
bypassing whatever the Ingress/LoadBalancer layer would have enforced (TLS, auth, WAF) and exposing
the workload on the node network. Mined from gatekeeper-library's `k8sblocknodeport` template.

**Graded LOW on purpose.** NodePort is routine in local/dev/kind/minikube manifests and in
on-prem clusters with an external load balancer pointing at the nodes, so this reads as a "confirm
this exposure is intended" nudge, not an alarm. Fires once per core `v1` Service document
(`agentsec.k8s.k8s_service_documents()`) whose `type:` is `NodePort` (quotes allowed). `ClusterIP`,
`LoadBalancer`, `ExternalName`, a missing type, a Helm-templated type, and a `NodePort` that only
appears in a comment or under another key stay silent. See `agentsec/k8s.py`'s module docstring for
the document-scoped precision tradeoff.

    type: NodePort  # security: allow-k8s-service-nodeport
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_service_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-service-nodeport")
# `spec.type` is a child of the top-level `spec:`; a core Service has no other `type:` key at any
# depth that could hold the value `NodePort` (ports use `name`/`port`/`nodePort`).
_TYPE = re.compile(r"^\s*type:\s*['\"]?NodePort['\"]?\s*$")


class K8sServiceNodeportGuard(Guard):
    id = "k8s-service-nodeport"
    title = "Kubernetes Service is exposed as a NodePort"
    area = "Kubernetes"
    attack_stage = "exposure"

    canary_plant = CanaryPlant(
        files={
            "k8s-service-nodeport.yaml": (
                "apiVersion: v1\n"
                "kind: Service\n"
                "metadata:\n"
                "  name: canary-nodeport\n"
                "spec:\n"
                "  type: NodePort\n"
                "  selector:\n"
                "    app: canary\n"
                "  ports:\n"
                "  - port: 80\n"
            ),
        },
        expects=frozenset({"k8s-service-nodeport/nodeport-service"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_service_documents(read(f)):
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                if not any(_TYPE.match(ln) for ln in strip_hash_comments(doc).splitlines()):
                    continue
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="low",
                        title=self.title,
                        location=f"{rel(root, f)}",
                        message=(
                            "This Service is `type: NodePort`: it opens a high port on every "
                            "node, bypassing the TLS/auth/WAF an Ingress or load balancer would "
                            "enforce and exposing the workload on the node network."
                        ),
                        remediation=(
                            "Use `ClusterIP` behind an Ingress/Gateway, or `LoadBalancer`, "
                            "unless direct node-port exposure is intended. Suppress a reviewed "
                            "case (local/dev cluster, external LB fronting the nodes) with "
                            "`# security: allow-k8s-service-nodeport`."
                        ),
                        rule=f"{self.id}/nodeport-service",
                        standards=["OWASP:A05", "CWE-284"],
                    )
                )
        return out
