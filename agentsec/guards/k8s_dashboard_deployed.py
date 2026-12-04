"""Guard: a Kubernetes workload manifest deploys the Kubernetes Dashboard (checklist §6c).

    containers:
    - name: kubernetes-dashboard
      image: kubernetesui/dashboard:v2.7.0

The Kubernetes Dashboard is a web UI that acts on the cluster with the permissions of the
service account (or token) behind it. Deployed with a broad service account, or exposed
without authentication in front, it hands an attacker cluster control (an exposed dashboard
was the entry point in a well-known 2018 cryptojacking incident). CWE-306 (Missing Authentication for Critical
Function), OWASP:A05.

Mined from KICS's `dashboard_is_enabled` query (and Checkov's CKV_K8S_33, the same check). LOW
confidence by design: the upstream manifest is often deployed on purpose with an
authenticating proxy in front, and a static scan cannot see that. It is a review signal
("is this dashboard meant to be here, and who can reach it?"), not a proven exposure.

Fires LOW once per Pod-shaped workload document when a container `image:` contains
`kubernetes-dashboard` or comes from `kubernetesui/` (the dashboard's metrics-scraper sidecar
image is excluded), or when an `app` / `k8s-app` / `app.kubernetes.io/name` label is
`kubernetes-dashboard`. A mention only in a comment is ignored.

Suppress a reviewed, intentional deployment with `# security: allow-k8s-dashboard-deployed`
anywhere in the document.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_manifest_documents

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    pragma_present,
    read,
    rel,
    strip_hash_comments,
)

_IMAGE = re.compile(
    r"""^\s*-?\s*image\s*:\s*['"]?(?P<img>\S+?)['"]?\s*$""",
    re.IGNORECASE,
)
_LABEL = re.compile(
    r"""^\s*(?:app|k8s-app|app\.kubernetes\.io/name)\s*:\s*['"]?kubernetes-dashboard['"]?\s*$""",
    re.IGNORECASE,
)
_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-dashboard-deployed")


def _is_dashboard_image(img: str) -> bool:
    low = img.lower()
    if "metrics-scraper" in low:
        return False
    return "kubernetes-dashboard" in low or "/kubernetesui/" in "/" + low


class K8sDashboardDeployedGuard(Guard):
    id = "k8s-dashboard-deployed"
    title = "Kubernetes Dashboard deployed"
    area = "Kubernetes"
    attack_stage = "exposure"

    canary_plant = CanaryPlant(
        files={
            "k8s_dashboard.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: canary-dash\n"
                "spec:\n"
                "  template:\n"
                "    spec:\n"
                "      containers:\n"
                "      - name: dash\n"
                "        image: kubernetesui/dashboard:v2.7.0\n"
            ),
        },
        expects=frozenset({"k8s-dashboard-deployed/dashboard-image-or-label"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            for doc in k8s_manifest_documents(read(f)):
                lines = strip_hash_comments(doc).splitlines()
                if not self._matches(lines):
                    continue
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="low",
                        title=self.title,
                        location=f"{rel(root, f)}",
                        message=(
                            "This workload runs the Kubernetes Dashboard (a "
                            "`kubernetes-dashboard`/`kubernetesui` image or label). The "
                            "dashboard acts on the cluster with its service account's "
                            "permissions, so an exposed or over-privileged instance is a "
                            "path to cluster control. Review signal, not a proven exposure."
                        ),
                        remediation=(
                            "Confirm the dashboard is needed. If it is, keep it off public "
                            "ingress, put authentication in front of it, and bind it to a "
                            "least-privilege service account (never cluster-admin). "
                            "Otherwise remove it. Suppress a reviewed deployment with "
                            "`# security: allow-k8s-dashboard-deployed`."
                        ),
                        rule="k8s-dashboard-deployed/dashboard-image-or-label",
                        standards=["OWASP:A05", "CWE-306", "CIS:Kubernetes"],
                    )
                )
        return out

    @staticmethod
    def _matches(lines: list[str]) -> bool:
        for line in lines:
            m = _IMAGE.match(line)
            if m and _is_dashboard_image(m.group("img")):
                return True
            if _LABEL.match(line):
                return True
        return False
