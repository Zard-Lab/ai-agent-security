"""Guard: a Kubernetes Ingress defines no `spec.tls` (§6c).

    spec:
      rules:
      - host: app.example.com    # ...and no `tls:` block anywhere in the Ingress

An Ingress with no `spec.tls` serves its hosts over plain HTTP at the ingress controller: session
cookies, tokens and request bodies cross the network unencrypted. Mined from gatekeeper-library's
`k8shttpsonly` template (which also checks a GCE-specific `allow-http` annotation; that part is not
used here because it is controller-specific and noisy).

**Graded LOW on purpose.** Many clusters terminate TLS before the Ingress (a cloud load balancer,
a service mesh gateway, a CDN) and ship Ingress objects with no `tls` block by design, and local/dev
manifests routinely omit it. Fires once per `networking.k8s.io`/`extensions` Ingress document
(`agentsec.k8s.k8s_ingress_documents()`) that has no non-empty `tls:` key. Stays silent for:

- templated documents (`{{ ... }}`: Helm often wraps `tls` in an `if` the checked-in text cannot show),
- a `tls:` key with entries, inline or block (an empty `tls: []` counts as absent),
- annotations that clearly mean TLS is handled upstream: an AWS ALB `certificate-arn`, a GKE
  `pre-shared-cert` or `managed-certificates`, an nginx `ssl-passthrough: "true"`, or a
  cert-manager issuer annotation (the issuer fills the `tls` secret).

See `agentsec/k8s.py`'s module docstring for the document-scoped precision tradeoff.

    metadata:
      annotations:
        security: allow  # security: allow-k8s-ingress-no-tls
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_ingress_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-ingress-no-tls")
_TLS_KEY = re.compile(r"^(?P<indent>\s*)tls:\s*(?P<val>.*)$")
_LIST_ITEM = re.compile(r"^\s*-\s")
_EMPTY = {"", "[]", "null", "~", "{}", "[ ]"}
# Annotation conventions that put TLS termination upstream of (or into) the Ingress object.
_UPSTREAM_TLS = re.compile(
    r"alb\.ingress\.kubernetes\.io/certificate-arn"
    r"|ingress\.gcp\.kubernetes\.io/pre-shared-cert"
    r"|networking\.gke\.io/managed-certificates"
    r"|nginx\.ingress\.kubernetes\.io/ssl-passthrough:\s*['\"]?true"
    r"|cert-manager\.io/(?:cluster-)?issuer"
)


def _has_tls(lines: list[str]) -> bool:
    for i, line in enumerate(lines):
        m = _TLS_KEY.match(line)
        if not m:
            continue
        val = m.group("val").strip()
        if val.startswith("["):
            if val.strip("[]").strip():
                return True
            continue
        if val not in _EMPTY:
            return True
        # `tls:` alone: needs a following list item (same indent or deeper) to count
        for nxt in lines[i + 1:]:
            if not nxt.strip():
                continue
            return bool(_LIST_ITEM.match(nxt))
    return False


class K8sIngressNoTlsGuard(Guard):
    id = "k8s-ingress-no-tls"
    title = "Kubernetes Ingress defines no TLS"
    area = "Kubernetes"

    canary_plant = CanaryPlant(
        files={
            "k8s-ingress-no-tls.yaml": (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: Ingress\n"
                "metadata:\n"
                "  name: canary-no-tls\n"
                "spec:\n"
                "  rules:\n"
                "  - host: app.example.com\n"
                "    http:\n"
                "      paths:\n"
                "      - path: /\n"
                "        pathType: Prefix\n"
                "        backend:\n"
                "          service:\n"
                "            name: web\n"
                "            port:\n"
                "              number: 80\n"
            ),
        },
        expects=frozenset({"k8s-ingress-no-tls/tls-not-configured"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_ingress_documents(read(f)):
                if "{{" in doc or pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                text = strip_hash_comments(doc)
                if _UPSTREAM_TLS.search(text) or _has_tls(text.splitlines()):
                    continue
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="low",
                        title=self.title,
                        location=f"{rel(root, f)}",
                        message=(
                            "This Ingress has no `spec.tls`, so its hosts are served over plain "
                            "HTTP at the ingress controller and cookies, tokens and bodies cross "
                            "the network unencrypted."
                        ),
                        remediation=(
                            "Add a `spec.tls` block with the hosts and a certificate secret "
                            "(for example one issued by cert-manager). If TLS is terminated "
                            "upstream (cloud load balancer, mesh gateway, CDN), suppress with "
                            "`# security: allow-k8s-ingress-no-tls`."
                        ),
                        rule=f"{self.id}/tls-not-configured",
                        standards=["OWASP:A02", "CWE-319"],
                    )
                )
        return out
