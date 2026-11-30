"""Guard: a Kubernetes Ingress routes a wildcard host in `spec.rules[].host` (§6c).

    spec:
      rules:
      - host: "*.example.com"

A wildcard rule host sends every subdomain (or, for a bare `"*"`, every Host header) to this
backend. Any name under the zone then reaches the service, including attacker-registered or
forgotten subdomains, which widens the attack surface, defeats per-host TLS/auth separation and
makes subdomain-takeover and host-header abuse easier. Mined from gatekeeper-library's
`K8sBlockWildcardIngress` template.

Fires MEDIUM once per `networking.k8s.io`/`extensions` Ingress document
(`agentsec.k8s.k8s_ingress_documents()`) with a `host:` value containing `*`. Only the singular
`host:` key is read, so a wildcard in `spec.tls[].hosts` (a certificate name list, not routing) is
not flagged, and a missing or blank host (a normal default-backend rule) stays silent, as do
commented-out hosts. See `agentsec/k8s.py`'s module docstring for the document-scoped precision
tradeoff.

    - host: "*.example.com"  # security: allow-k8s-ingress-wildcard-host
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_ingress_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-ingress-wildcard-host")
# `host:` as a mapping key, alone or as the first key of a list item (`- host: x`). `hosts:` (tls)
# never matches because the key must end exactly at `host`.
_HOST = re.compile(r"^\s*(?:-\s+)?host:\s*(?P<val>\S.*?)\s*$")


class K8sIngressWildcardHostGuard(Guard):
    id = "k8s-ingress-wildcard-host"
    title = "Kubernetes Ingress routes a wildcard host"
    area = "Kubernetes"

    canary_plant = CanaryPlant(
        files={
            "k8s-ingress-wildcard-host.yaml": (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: Ingress\n"
                "metadata:\n"
                "  name: canary-wildcard-host\n"
                "spec:\n"
                "  rules:\n"
                "  - host: \"*.example.com\"\n"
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
        expects=frozenset({"k8s-ingress-wildcard-host/wildcard-host"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_ingress_documents(read(f)):
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                hosts: list[str] = []
                for line in strip_hash_comments(doc).splitlines():
                    m = _HOST.match(line)
                    if m:
                        val = m.group("val").strip("\"'")
                        if "*" in val and "{{" not in val:
                            hosts.append(val)
                if not hosts:
                    continue
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="medium",
                        title=self.title,
                        location=f"{rel(root, f)}",
                        message=(
                            "This Ingress has a wildcard rule host ("
                            + ", ".join(f"`{h}`" for h in sorted(set(hosts)))
                            + "): every matching subdomain reaches this backend, including "
                            "forgotten or attacker-registered names, which weakens per-host "
                            "TLS/auth separation and eases subdomain takeover."
                        ),
                        remediation=(
                            "List the explicit hostnames this Ingress should serve. Suppress a "
                            "reviewed case (a deliberate multi-tenant wildcard) with "
                            "`# security: allow-k8s-ingress-wildcard-host`."
                        ),
                        rule=f"{self.id}/wildcard-host",
                        standards=["OWASP:A05", "CWE-284"],
                    )
                )
        return out
