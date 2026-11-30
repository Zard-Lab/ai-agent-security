"""Guard: an NGINX Ingress carries a `*snippet` annotation (§6c).

    kind: Ingress
    metadata:
      annotations:
        nginx.ingress.kubernetes.io/configuration-snippet: |
          more_set_headers "X-Frame-Options: DENY";

The NGINX ingress controllers accept annotations such as `configuration-snippet`,
`server-snippet`, `stream-snippet`, `auth-snippet` and `location-snippet(s)` whose value is
pasted verbatim into the generated nginx.conf. Anyone who can create or edit an Ingress in any
namespace can therefore inject arbitrary nginx directives, read the controller's service-account
token and from there every Secret the controller can see (CVE-2021-25742). Upstream disabled
snippet annotations by default for that reason. CWE-94, OWASP:A03.

Mined from checkov's `NginxIngressCVE202125742{AllSnippets,Alias,Lua}` checks (CKV_K8S_152/153/154),
merged into one rule: any annotation key containing `snippet` under the `nginx.ingress.kubernetes.io/`
or `nginx.org/` prefix fires HIGH, and CRITICAL when the value also contains `lua_`, an `alias`
directive or `kubernetes.io` (the three narrower upstream variants, which read host files or
service-account tokens directly).

An Ingress document is recognised with `agentsec.k8s.k8s_ingress_documents` (a `---`-separated
document whose `kind:` is `Ingress` under a `networking.k8s.io` / `extensions` apiVersion), and the guard
applies whenever the repo carries the `k8s` feature, which Ingress manifests turn on. A `snippet` word in
`labels:`, in an annotation without an NGINX prefix, or in a comment stays silent.

Suppress an audited case with `# security: allow-k8s-ingress-nginx-snippet-annotation` in the
document.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_ingress_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-ingress-nginx-snippet-annotation")
_STANDARDS = ["OWASP:A03", "CWE-94", "CIS:Kubernetes"]

_ANNOTATIONS_KEY = re.compile(r"^(?P<indent>\s*)annotations\s*:\s*(?:\{\s*\})?\s*$")
_KEY_LINE = re.compile(r"^(?P<indent>\s*)(?P<key>\"[^\"]+\"|'[^']+'|[^\s:'\"][^\s:]*)\s*:\s*(?P<val>.*)$")
_NGINX_SNIPPET_KEY = re.compile(
    r"^(?:nginx\.ingress\.kubernetes\.io|nginx\.org)/[^\s]*snippet", re.IGNORECASE
)
_DANGEROUS_VALUE = re.compile(r"lua_|_lua\b|\balias\b|kubernetes\.io", re.IGNORECASE)


def _snippet_annotations(lines: list[str]) -> list[tuple[int, str, str]]:
    """(line index, key, value text incl. any block-scalar body) for each NGINX snippet annotation."""
    hits: list[tuple[int, str, str]] = []
    n = len(lines)
    i = 0
    while i < n:
        m = _ANNOTATIONS_KEY.match(lines[i])
        i += 1
        if not m:
            continue
        ann_indent = len(m.group("indent"))
        while i < n:
            ln = lines[i]
            if not ln.strip():
                i += 1
                continue
            indent = len(ln) - len(ln.lstrip())
            if indent <= ann_indent:
                break
            km = _KEY_LINE.match(ln)
            if km and indent == len(km.group("indent")):
                key = km.group("key").strip("\"'")
                value = km.group("val")
                j = i + 1
                while j < n and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
                    value += "\n" + lines[j]
                    j += 1
                if _NGINX_SNIPPET_KEY.match(key):
                    hits.append((i, key, value))
                i = j
                continue
            i += 1
    return hits


class K8sIngressNginxSnippetAnnotationGuard(Guard):
    id = "k8s-ingress-nginx-snippet-annotation"
    title = "NGINX Ingress uses a snippet annotation (raw nginx config injection)"
    area = "Kubernetes"

    # k8s-ingress-snippet.yaml: an Ingress with a configuration-snippet annotation ->
    # k8s-ingress-nginx-snippet-annotation/snippet-annotation (HIGH).
    # Must NOT contain: allow-k8s-ingress-nginx-snippet-annotation pragma.
    canary_plant = CanaryPlant(
        files={
            "k8s-ingress-snippet.yaml": (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: Ingress\n"
                "metadata:\n"
                "  name: canary-ingress\n"
                "  annotations:\n"
                "    nginx.ingress.kubernetes.io/configuration-snippet: |\n"
                "      more_set_headers \"X-Canary: 1\";\n"
                "spec:\n"
                "  rules: []\n"
            ),
        },
        expects=frozenset({"k8s-ingress-nginx-snippet-annotation/snippet-annotation"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            text = read(f)
            if "snippet" not in text.lower():
                continue
            cursor = 0
            for doc in k8s_ingress_documents(text):
                pos = text.find(doc, cursor)
                if pos >= 0:
                    cursor = pos + len(doc)
                base_line = text.count("\n", 0, pos) + 1 if pos >= 0 else 1
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                lines = strip_hash_comments(doc).splitlines()
                for idx, key, value in _snippet_annotations(lines):
                    dangerous = bool(_DANGEROUS_VALUE.search(value))
                    out.append(Finding(
                        check_id=self.id,
                        severity="critical" if dangerous else "high",
                        title=self.title,
                        location=f"{rel(root, f)}:{base_line + idx}",
                        message=(
                            f"Ingress annotation '{key}' injects raw nginx configuration"
                            + (
                                ", and its value uses a `lua_` / `alias` / `kubernetes.io` "
                                "construct that reads controller files or service-account tokens"
                                if dangerous else ""
                            )
                            + ". Anyone able to edit an Ingress can run arbitrary nginx "
                            "directives in the controller and reach the secrets it can read "
                            "(CVE-2021-25742)."
                        ),
                        remediation=(
                            "Remove the snippet annotation and use a supported annotation or a "
                            "ConfigMap-level setting instead, and keep the controller's "
                            "`allow-snippet-annotations` disabled. Suppress an audited case with "
                            "`# security: allow-k8s-ingress-nginx-snippet-annotation` in the document."
                        ),
                        rule="k8s-ingress-nginx-snippet-annotation/snippet-annotation",
                        standards=list(_STANDARDS),
                    ))
        return out
