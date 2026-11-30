"""Guard: an RBAC binding grants a role to the `default` ServiceAccount (§6c).

    kind: RoleBinding
    subjects:
      - kind: ServiceAccount
        name: default
        namespace: prod

The `default` ServiceAccount exists in every namespace and is what every pod that names no
`serviceAccountName` runs as. Binding a role to it grants that role to every such pod in the
namespace, including workloads that never asked for it and any pod an attacker manages to
start there. Roles should be bound to a dedicated, named ServiceAccount used by exactly the
workloads that need it. CWE-269, OWASP:A01.

Mined from checkov's `DefaultServiceAccountBinding` (CKV_K8S_42). Reuses the RBAC-binding-document
recogniser (`agentsec.k8s.k8s_rbac_binding_documents`). Fires MEDIUM once per `subjects[]` entry
with `kind: ServiceAccount` and `name: default` (quoted or flow-style forms included). A named
ServiceAccount, and a `Group` or `User` subject that happens to be called `default`, stay silent.

Suppress an audited case with `# security: allow-k8s-rbac-binds-default-serviceaccount` in the
document.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_rbac_binding_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-rbac-binds-default-serviceaccount")
_STANDARDS = ["OWASP:A01", "CWE-269", "CIS:Kubernetes"]

_SUBJECTS_KEY = re.compile(r"^(?P<indent>\s*)subjects\s*:\s*$")
_KIND = re.compile(r"^\s*(?:-\s*)?kind\s*:\s*['\"]?(?P<v>\w+)['\"]?\s*$")
_NAME = re.compile(r"^\s*(?:-\s*)?name\s*:\s*['\"]?(?P<v>[^'\"\s]+)['\"]?\s*$")
_FLOW_ENTRY = re.compile(r"^\s*-\s*\{(?P<body>[^}]*)\}\s*$")
# `subjects: [{kind: ..., name: ...}, {...}]` on one line.
_SUBJECTS_INLINE = re.compile(r"^\s*subjects\s*:\s*\[(?P<body>.*)\]\s*$")
_FLOW_GROUP = re.compile(r"\{([^{}]*)\}")


def _flow_kind_name(body: str) -> tuple[str | None, str | None]:
    kind = name = None
    for part in body.split(","):
        k, _, v = part.partition(":")
        k, v = k.strip().strip("'\""), v.strip().strip("'\"")
        if k == "kind":
            kind = v
        elif k == "name":
            name = v
    return kind, name


def _entry_is_default_sa(kind: str | None, name: str | None) -> bool:
    return kind == "ServiceAccount" and name == "default"


def _default_sa_subjects(lines: list[str]) -> list[int]:
    """Line indexes of each `subjects[]` entry that is `kind: ServiceAccount`, `name: default`."""
    hits: list[int] = []
    n = len(lines)
    i = 0
    while i < n:
        inline = _SUBJECTS_INLINE.match(lines[i])
        if inline:
            groups = _FLOW_GROUP.findall(inline.group("body"))
            if any(_entry_is_default_sa(*_flow_kind_name(g)) for g in groups):
                hits.append(i)
            i += 1
            continue
        m = _SUBJECTS_KEY.match(lines[i])
        i += 1
        if not m:
            continue
        subj_indent = len(m.group("indent"))
        entries: list[list[int]] = []
        while i < n:
            ln = lines[i]
            if not ln.strip():
                i += 1
                continue
            indent = len(ln) - len(ln.lstrip())
            if ln.lstrip().startswith("-") and indent >= subj_indent:
                entries.append([i])
            elif indent > subj_indent and entries:
                entries[-1].append(i)
            else:
                break
            i += 1
        for idxs in entries:
            fm = _FLOW_ENTRY.match(lines[idxs[0]])
            kind = name = None
            if fm:
                kind, name = _flow_kind_name(fm.group("body"))
            else:
                for j in idxs:
                    km, nm = _KIND.match(lines[j]), _NAME.match(lines[j])
                    if km:
                        kind = km.group("v")
                    if nm:
                        name = nm.group("v")
            if _entry_is_default_sa(kind, name):
                hits.append(idxs[0])
    return hits


class K8sRbacBindsDefaultServiceAccountGuard(Guard):
    id = "k8s-rbac-binds-default-serviceaccount"
    title = "Kubernetes RBAC binding grants a role to the default ServiceAccount"
    area = "Kubernetes"

    # k8s-rbac-default-sa.yaml: a RoleBinding whose subject is ServiceAccount `default` ->
    # k8s-rbac-binds-default-serviceaccount/subject-is-default-sa (MEDIUM).
    # Must NOT contain: allow-k8s-rbac-binds-default-serviceaccount pragma.
    canary_plant = CanaryPlant(
        files={
            "k8s-rbac-default-sa.yaml": (
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: RoleBinding\n"
                "metadata:\n"
                "  name: canary-default-sa\n"
                "  namespace: default\n"
                "subjects:\n"
                "- kind: ServiceAccount\n"
                "  name: default\n"
                "  namespace: default\n"
                "roleRef:\n"
                "  kind: Role\n"
                "  name: canary-reader\n"
                "  apiGroup: rbac.authorization.k8s.io\n"
            ),
        },
        expects=frozenset({"k8s-rbac-binds-default-serviceaccount/subject-is-default-sa"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            text = read(f)
            cursor = 0
            for doc in k8s_rbac_binding_documents(text):
                pos = text.find(doc, cursor)
                if pos >= 0:
                    cursor = pos + len(doc)
                base_line = text.count("\n", 0, pos) + 1 if pos >= 0 else 1
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                lines = strip_hash_comments(doc).splitlines()
                for idx in _default_sa_subjects(lines):
                    out.append(Finding(
                        check_id=self.id,
                        severity="medium",
                        title=self.title,
                        location=f"{rel(root, f)}:{base_line + idx}",
                        message=(
                            "This binding's subject is the `default` ServiceAccount. Every pod "
                            "in the namespace that names no `serviceAccountName` runs as it, so "
                            "the bound role is inherited by workloads that never asked for it."
                        ),
                        remediation=(
                            "Create a dedicated ServiceAccount for the workload that needs the "
                            "role, set it as that pod's `serviceAccountName`, and bind the role "
                            "to it instead. Suppress an audited case with "
                            "`# security: allow-k8s-rbac-binds-default-serviceaccount` in the document."
                        ),
                        rule="k8s-rbac-binds-default-serviceaccount/subject-is-default-sa",
                        standards=list(_STANDARDS),
                    ))
        return out
