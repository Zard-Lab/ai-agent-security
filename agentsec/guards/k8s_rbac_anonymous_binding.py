"""Guard: a Kubernetes RBAC binding grants a role to the anonymous user (§6c).

A `ClusterRoleBinding`/`RoleBinding` whose `subjects` list includes `system:anonymous` grants
whatever that role can do to ANYONE who can reach the API server without authenticating at all —
one of the most severe Kubernetes RBAC misconfigurations possible, since it defeats authentication
entirely rather than merely over-authorizing an already-authenticated identity. Sourced from
kubesec's `BindingsToSystemAnonymous` rule (`pkg/rules/bindingsToSystemAnonymous.go`), verified
against the real Go source.

This guard targets a DIFFERENT manifest family than the other `k8s-*` guards in this batch —
`ClusterRoleBinding`/`RoleBinding` documents, recognized by `agentsec.k8s.k8s_rbac_binding_documents()`
(a second document recognizer distinct from the Pod-shaped workload one `k8s_manifest_documents()`
provides, since RBAC bindings carry a `subjects` list, never a pod spec).

Fires CRITICAL once per RBAC binding manifest document whose `subjects` block contains
`system:anonymous` / `system:unauthenticated`, and separately (rule `subject-is-system-masters`)
when it names the `system:masters` group, which the API server hard-wires to cluster-admin. See `agentsec/k8s.py`'s module docstring for the document-scoped precision
tradeoff (no per-container path precision, no PyYAML).

    subjects:
    - kind: User
      name: system:anonymous  # security: allow-k8s-rbac-anonymous-binding
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import k8s_rbac_binding_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

# Both grant the role to unauthenticated callers: `system:anonymous` is the anonymous *user*;
# `system:unauthenticated` is the *group* every unauthenticated request belongs to — binding to
# either is the identical authentication bypass (kubesec flags both).
_ANONYMOUS_NAME = re.compile(
    r"^\s*(?:-\s*)?name:\s*['\"]?system:(anonymous|unauthenticated)['\"]?\s*$", re.IGNORECASE,
)
# `system:masters` is the built-in group the API server maps to cluster-admin and that bypasses
# RBAC authorization entirely (it is hard-wired, not granted through a role), so a binding naming it
# as a subject is almost always a leaked or hand-built break-glass credential path. Mined from
# Kyverno's `restrict-binding-system-groups`. Matched only inside the `subjects` block and only on
# the exact subject name, so `metadata.name: system:masters-reader` (or a binding merely named
# `system:masters`) stays silent. The `-\s*` tolerates the `- name: ...` first-key list form.
_MASTERS_NAME = re.compile(r"^\s*(?:-\s*)?name:\s*['\"]?system:masters['\"]?\s*$", re.IGNORECASE)
_MASTERS_INLINE = re.compile(r"\bname:\s*['\"]?system:masters['\"]?\s*[,}\]]", re.IGNORECASE)
_SUBJECTS_KEY = re.compile(r"^(?P<indent>\s*)subjects:\s*(?P<inline>.*)$")
_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-rbac-anonymous-binding")
# The two bindings every real cluster ships to unauthenticated callers, by the role they point at.
# `system:public-info-viewer` (a ClusterRole bound to `system:unauthenticated`) serves only
# `/healthz`, `/livez`, `/readyz` and `/version`; `kubeadm:bootstrap-signer-clusterinfo` (a Role in
# `kube-public` bound to `system:anonymous`) reads only the `cluster-info` ConfigMap that
# `kubeadm join` discovery needs. A repo that commits its cluster bootstrap manifests carries
# copies of both. Keyed on the `roleRef` kind AND name, never the binding's own name, so a binding
# called `system:public-info-viewer` that points at `cluster-admin` still fires. Excluded the same
# way by krane's `unauthenticated-subject-access` rule.
_BUILTIN_ANONYMOUS_ROLES = frozenset({
    ("clusterrole", "system:public-info-viewer"),
    ("role", "kubeadm:bootstrap-signer-clusterinfo"),
})
# The Role form is the kubeadm one only in `kube-public`, where kubeadm creates it.
_BUILTIN_ROLE_NAMESPACE = "kube-public"
_METADATA_KEY = re.compile(r"^metadata:[ \t]*$")
_META_NAMESPACE = re.compile(r"^[ \t]+namespace:[ \t]*['\"]?(?P<v>[\w.-]+)['\"]?[ \t]*$")


def _metadata_namespace(lines: list[str]) -> str | None:
    """The document's own `metadata.namespace` (never a subject's `namespace`), or None."""
    for i, line in enumerate(lines):
        if not _METADATA_KEY.match(line):
            continue
        for nxt in lines[i + 1:]:
            if nxt.strip() and not nxt[:1].isspace():
                return None
            m = _META_NAMESPACE.match(nxt)
            if m:
                return m.group("v")
        return None
    return None


def _builtin_anonymous_binding(lines: list[str]) -> bool:
    """The stock kubeadm/apiserver binding of one of the two read-only built-in roles."""
    ref = _role_ref(lines)
    if ref not in _BUILTIN_ANONYMOUS_ROLES:
        return False
    return ref[0] != "role" or _metadata_namespace(lines) == _BUILTIN_ROLE_NAMESPACE


_ROLE_REF_KEY = re.compile(r"^(?P<indent>[ \t]*)roleRef:[ \t]*(?P<inline>.*)$")
_REF_FIELD = re.compile(r"^[ \t]*(?P<key>kind|name):[ \t]*['\"]?(?P<v>[^'\"\s#]+)['\"]?[ \t]*$")
_REF_INLINE_FIELD = re.compile(r"\b(?P<key>kind|name):[ \t]*['\"]?(?P<v>[^'\",}\s]+)")


def _role_ref(lines: list[str]) -> tuple[str, str] | None:
    """`(kind, name)` of the binding's `roleRef`, lower-cased, from the block or the inline
    `roleRef: {kind: ..., name: ...}` form; None when either field is missing."""
    for i, line in enumerate(lines):
        m = _ROLE_REF_KEY.match(line)
        if not m:
            continue
        fields: dict[str, str] = {}
        inline = m.group("inline").strip()
        if inline.startswith("{"):
            for fm in _REF_INLINE_FIELD.finditer(inline):
                fields.setdefault(fm.group("key"), fm.group("v"))
        else:
            indent = len(m.group("indent"))
            for nxt in lines[i + 1 :]:
                if not nxt.strip():
                    continue
                if len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                bm = _REF_FIELD.match(nxt)
                if bm:
                    fields.setdefault(bm.group("key"), bm.group("v"))
        if "kind" in fields and "name" in fields:
            return fields["kind"].lower(), fields["name"].lower()
        return None
    return None


def _subject_lines(lines: list[str]) -> list[str]:
    """Lines inside each `subjects:` block (block-list form), plus an inline flow-style
    `subjects: [{...}]` value if present."""
    found: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        m = _SUBJECTS_KEY.match(lines[i])
        i += 1
        if not m:
            continue
        inline = m.group("inline").strip()
        if inline:
            found.append(inline)
            continue
        base = len(m.group("indent"))
        while i < n:
            line = lines[i]
            if line.strip():
                indent = len(line) - len(line.lstrip())
                if indent < base or (indent == base and not line.lstrip().startswith("-")):
                    break
                found.append(line)
            i += 1
    return found


class K8sRbacAnonymousBindingGuard(Guard):
    id = "k8s-rbac-anonymous-binding"
    title = "Kubernetes RBAC binding grants a role to the anonymous user"
    area = "Kubernetes"
    attack_stage = "identity"

    # k8s-rbac-binding.yaml: a ClusterRoleBinding granting a role to system:anonymous ->
    # k8s-rbac-anonymous-binding/subject-is-system-anonymous. A distinct manifest family (RBAC
    # binding, not a Pod-shaped workload) from the other k8s-* plants.
    canary_plant = CanaryPlant(
        files={
            "k8s-rbac-binding.yaml": (
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRoleBinding\n"
                "metadata:\n"
                "  name: canary-binding\n"
                "subjects:\n"
                "- kind: User\n"
                "  name: system:anonymous\n"
                "  apiGroup: rbac.authorization.k8s.io\n"
                "roleRef:\n"
                "  kind: ClusterRole\n"
                "  name: cluster-admin\n"
                "  apiGroup: rbac.authorization.k8s.io\n"
            ),
            "k8s-rbac-system-masters-binding.yaml": (
                "apiVersion: rbac.authorization.k8s.io/v1\n"
                "kind: ClusterRoleBinding\n"
                "metadata:\n"
                "  name: canary-masters-binding\n"
                "subjects:\n"
                "- kind: Group\n"
                "  name: system:masters\n"
                "  apiGroup: rbac.authorization.k8s.io\n"
                "roleRef:\n"
                "  kind: ClusterRole\n"
                "  name: view\n"
                "  apiGroup: rbac.authorization.k8s.io\n"
            ),
        },
        expects=frozenset({
            "k8s-rbac-anonymous-binding/subject-is-system-anonymous",
            "k8s-rbac-anonymous-binding/subject-is-system-masters",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, (".yaml", ".yml")):
            for doc in k8s_rbac_binding_documents(read(f)):
                lines = strip_hash_comments(doc).splitlines()
                has_anonymous = any(_ANONYMOUS_NAME.match(line) for line in lines)
                has_masters = any(
                    _MASTERS_NAME.match(line) or _MASTERS_INLINE.search(line)
                    for line in _subject_lines(lines)
                )
                if has_anonymous and _builtin_anonymous_binding(lines):
                    has_anonymous = False
                if not (has_anonymous or has_masters):
                    continue
                if pragma_present(_PRAGMA, doc, dialect="yaml"):
                    continue
                if has_anonymous:
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="critical",
                            title=(
                                "RBAC binding grants a role to an anonymous/unauthenticated subject"
                            ),
                            location=f"{rel(root, f)}",
                            message=(
                                "This ClusterRoleBinding/RoleBinding's `subjects` list includes "
                                "`system:anonymous` or `system:unauthenticated` — the role it "
                                "binds is granted to ANYONE who can reach the API server, "
                                "authenticated or not. This defeats authentication entirely, not "
                                "just over-authorization."
                            ),
                            remediation=(
                                "Remove the `system:anonymous`/`system:unauthenticated` subject. "
                                "Bind the role to a specific ServiceAccount, User, or Group "
                                "instead. Suppress a reviewed, intentional case (e.g. a "
                                "deliberately public health-check endpoint role) with "
                                "`# security: allow-k8s-rbac-anonymous-binding`."
                            ),
                            rule="k8s-rbac-anonymous-binding/subject-is-system-anonymous",
                            standards=["OWASP:A01", "CIS:Kubernetes"],
                        )
                    )
                if has_masters:
                    out.append(
                        Finding(
                            check_id=self.id,
                            severity="critical",
                            title="RBAC binding names the system:masters group as a subject",
                            location=f"{rel(root, f)}",
                            message=(
                                "This ClusterRoleBinding/RoleBinding's `subjects` list includes "
                                "the `system:masters` group. That group is hard-wired to "
                                "unrestricted cluster-admin by the API server and bypasses RBAC "
                                "authorization entirely, so binding it hands out an "
                                "unrevokable super-user path."
                            ),
                            remediation=(
                                "Remove the `system:masters` subject. Bind a purpose-scoped role "
                                "to a specific User, Group or ServiceAccount instead. Suppress a "
                                "reviewed break-glass case with "
                                "`# security: allow-k8s-rbac-anonymous-binding`."
                            ),
                            rule="k8s-rbac-anonymous-binding/subject-is-system-masters",
                            standards=["OWASP:A01", "CIS:Kubernetes"],
                        )
                    )
        return out
