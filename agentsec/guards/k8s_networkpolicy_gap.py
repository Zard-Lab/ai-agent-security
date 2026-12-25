"""Guard: a Kubernetes workload is selected by none of its namespace's NetworkPolicies (§6c).

Kubernetes allows all pod-to-pod traffic until a NetworkPolicy selects a pod. A repo that ships
NetworkPolicies has decided its namespaces should be locked down, so a workload the policies never
select is the one pod in that namespace that any other pod, a compromised one included, can still
reach on every port, and that can reach everything itself. Mined from kube-score's
`podHasNetworkPolicy` (zegl/kube-score, `score/networkpolicy/networkpolicy.go`), narrowed to the gap:
kube-score scores every pod with no policy, which on a repo that ships no policies at all is every pod
(policies are often managed elsewhere, by Helm values, a platform repo or a service mesh). This guard
fires only in a namespace the repo already writes policies for.

Fires MEDIUM once per Pod-shaped workload document (Pod, Deployment, StatefulSet, DaemonSet, Job,
CronJob, ReplicaSet) whose namespace has at least one `networking.k8s.io/v1` NetworkPolicy in the
repo, when none of those policies selects the workload's pod labels:

- `podSelector: {}` (or an empty `podSelector:`) selects every pod in its namespace.
- `podSelector.matchLabels` selects a pod whose labels include every pair.
- A selector this reader cannot evaluate (`matchExpressions`, a templated `{{ ... }}` value) is
  treated as selecting everything, so an unreadable policy never produces a finding.

Namespaces are matched by `metadata.namespace`; a document with none shares one bucket with every
other document that has none (the `kubectl apply -n` / kustomize `namespace:` case). A workload
whose pod labels are templated, or that has none, is skipped. No PyYAML: a small indentation reader
for the few paths this needs (see `agentsec/k8s.py` for the document-scoped tradeoff).

    metadata:
      name: batch-runner  # security: allow-k8s-networkpolicy-gap
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.k8s import DOC_SEP, k8s_manifest_documents

from .base import CanaryPlant, Guard, iter_files, pragma_present, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-k8s-networkpolicy-gap")
_NETPOL_KIND = re.compile(r"^kind:\s*['\"]?NetworkPolicy['\"]?\s*$", re.MULTILINE)
_NETPOL_API = re.compile(r"^apiVersion:\s*['\"]?networking\.k8s\.io/v1['\"]?\s*$", re.MULTILINE)
_KIND = re.compile(r"^kind:\s*['\"]?(\w+)['\"]?\s*$", re.MULTILINE)
_KEY = re.compile(r"^(?P<indent>[ ]*)(?:-[ ]+)?(?P<key>[\w./-]+)[ ]*:[ ]*(?P<rest>.*)$")

# Where each controller kind keeps its pod template's labels.
_POD_LABEL_PATHS = {
    "Pod": ("metadata", "labels"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "metadata", "labels"),
}
_TEMPLATE_LABELS = ("spec", "template", "metadata", "labels")

_ANY = "*"  # a selector that selects every pod (empty, or one this reader cannot evaluate)


def _block(lines: list[str], path: tuple[str, ...]) -> tuple[str, list[str]] | None:
    """`(inline value, child lines)` of the mapping at `path` from the document root, or None.
    Each key is matched only as a DIRECT child of the previous one (at the indent of that block's
    first line), so `spec.podSelector` never matches a `podSelector` nested in `ingress[].from[]`.
    The child lines are every line indented deeper than the final key, up to the next line at or
    above its indent."""
    lo, hi, want = 0, len(lines), 0  # search window and the indent a direct child sits at
    for depth, key in enumerate(path):
        found = None
        for i in range(lo, hi):
            line = lines[i]
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent != want:
                continue
            m = _KEY.match(line)
            if m and m.group("key") == key and not line.lstrip(" ").startswith("-"):
                found = (i, indent, m.group("rest").strip())
                break
        if found is None:
            return None
        i, key_indent, rest = found
        children: list[str] = []
        j = i + 1
        while j < hi:
            nxt = lines[j]
            if nxt.strip():
                if len(nxt) - len(nxt.lstrip(" ")) <= key_indent:
                    break
                children.append(nxt)
            j += 1
        if depth == len(path) - 1:
            return rest, children
        if not children:
            return None
        lo, hi = i + 1, j
        want = len(children[0]) - len(children[0].lstrip(" "))
    return None


def _mapping(inline: str, children: list[str]) -> dict[str, str] | None:
    """A flat `key: value` mapping from a block's inline flow value (`{app: web}`) or its child
    lines at the first child indent. None when a value is templated."""
    pairs: dict[str, str] = {}
    if inline.startswith("{"):
        # split on `,` then `:` (no regex: a long key run with no `:` cost a quadratic rescan)
        for piece in inline.strip("{} ").split(","):
            k, sep, v = piece.partition(":")
            if sep:
                pairs[k.strip().strip("'\"")] = v.strip().strip("'\"")
    else:
        indent = None
        for line in children:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            cur = len(line) - len(line.lstrip(" "))
            if indent is None:
                indent = cur
            if cur != indent:
                continue
            km = _KEY.match(line)
            if km is None:
                # a line we cannot read at this level (`{{- include "chart.labels" . }}`, a `<<:`
                # merge key) may supply any label: the mapping is unreadable
                return None
            pairs[km.group("key").strip("'\"")] = km.group("rest").strip().strip("'\"")
    if any("{{" in k or "{{" in v or "${" in v for k, v in pairs.items()):
        return None
    return pairs


def _namespace(lines: list[str]) -> str | None:
    """`metadata.namespace`, from the block form or a flow `metadata: {name: x, namespace: y}`."""
    blk = _block(lines, ("metadata", "namespace"))
    if blk:
        return blk[0].strip("'\"") or None
    meta = _block(lines, ("metadata",))
    if meta and meta[0].startswith("{"):
        flow = _mapping(meta[0], [])
        return (flow or {}).get("namespace") or None
    return None


_FLOW_MATCH_LABELS = re.compile(r"\bmatchLabels\s*:\s*(\{[^{}]*\})")


def _policy_selector(lines: list[str]) -> dict[str, str] | str:
    """The policy's `spec.podSelector.matchLabels`, or `_ANY` for one that selects every pod or
    cannot be evaluated."""
    sel = _block(lines, ("spec", "podSelector"))
    if sel is None:
        return _ANY  # `podSelector` is required; a policy without one is not ours to read
    inline, children = sel
    body = inline + "\n" + "\n".join(children)
    if "matchExpressions" in body or "{{" in body:
        return _ANY
    ml = _block(lines, ("spec", "podSelector", "matchLabels"))
    if ml is None:
        flow = _FLOW_MATCH_LABELS.search(inline) if inline.startswith("{") else None
        if flow is None:
            return _ANY  # `{}` or an empty selector
        ml = (flow.group(1), [])  # `podSelector: {matchLabels: {app: web}}`
    labels = _mapping(*ml)
    return labels if labels else _ANY


def _pod_labels(doc_lines: list[str], kind: str) -> dict[str, str] | None:
    blk = _block(doc_lines, _POD_LABEL_PATHS.get(kind, _TEMPLATE_LABELS))
    if blk is None:
        return None
    labels = _mapping(*blk)
    return labels or None


def _name(lines: list[str]) -> str:
    blk = _block(lines, ("metadata", "name"))
    return blk[0].strip("'\"") if blk and blk[0] else "?"


class K8sNetworkpolicyGapGuard(Guard):
    id = "k8s-networkpolicy-gap"
    title = "Kubernetes workload is selected by none of its namespace's NetworkPolicies"
    area = "Kubernetes"
    attack_stage = "blast_radius"

    # k8s-netpol-gap.yaml: a policy for `app: web` in namespace canary-netpol; the Deployment
    # `app: worker` in k8s-netpol-gap-worker.yaml, same namespace, is selected by no policy ->
    # k8s-networkpolicy-gap/workload-not-selected.
    canary_plant = CanaryPlant(
        files={
            "k8s-netpol-gap.yaml": (
                "apiVersion: networking.k8s.io/v1\n"
                "kind: NetworkPolicy\n"
                "metadata:\n"
                "  name: web-only\n"
                "  namespace: canary-netpol\n"
                "spec:\n"
                "  podSelector:\n"
                "    matchLabels:\n"
                "      app: web\n"
                "  policyTypes: [Ingress]\n"
            ),
            # The workload in its own file, as its first document: the k8s guards read a pragma
            # per document, so a top-of-file comment must sit in the document it is meant for.
            "k8s-netpol-gap-worker.yaml": (
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: worker\n"
                "  namespace: canary-netpol\n"
                "spec:\n"
                "  selector:\n"
                "    matchLabels:\n"
                "      app: worker\n"
                "  template:\n"
                "    metadata:\n"
                "      labels:\n"
                "        app: worker\n"
                "    spec:\n"
                "      containers:\n"
                "      - name: worker\n"
                "        image: registry.example/worker:1.0.0\n"
            ),
        },
        expects=frozenset({"k8s-networkpolicy-gap/workload-not-selected"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "k8s" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        policies: dict[str | None, list[dict[str, str] | str]] = {}
        workloads: list[tuple[Path, str, list[str]]] = []
        for f in iter_files(root, (".yaml", ".yml")):
            text = read(f).lstrip("\ufeff")  # a BOM on line 1 would hide the first document
            for raw in DOC_SEP.split(text):
                clean = strip_hash_comments(raw)
                if _NETPOL_KIND.search(clean) and _NETPOL_API.search(clean):
                    lines = clean.splitlines()
                    policies.setdefault(_namespace(lines), []).append(_policy_selector(lines))
            for doc in k8s_manifest_documents(text):
                workloads.append((f, doc, strip_hash_comments(doc).splitlines()))
        if not policies:
            return []
        out: list[Finding] = []
        for f, doc, lines in workloads:
            ns = _namespace(lines)
            selectors = policies.get(ns)
            if not selectors or _ANY in selectors:
                continue
            kind_m = _KIND.search("\n".join(lines))
            labels = _pod_labels(lines, kind_m.group(1) if kind_m else "")
            if labels is None:
                continue
            if any(
                isinstance(sel, dict) and all(labels.get(k) == v for k, v in sel.items())
                for sel in selectors
            ):
                continue
            if pragma_present(_PRAGMA, doc, dialect="yaml"):
                continue
            name = _name(lines)
            where = f"namespace `{ns}`" if ns else "the namespace these manifests are applied to"
            out.append(Finding(
                check_id=self.id,
                severity="medium",
                title=self.title,
                location=rel(root, f),
                message=(
                    f"`{name}` (pod labels {', '.join(f'{k}={v}' for k, v in sorted(labels.items()))}) "
                    f"runs in {where}, where the repo ships NetworkPolicies, but none of them selects "
                    "its pods. Kubernetes allows all traffic to and from a pod no policy selects, so "
                    "this workload is reachable from every pod on every port, and can reach every "
                    "other pod itself."
                ),
                remediation=(
                    "Add a NetworkPolicy that selects this workload's labels and allows only the "
                    "traffic it needs, or a namespace-wide default-deny policy "
                    "(`podSelector: {}` with `policyTypes: [Ingress, Egress]`) so a new workload starts "
                    "locked down."
                ),
                rule="k8s-networkpolicy-gap/workload-not-selected",
                standards=["OWASP:A01", "CIS:Kubernetes"],
            ))
        return out
