from __future__ import annotations

import pytest

from agentsec.guards.k8s_networkpolicy_gap import K8sNetworkpolicyGapGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "k8s-networkpolicy-gap/workload-not-selected"


def _policy(selector: str, ns: str = "shop", name: str = "p") -> str:
    meta = f"metadata:\n  name: {name}\n" + (f"  namespace: {ns}\n" if ns else "")
    return f"apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n{meta}spec:\n{selector}  policyTypes: [Ingress]\n"


def _deploy(labels: str, ns: str = "shop", name: str = "worker", kind: str = "Deployment") -> str:
    meta = f"metadata:\n  name: {name}\n" + (f"  namespace: {ns}\n" if ns else "")
    return (
        f"apiVersion: apps/v1\nkind: {kind}\n{meta}spec:\n  template:\n    metadata:\n      labels:\n"
        f"{labels}    spec:\n      containers:\n      - name: c\n        image: r/c:1.0\n"
    )


_WEB_ONLY = "  podSelector:\n    matchLabels:\n      app: web\n"


def _run(tmp_path: Path, files: dict[str, str]) -> list[Finding]:
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return K8sNetworkpolicyGapGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


def test_workload_no_policy_selects_fires(tmp_path: Path) -> None:
    out = _run(tmp_path, {"k8s/policy.yaml": _policy(_WEB_ONLY), "k8s/worker.yaml": _deploy("        app: worker\n")})
    assert [f.rule for f in out] == [_RULE]
    assert out[0].severity == "medium" and out[0].location.replace("\\", "/") == "k8s/worker.yaml"
    assert "`worker`" in out[0].message and "app=worker" in out[0].message


def test_policy_and_workload_in_one_multi_document_file(tmp_path: Path) -> None:
    body = _policy(_WEB_ONLY) + "---\n" + _deploy("        app: worker\n")
    assert [f.rule for f in _run(tmp_path, {"all.yaml": body})] == [_RULE]


@pytest.mark.parametrize("kind", ["StatefulSet", "DaemonSet", "Job"])
def test_other_controllers_fire(tmp_path: Path, kind: str) -> None:
    files = {"p.yaml": _policy(_WEB_ONLY), "w.yaml": _deploy("        app: worker\n", kind=kind)}
    assert [f.rule for f in _run(tmp_path, files)] == [_RULE]


def test_bare_pod_and_cronjob_labels_are_read(tmp_path: Path) -> None:
    pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: debug\n  namespace: shop\n  labels:\n    app: debug\nspec:\n  containers:\n  - name: c\n    image: r/c:1\n"
    cron = (
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\n  namespace: shop\nspec:\n"
        "  schedule: '0 1 * * *'\n  jobTemplate:\n    spec:\n      template:\n        metadata:\n"
        "          labels:\n            app: nightly\n        spec:\n          containers:\n"
        "          - name: c\n            image: r/c:1\n"
    )
    out = _run(tmp_path, {"p.yaml": _policy(_WEB_ONLY), "pod.yaml": pod, "cron.yaml": cron})
    assert sorted(f.location for f in out) == ["cron.yaml", "pod.yaml"]


def test_a_superset_of_the_policy_labels_is_selected(tmp_path: Path) -> None:
    files = {"p.yaml": _policy(_WEB_ONLY), "w.yaml": _deploy("        app: web\n        version: v2\n", name="web")}
    assert _run(tmp_path, files) == []


@pytest.mark.parametrize("selector", [
    # FP-bait: a namespace-wide default deny, an empty selector, and selectors this reader cannot evaluate.
    "  podSelector: {}\n",
    "  podSelector:\n",
    "  podSelector:\n    matchExpressions:\n    - {key: app, operator: In, values: [worker, web]}\n",
    "  podSelector:\n    matchLabels:\n      app: {{ .Values.app }}\n",
])
def test_selectors_that_cover_everything_are_silent(tmp_path: Path, selector: str) -> None:
    files = {"p.yaml": _policy(selector), "w.yaml": _deploy("        app: worker\n")}
    assert _run(tmp_path, files) == []


def test_a_second_policy_selecting_the_workload_silences_it(tmp_path: Path) -> None:
    worker = "  podSelector:\n    matchLabels:\n      app: worker\n"
    files = {
        "p1.yaml": _policy(_WEB_ONLY, name="web"),
        "p2.yaml": _policy(worker, name="worker"),
        "w.yaml": _deploy("        app: worker\n"),
    }
    assert _run(tmp_path, files) == []


def test_no_policy_anywhere_is_silent(tmp_path: Path) -> None:
    # The repo does not manage policy here (Helm values, a platform repo, a mesh): not this rule's call.
    assert _run(tmp_path, {"w.yaml": _deploy("        app: worker\n")}) == []


def test_a_policy_in_another_namespace_does_not_count(tmp_path: Path) -> None:
    files = {"p.yaml": _policy(_WEB_ONLY, ns="billing"), "w.yaml": _deploy("        app: worker\n")}
    assert _run(tmp_path, files) == []


def test_unnamespaced_documents_share_one_bucket(tmp_path: Path) -> None:
    files = {"p.yaml": _policy(_WEB_ONLY, ns=""), "w.yaml": _deploy("        app: worker\n", ns="")}
    assert [f.rule for f in _run(tmp_path, files)] == [_RULE]


def test_ingress_peer_selector_is_not_read_as_the_policy_selector(tmp_path: Path) -> None:
    # `from[].podSelector` names who may connect; `spec.podSelector` (web) is who is protected.
    selector = (
        "  ingress:\n  - from:\n    - podSelector:\n        matchLabels:\n          app: worker\n"
        "  podSelector:\n    matchLabels:\n      app: web\n"
    )
    files = {"p.yaml": _policy(selector), "w.yaml": _deploy("        app: worker\n")}
    assert [f.rule for f in _run(tmp_path, files)] == [_RULE]


def test_templated_or_missing_workload_labels_are_skipped(tmp_path: Path) -> None:
    files = {
        "p.yaml": _policy(_WEB_ONLY),
        "a.yaml": _deploy("        app: {{ include \"chart.name\" . }}\n", name="a"),
        "b.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: b\n  namespace: shop\nspec:\n"
                  "  template:\n    spec:\n      containers:\n      - name: c\n        image: r/c:1\n",
    }
    assert _run(tmp_path, files) == []


def test_flow_style_labels_and_selector(tmp_path: Path) -> None:
    selector = "  podSelector:\n    matchLabels: {app: web}\n"
    worker = (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: w\n  namespace: shop\nspec:\n"
        "  template:\n    metadata:\n      labels: {app: worker}\n    spec:\n      containers:\n"
        "      - name: c\n        image: r/c:1\n"
    )
    assert [f.rule for f in _run(tmp_path, {"p.yaml": _policy(selector), "w.yaml": worker})] == [_RULE]


def test_pragma_silences_the_document(tmp_path: Path) -> None:
    worker = _deploy("        app: worker\n").replace(
        "  name: worker\n", "  name: worker  # security: allow-k8s-networkpolicy-gap\n"
    )
    assert _run(tmp_path, {"p.yaml": _policy(_WEB_ONLY), "w.yaml": worker}) == []


def test_not_applicable_without_k8s() -> None:
    assert not K8sNetworkpolicyGapGuard().applies(mkprofile(Path("."), features={"docker"}))
    assert K8sNetworkpolicyGapGuard().applies(mkprofile(Path("."), features={"k8s"}))


def test_flow_style_metadata_namespace_is_read(tmp_path: Path) -> None:
    policy = (
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: p, namespace: shop}\n"
        "spec:\n  podSelector:\n    matchLabels: {app: web}\n"
    )
    other_ns = _deploy("        app: worker\n", ns="billing")
    same_ns = _deploy("        app: worker\n").replace(
        "metadata:\n  name: worker\n  namespace: shop\n", "metadata: {name: worker, namespace: shop}\n"
    )
    assert _run(tmp_path, {"p.yaml": policy, "w.yaml": other_ns}) == []
    assert [f.rule for f in _run(tmp_path, {"w.yaml": same_ns})] == [_RULE]


# -- review round 1 --------------------------------------------------------------------------------

@pytest.mark.parametrize("gap", ["", "\n"])
def test_a_pragma_on_the_line_after_the_separator_suppresses(tmp_path: Path, gap: str) -> None:
    # `\s*` in the shared separator used to swallow the next line, voiding the pragma above a document.
    pragma = "# security: allow-k8s-networkpolicy-gap"
    both = _policy(_WEB_ONLY) + f"---\n{gap}{pragma}\n" + _deploy("        app: worker\n")
    assert _run(tmp_path, {"k8s/all.yaml": both}) == []
    plain = _policy(_WEB_ONLY) + f"---\n{gap}# a note\n" + _deploy("        app: worker\n")
    assert [f.rule for f in _run(tmp_path, {"k8s/all.yaml": plain})] == [_RULE]


def test_the_separator_with_a_trailing_comment_still_splits(tmp_path: Path) -> None:
    both = _policy(_WEB_ONLY) + "--- # worker\n" + _deploy("        app: worker\n")
    assert [f.rule for f in _run(tmp_path, {"k8s/all.yaml": both})] == [_RULE]


@pytest.mark.parametrize("hidden", [
    '        {{- include "chart.labels" . | nindent 8 }}\n',
    "        <<: *common_labels\n",
])
def test_a_label_block_with_an_unreadable_line_is_skipped(tmp_path: Path, hidden: str) -> None:
    # the include or merge key may supply `app: web`, so the workload cannot be judged
    out = _run(tmp_path, {"k8s/policy.yaml": _policy(_WEB_ONLY), "k8s/worker.yaml": _deploy(hidden + "        app: worker\n")})
    assert out == []


def test_a_label_block_with_only_comments_and_literal_pairs_is_still_read(tmp_path: Path) -> None:
    labels = "        # team labels\n        app: worker\n"
    out = _run(tmp_path, {"k8s/policy.yaml": _policy(_WEB_ONLY), "k8s/worker.yaml": _deploy(labels)})
    assert [f.rule for f in out] == [_RULE]


def test_a_flow_mapping_with_a_long_unbroken_key_stays_linear() -> None:
    from agentsec.guards.k8s_networkpolicy_gap import _mapping
    from tests._timing import assert_growth

    assert_growth(lambda n: _mapping("{" + "a" * n + "}", []), [400_000, 800_000, 1_600_000, 3_200_000], expected="linear")


def test_a_peer_namespace_selector_aligned_with_a_pod_selector_is_not_the_policy_selector(tmp_path: Path) -> None:
    # only the direct-child indent check keeps the ingress peer's podSelector out: `ingress` comes
    # BEFORE the policy's own `podSelector`, so a search that ignored the indent would reach the
    # peer's selector (app: worker) first and read the worker as covered
    policy = (
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: p\n  namespace: shop\n"
        "spec:\n  ingress:\n  - from:\n"
        "    - namespaceSelector: {}\n      podSelector:\n        matchLabels:\n          app: worker\n"
        "  podSelector:\n    matchLabels:\n      app: web\n"
        "  policyTypes: [Ingress]\n"
    )
    out = _run(tmp_path, {"k8s/policy.yaml": policy, "k8s/worker.yaml": _deploy("        app: worker\n")})
    assert [f.rule for f in out] == [_RULE]


def test_match_labels_plus_match_expressions_is_read_as_select_any(tmp_path: Path) -> None:
    selector = (
        "  podSelector:\n    matchLabels:\n      app: web\n    matchExpressions:\n"
        "    - {key: tier, operator: In, values: [a]}\n"
    )
    out = _run(tmp_path, {"k8s/policy.yaml": _policy(selector), "k8s/worker.yaml": _deploy("        app: worker\n")})
    assert out == []


def test_a_flow_pod_selector_is_read_as_its_labels(tmp_path: Path) -> None:
    # `podSelector: {matchLabels: {app: web}}` selects web only, not every pod
    pol = _policy("  podSelector: {matchLabels: {app: web}}\n")
    out = _run(tmp_path, {"k8s/policy.yaml": pol, "k8s/worker.yaml": _deploy("        app: worker\n")})
    assert [f.rule for f in out] == [_RULE]
    covered = _run(tmp_path, {"k8s/worker.yaml": _deploy("        app: web\n")})
    assert covered == []
    select_all = _policy("  podSelector: {}\n")
    assert _run(tmp_path, {"k8s/policy.yaml": select_all, "k8s/worker.yaml": _deploy("        app: worker\n")}) == []


def test_a_bom_does_not_hide_the_first_document(tmp_path: Path) -> None:
    files = {"k8s/all.yaml": "﻿" + _policy(_WEB_ONLY) + "---\n" + _deploy("        app: worker\n")}
    assert [f.rule for f in _run(tmp_path, files)] == [_RULE]
