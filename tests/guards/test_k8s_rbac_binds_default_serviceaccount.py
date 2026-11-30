"""Tests for the k8s-rbac-binds-default-serviceaccount guard (§6c)."""
from __future__ import annotations

import pytest

from agentsec.guards.k8s_rbac_binds_default_serviceaccount import K8sRbacBindsDefaultServiceAccountGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "k8s-rbac-binds-default-serviceaccount/subject-is-default-sa"
_TAIL = "roleRef:\n  kind: Role\n  name: reader\n  apiGroup: rbac.authorization.k8s.io\n"


def _run(tmp_path: Path, subjects: str, kind: str = "RoleBinding"):
    (tmp_path / "b.yaml").write_text(
        f"apiVersion: rbac.authorization.k8s.io/v1\nkind: {kind}\nmetadata:\n  name: b\n" + subjects + _TAIL,
        encoding="utf-8",
    )
    return K8sRbacBindsDefaultServiceAccountGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


@pytest.mark.parametrize("kind", ["RoleBinding", "ClusterRoleBinding"])
def test_default_sa_fires(tmp_path: Path, kind: str) -> None:
    findings = _run(tmp_path, "subjects:\n- kind: ServiceAccount\n  name: default\n  namespace: prod\n", kind)
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "medium"
    assert findings[0].location.endswith(":6")


def test_field_order_quotes_and_flow_forms_fire(tmp_path: Path) -> None:
    assert len(_run(tmp_path, "subjects:\n- name: \"default\"\n  namespace: x\n  kind: 'ServiceAccount'\n")) == 1
    assert len(_run(tmp_path, "subjects:\n  - {kind: ServiceAccount, name: default, namespace: x}\n")) == 1


def test_default_sa_among_others_reports_only_it(tmp_path: Path) -> None:
    subj = (
        "subjects:\n- kind: ServiceAccount\n  name: app\n- kind: ServiceAccount\n  name: default\n"
        "- kind: Group\n  name: default\n"
    )
    assert len(_run(tmp_path, subj)) == 1


# FP bait

def test_named_sa_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "subjects:\n- kind: ServiceAccount\n  name: app-sa\n") == []


def test_group_or_user_named_default_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "subjects:\n- kind: Group\n  name: default\n  apiGroup: rbac.authorization.k8s.io\n") == []
    assert _run(tmp_path, "subjects:\n- kind: User\n  name: default\n") == []


def test_default_prefixed_sa_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "subjects:\n- kind: ServiceAccount\n  name: default-editor\n") == []


def test_comment_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "subjects:\n# - kind: ServiceAccount\n#   name: default\n- kind: User\n  name: bob\n") == []


def test_pragma_silences(tmp_path: Path) -> None:
    (tmp_path / "b.yaml").write_text(
        "# security: allow-k8s-rbac-binds-default-serviceaccount\n"
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: b\n"
        "subjects:\n- kind: ServiceAccount\n  name: default\n" + _TAIL,
        encoding="utf-8",
    )
    assert K8sRbacBindsDefaultServiceAccountGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"})) == []


def test_applies_gate() -> None:
    g = K8sRbacBindsDefaultServiceAccountGuard()
    assert g.applies(mkprofile(Path("."), features={"k8s"})) is True
    assert g.applies(mkprofile(Path("."), features=set())) is False


def test_inline_flow_list_subjects_fire(tmp_path: Path) -> None:
    one = "subjects: [{kind: ServiceAccount, name: default, namespace: foo}]\n"
    assert len(_run(tmp_path, one, "ClusterRoleBinding")) == 1
    two = "subjects: [{kind: User, name: bob}, {kind: ServiceAccount, name: default}]\n"
    assert len(_run(tmp_path, two)) == 1
    quoted = 'subjects: [{"kind": "ServiceAccount", "name": "default"}]\n'
    assert len(_run(tmp_path, quoted)) == 1


def test_inline_flow_list_named_sa_and_other_kinds_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "subjects: [{kind: ServiceAccount, name: deployer}]\n") == []
    assert _run(tmp_path, "subjects: [{kind: Group, name: default}]\n") == []
    assert _run(tmp_path, "subjects: []\n") == []
