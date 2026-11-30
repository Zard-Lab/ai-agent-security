from __future__ import annotations

from agentsec.guards.k8s_selinux_options import K8sSelinuxOptionsGuard
from tests.guards._common import *  # noqa: F401,F403

_TYPE_RULE = "k8s-selinux-options/type-not-allowed"
_USER_ROLE_RULE = "k8s-selinux-options/user-or-role-set"


def _k8s_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"k8s"})


def _run(tmp_path: Path, selinux: str) -> list:
    (tmp_path / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        f"  securityContext:\n    seLinuxOptions:\n{selinux}"
        "  containers:\n  - name: app\n    image: nginx:1.25\n",
        encoding="utf-8",
    )
    return K8sSelinuxOptionsGuard().run(tmp_path, _k8s_prof(tmp_path))


def test_selinux_type_not_allowed_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, "      type: spc_t\n")
    assert [f.rule for f in findings] == [_TYPE_RULE]
    assert findings[0].severity == "medium"


def test_selinux_user_and_role_fire(tmp_path: Path) -> None:
    for i, field in enumerate(("      user: system_u\n", "      role: system_r\n")):
        d = tmp_path / str(i)
        d.mkdir()
        assert [f.rule for f in _run(d, field)] == [_USER_ROLE_RULE], field


def test_selinux_flow_and_quoted_forms_fire(tmp_path: Path) -> None:
    flow = tmp_path / "f"
    flow.mkdir()
    (flow / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx:1.25\n"
        "    securityContext:\n      seLinuxOptions: {type: spc_t, level: 's0:c1'}\n",
        encoding="utf-8",
    )
    assert [f.rule for f in K8sSelinuxOptionsGuard().run(flow, _k8s_prof(flow))] == [_TYPE_RULE]
    quoted = tmp_path / "q"
    quoted.mkdir()
    assert [f.rule for f in _run(quoted, '      type: "spc_t"\n')] == [_TYPE_RULE]


def test_selinux_allowed_types_and_level_stay_silent(tmp_path: Path) -> None:
    for i, t in enumerate(("container_t", "container_init_t", "container_kvm_t", "container_engine_t")):
        d = tmp_path / str(i)
        d.mkdir()
        assert _run(d, f"      type: {t}\n      level: s0:c123,c456\n") == [], t
    lvl = tmp_path / "lvl"
    lvl.mkdir()
    assert _run(lvl, "      level: s0:c123,c456\n") == []


def test_selinux_templated_value_stays_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, '      type: "{{ .Values.selinuxType }}"\n') == []


def test_selinux_type_key_outside_selinux_options_stays_silent(tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        "  containers:\n  - name: app\n    image: nginx:1.25\n"
        "    securityContext:\n      seccompProfile:\n        type: RuntimeDefault\n"
        "      runAsUser: 1000\n",
        encoding="utf-8",
    )
    assert K8sSelinuxOptionsGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_selinux_pragma_opt_out(tmp_path: Path) -> None:
    assert _run(tmp_path, "      type: spc_t  # security: allow-k8s-selinux-options\n") == []


def test_selinux_not_applicable_without_k8s_feature() -> None:
    prof = mkprofile(Path("/tmp"), features={"docker"})
    assert K8sSelinuxOptionsGuard().applies(prof) is False
