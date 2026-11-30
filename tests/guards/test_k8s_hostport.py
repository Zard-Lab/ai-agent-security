from __future__ import annotations

from agentsec.guards.k8s_hostport import K8sHostportGuard
from tests.guards._common import *  # noqa: F401,F403


def _k8s_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"k8s"})


def _pod(ports: str) -> str:
    return (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n"
        f"  containers:\n  - name: app\n    image: nginx:1.25\n    ports:\n{ports}"
    )


def _run(tmp_path: Path, manifest: str) -> list:
    (tmp_path / "pod.yaml").write_text(manifest, encoding="utf-8")
    return K8sHostportGuard().run(tmp_path, _k8s_prof(tmp_path))


def test_k8s_hostport_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _pod("    - containerPort: 80\n      hostPort: 80\n"))
    assert len(findings) == 1
    assert findings[0].rule == "k8s-hostport/host-port-set"
    assert findings[0].severity == "medium"


def test_k8s_hostport_fires_on_first_key_flow_and_quoted_forms(tmp_path: Path) -> None:
    # Indirect spellings of the same binding must still fire.
    for i, ports in enumerate(
        (
            "    - hostPort: 8080\n      containerPort: 80\n",
            "    - {containerPort: 80, hostPort: 8080}\n",
            "    - containerPort: 80\n      hostPort: '8080'\n",
        )
    ):
        d = tmp_path / str(i)
        d.mkdir()
        assert len(_run(d, _pod(ports))) == 1, ports


def test_k8s_hostport_zero_and_unset_stay_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _pod("    - containerPort: 80\n      hostPort: 0\n")) == []
    other = tmp_path / "o"
    other.mkdir()
    assert _run(other, _pod("    - containerPort: 80\n")) == []


def test_k8s_hostport_templated_value_stays_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _pod('    - containerPort: 80\n      hostPort: "{{ .Values.port }}"\n')) == []


def test_k8s_hostport_ignores_compose_ports(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text(
        'services:\n  web:\n    image: nginx:1.25\n    ports:\n      - "80:80"\n',
        encoding="utf-8",
    )
    assert K8sHostportGuard().run(tmp_path, _k8s_prof(tmp_path)) == []


def test_k8s_hostport_pragma_opt_out(tmp_path: Path) -> None:
    manifest = _pod(
        "    - containerPort: 80\n      hostPort: 80  # security: allow-k8s-hostport\n"
    )
    assert _run(tmp_path, manifest) == []


def test_k8s_hostport_pragma_quoted_in_scalar_does_not_opt_out(tmp_path: Path) -> None:
    # A pragma-looking phrase inside a quoted annotation is content, not a YAML comment.
    manifest = _pod("    - containerPort: 80\n      hostPort: 80\n").replace(
        "  name: p\n", '  name: p\n  annotations:\n    note: "# security: allow-k8s-hostport"\n'
    )
    assert len(_run(tmp_path, manifest)) == 1


def test_k8s_hostport_not_applicable_without_k8s_feature() -> None:
    prof = mkprofile(Path("/tmp"), features={"docker"})
    assert K8sHostportGuard().applies(prof) is False
