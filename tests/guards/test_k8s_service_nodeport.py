from __future__ import annotations

from agentsec.guards.k8s_service_nodeport import K8sServiceNodeportGuard
from tests.guards._common import *  # noqa: F401,F403

_HEAD = "apiVersion: v1\nkind: Service\nmetadata:\n  name: svc\nspec:\n"


def _run(tmp_path: Path, body: str) -> list:
    (tmp_path / "svc.yaml").write_text(_HEAD + body, encoding="utf-8")
    return K8sServiceNodeportGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


def test_nodeport_fires_low(tmp_path: Path) -> None:
    findings = _run(tmp_path, "  type: NodePort\n  ports:\n  - port: 80\n    nodePort: 30080\n")
    assert len(findings) == 1
    assert findings[0].rule == "k8s-service-nodeport/nodeport-service"
    assert findings[0].severity == "low"


def test_nodeport_quoted_and_trailing_comment_fires(tmp_path: Path) -> None:
    # Bypass: quoted value, and type declared after the ports block.
    assert len(_run(tmp_path, "  ports:\n  - port: 80\n  type: 'NodePort'\n")) == 1
    assert len(_run(tmp_path, '  type: "NodePort"  # dev only\n')) == 1


def test_nodeport_other_types_are_silent(tmp_path: Path) -> None:
    for t in ("ClusterIP", "LoadBalancer", "ExternalName"):
        assert _run(tmp_path, f"  type: {t}\n") == []


def test_nodeport_port_field_alone_is_silent(tmp_path: Path) -> None:
    # `nodePort:` on a ClusterIP port, and a comment mentioning NodePort, are not `type: NodePort`.
    assert _run(tmp_path, "  type: ClusterIP\n  # type: NodePort\n  ports:\n  - port: 80\n    nodePort: 30080\n") == []


def test_nodeport_templated_type_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "  type: {{ .Values.service.type }}\n") == []


def test_nodeport_ignores_non_service_documents(tmp_path: Path) -> None:
    (tmp_path / "d.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  type: NodePort\n",
        encoding="utf-8",
    )
    assert K8sServiceNodeportGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"})) == []


def test_nodeport_pragma_opt_out(tmp_path: Path) -> None:
    assert _run(tmp_path, "  type: NodePort  # security: allow-k8s-service-nodeport\n") == []


def test_nodeport_not_applicable_without_k8s_feature() -> None:
    assert K8sServiceNodeportGuard().applies(mkprofile(Path("/tmp"), features={"docker"})) is False
