from __future__ import annotations

from agentsec.guards.k8s_service_external_ips import K8sServiceExternalIpsGuard
from tests.guards._common import *  # noqa: F401,F403

_HEAD = "apiVersion: v1\nkind: Service\nmetadata:\n  name: svc\nspec:\n  selector:\n    app: x\n"


def _run(tmp_path: Path, body: str) -> list:
    (tmp_path / "svc.yaml").write_text(_HEAD + body, encoding="utf-8")
    return K8sServiceExternalIpsGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


def test_external_ips_inline_list_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, "  externalIPs: [203.0.113.10]\n")
    assert len(findings) == 1
    assert findings[0].rule == "k8s-service-external-ips/external-ips-set"
    assert findings[0].severity == "high"


def test_external_ips_block_list_fires(tmp_path: Path) -> None:
    assert len(_run(tmp_path, "  externalIPs:\n  - 203.0.113.10\n")) == 1
    # items at the key's own indent
    assert len(_run(tmp_path, "  externalIPs:\n    - \"203.0.113.10\"\n")) == 1


def test_external_ips_fires_in_multidoc_after_deployment(tmp_path: Path) -> None:
    # Bypass: the Service is the second document, behind a hardened Deployment.
    (tmp_path / "all.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\n---\n"
        + _HEAD + "  externalIPs:\n  - 1.2.3.4\n",
        encoding="utf-8",
    )
    findings = K8sServiceExternalIpsGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))
    assert len(findings) == 1


def test_external_ips_empty_or_absent_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "  externalIPs: []\n") == []
    assert _run(tmp_path, "  externalIPs:\n") == []
    assert _run(tmp_path, "  externalIPs: null\n") == []
    assert _run(tmp_path, "  type: ClusterIP\n") == []


def test_external_ips_only_in_comment_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "  # externalIPs: [1.2.3.4]\n  type: ClusterIP\n") == []


def test_external_ips_templated_entry_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "  externalIPs:\n  - {{ .Values.ip }}\n") == []


def test_external_ips_ignores_non_service_documents(tmp_path: Path) -> None:
    (tmp_path / "d.yaml").write_text(
        "apiVersion: serving.knative.dev/v1\nkind: Service\nmetadata:\n  name: k\n"
        "spec:\n  externalIPs: [1.2.3.4]\n",
        encoding="utf-8",
    )
    assert K8sServiceExternalIpsGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"})) == []


def test_external_ips_pragma_opt_out(tmp_path: Path) -> None:
    assert _run(tmp_path, "  externalIPs: [203.0.113.10]  # security: allow-k8s-service-external-ips\n") == []


def test_external_ips_not_applicable_without_k8s_feature() -> None:
    assert K8sServiceExternalIpsGuard().applies(mkprofile(Path("/tmp"), features={"docker"})) is False
