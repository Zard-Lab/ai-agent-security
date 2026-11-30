from __future__ import annotations

from agentsec.guards.k8s_ingress_wildcard_host import K8sIngressWildcardHostGuard
from tests.guards._common import *  # noqa: F401,F403

_HEAD = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: ing\nspec:\n"


def _run(tmp_path: Path, body: str, head: str = _HEAD) -> list:
    (tmp_path / "ing.yaml").write_text(head + body, encoding="utf-8")
    return K8sIngressWildcardHostGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


def test_wildcard_host_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, '  rules:\n  - host: "*.example.com"\n    http:\n      paths: []\n')
    assert len(findings) == 1
    assert findings[0].rule == "k8s-ingress-wildcard-host/wildcard-host"
    assert findings[0].severity == "medium"


def test_wildcard_host_variants_fire(tmp_path: Path) -> None:
    # Bypass: unquoted, bare `*`, host key not first in the item, legacy extensions/v1beta1.
    assert len(_run(tmp_path, "  rules:\n  - host: *.example.com\n")) == 1
    assert len(_run(tmp_path, "  rules:\n  - host: '*'\n")) == 1
    assert len(_run(tmp_path, "  rules:\n  - http:\n      paths: []\n    host: \"*.a.io\"\n")) == 1
    legacy = "apiVersion: extensions/v1beta1\nkind: Ingress\nmetadata:\n  name: i\nspec:\n"
    assert len(_run(tmp_path, "  rules:\n  - host: \"*.a.io\"\n", head=legacy)) == 1


def test_explicit_host_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "  rules:\n  - host: app.example.com\n") == []


def test_blank_or_missing_host_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, "  rules:\n  - http:\n      paths: []\n") == []
    assert _run(tmp_path, '  rules:\n  - host: ""\n') == []


def test_wildcard_only_in_tls_hosts_is_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        '  tls:\n  - hosts:\n    - "*.example.com"\n    secretName: wild\n'
        "  rules:\n  - host: app.example.com\n",
    ) == []


def test_wildcard_in_comment_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, '  rules:\n  # - host: "*.example.com"\n  - host: app.example.com\n') == []


def test_ignores_non_ingress_documents(tmp_path: Path) -> None:
    (tmp_path / "r.yaml").write_text(
        "apiVersion: traefik.io/v1alpha1\nkind: IngressRoute\nmetadata:\n  name: r\n"
        "spec:\n  routes:\n  - host: '*.example.com'\n",
        encoding="utf-8",
    )
    assert K8sIngressWildcardHostGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"})) == []


def test_wildcard_host_pragma_opt_out(tmp_path: Path) -> None:
    assert _run(
        tmp_path, '  rules:\n  - host: "*.example.com"  # security: allow-k8s-ingress-wildcard-host\n'
    ) == []


def test_wildcard_host_not_applicable_without_k8s_feature() -> None:
    assert K8sIngressWildcardHostGuard().applies(mkprofile(Path("/tmp"), features={"docker"})) is False
