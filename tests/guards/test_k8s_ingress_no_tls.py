from __future__ import annotations

from agentsec.guards.k8s_ingress_no_tls import K8sIngressNoTlsGuard
from tests.guards._common import *  # noqa: F401,F403

_HEAD = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: ing\n"
_RULES = "  rules:\n  - host: app.example.com\n"


def _run(tmp_path: Path, text: str) -> list:
    (tmp_path / "ing.yaml").write_text(text, encoding="utf-8")
    return K8sIngressNoTlsGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


def test_no_tls_fires_low(tmp_path: Path) -> None:
    findings = _run(tmp_path, _HEAD + "spec:\n" + _RULES)
    assert len(findings) == 1
    assert findings[0].rule == "k8s-ingress-no-tls/tls-not-configured"
    assert findings[0].severity == "low"


def test_empty_tls_counts_as_absent(tmp_path: Path) -> None:
    # Bypass: the key exists but holds nothing.
    assert len(_run(tmp_path, _HEAD + "spec:\n  tls: []\n" + _RULES)) == 1
    assert len(_run(tmp_path, _HEAD + "spec:\n  tls:\n" + _RULES)) == 1


def test_tls_in_comment_does_not_count(tmp_path: Path) -> None:
    assert len(_run(tmp_path, _HEAD + "spec:\n  # tls:\n  # - hosts: [app.example.com]\n" + _RULES)) == 1


def test_tls_block_is_silent(tmp_path: Path) -> None:
    tls = "  tls:\n  - hosts:\n    - app.example.com\n    secretName: app-tls\n"
    assert _run(tmp_path, _HEAD + "spec:\n" + tls + _RULES) == []
    assert _run(tmp_path, _HEAD + "spec:\n  tls: [{hosts: [a.io], secretName: s}]\n" + _RULES) == []


def test_tls_after_rules_is_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _HEAD + "spec:\n" + _RULES + "  tls:\n  - secretName: s\n") == []


def test_templated_document_is_silent(tmp_path: Path) -> None:
    text = _HEAD + "spec:\n{{- if .Values.tls }}\n  tls:\n  - secretName: s\n{{- end }}\n" + _RULES
    assert _run(tmp_path, text) == []
    assert _run(tmp_path, _HEAD + "spec:\n" + _RULES.replace("app.example.com", "{{ .Values.host }}")) == []


def test_upstream_tls_annotations_are_silent(tmp_path: Path) -> None:
    for ann in (
        "alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:us-east-1:1:certificate/x",
        "ingress.gcp.kubernetes.io/pre-shared-cert: my-cert",
        "networking.gke.io/managed-certificates: my-cert",
        'nginx.ingress.kubernetes.io/ssl-passthrough: "true"',
        "cert-manager.io/cluster-issuer: letsencrypt",
    ):
        head = _HEAD + f"  annotations:\n    {ann}\n"
        assert _run(tmp_path, head + "spec:\n" + _RULES) == [], ann


def test_non_ingress_documents_are_ignored(tmp_path: Path) -> None:
    text = (
        "apiVersion: networking.k8s.io/v1\nkind: IngressClass\nmetadata:\n  name: c\n---\n"
        "apiVersion: traefik.io/v1alpha1\nkind: IngressRoute\nmetadata:\n  name: r\n"
    )
    assert _run(tmp_path, text) == []


def test_no_tls_pragma_opt_out(tmp_path: Path) -> None:
    text = _HEAD + "spec:\n" + _RULES + "  # security: allow-k8s-ingress-no-tls\n"
    assert _run(tmp_path, text) == []


def test_no_tls_not_applicable_without_k8s_feature() -> None:
    assert K8sIngressNoTlsGuard().applies(mkprofile(Path("/tmp"), features={"docker"})) is False
