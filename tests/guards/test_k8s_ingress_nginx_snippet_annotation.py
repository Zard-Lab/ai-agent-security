"""Tests for the k8s-ingress-nginx-snippet-annotation guard (§6c)."""
from __future__ import annotations

import pytest

from agentsec.guards.k8s_ingress_nginx_snippet_annotation import K8sIngressNginxSnippetAnnotationGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "k8s-ingress-nginx-snippet-annotation/snippet-annotation"


def _run(tmp_path: Path, text: str):
    (tmp_path / "ing.yaml").write_text(text, encoding="utf-8")
    return K8sIngressNginxSnippetAnnotationGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


def _ing(annotations: str, extra: str = "") -> str:
    return (
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n"
        + extra + annotations + "spec:\n  rules: []\n"
    )


@pytest.mark.parametrize("key", [
    "nginx.ingress.kubernetes.io/configuration-snippet", "nginx.ingress.kubernetes.io/server-snippet",
    "nginx.ingress.kubernetes.io/stream-snippet", "nginx.ingress.kubernetes.io/auth-snippet",
    "nginx.org/location-snippets", "nginx.org/server-snippets",
])
def test_snippet_annotation_fires_high(tmp_path: Path, key: str) -> None:
    findings = _run(tmp_path, _ing(f"  annotations:\n    {key}: 'more_set_headers \"X: 1\";'\n"))
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "high"


def test_block_scalar_and_quoted_key_fire(tmp_path: Path) -> None:
    ann = '  annotations:\n    "nginx.ingress.kubernetes.io/configuration-snippet": |\n      add_header X 1;\n'
    findings = _run(tmp_path, _ing(ann))
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].location.endswith(":6")


@pytest.mark.parametrize("body", ["content_by_lua_block { x }", "alias /etc/passwd;", "kubernetes.io/serviceaccount/token"])
def test_dangerous_value_is_critical(tmp_path: Path, body: str) -> None:
    ann = f"  annotations:\n    nginx.ingress.kubernetes.io/server-snippet: |\n      {body}\n"
    findings = _run(tmp_path, _ing(ann))
    assert [f.severity for f in findings] == ["critical"]


def test_second_document_and_other_annotations(tmp_path: Path) -> None:
    text = "kind: ConfigMap\nmetadata:\n  name: c\n---\n" + _ing(
        "  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: 'true'\n"
        "    nginx.ingress.kubernetes.io/auth-snippet: 'x'\n"
    )
    assert len(_run(tmp_path, text)) == 1


# FP bait

def test_snippet_word_in_labels_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _ing("  labels:\n    nginx.ingress.kubernetes.io/configuration-snippet: x\n")) == []


def test_non_nginx_snippet_annotation_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _ing("  annotations:\n    myapp.io/code-snippet: 'x'\n")) == []


def test_other_nginx_annotation_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, _ing("  annotations:\n    nginx.ingress.kubernetes.io/proxy-body-size: 8m\n")) == []


def test_commented_snippet_silent(tmp_path: Path) -> None:
    ann = "  annotations:\n    # nginx.ingress.kubernetes.io/configuration-snippet: x\n    kubernetes.io/ingress.class: nginx\n"
    assert _run(tmp_path, _ing(ann)) == []


def test_non_ingress_kind_silent(tmp_path: Path) -> None:
    text = "apiVersion: v1\nkind: Service\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/server-snippet: x\n"
    assert _run(tmp_path, text) == []


def test_pragma_silences(tmp_path: Path) -> None:
    text = "# security: allow-k8s-ingress-nginx-snippet-annotation\n" + _ing(
        "  annotations:\n    nginx.ingress.kubernetes.io/server-snippet: x\n"
    )
    assert _run(tmp_path, text) == []


def test_applies_only_for_k8s_feature() -> None:
    guard = K8sIngressNginxSnippetAnnotationGuard()
    assert guard.applies(mkprofile(Path("."), features={"k8s"})) is True
    assert guard.applies(mkprofile(Path("."), features=set())) is False


def test_ingress_crd_with_foreign_apiversion_silent(tmp_path: Path) -> None:
    text = (
        "apiVersion: example.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n"
        "    nginx.ingress.kubernetes.io/server-snippet: x\n"
    )
    assert _run(tmp_path, text) == []
