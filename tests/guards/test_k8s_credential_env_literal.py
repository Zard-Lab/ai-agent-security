"""Tests for the k8s-credential-env-literal guard (§6c)."""
from __future__ import annotations

import pytest

from agentsec.guards.k8s_credential_env_literal import K8sCredentialEnvLiteralGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "k8s-credential-env-literal/literal-credential"

_HEAD = (
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n"
    "      containers:\n        - name: app\n          image: x:1\n"
)


def _run(tmp_path: Path, env_block: str, head: str = _HEAD):
    (tmp_path / "deploy.yaml").write_text(head + env_block, encoding="utf-8")
    return K8sCredentialEnvLiteralGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"}))


def _env(name: str, value_line: str) -> str:
    return f"          env:\n            - name: {name}\n              {value_line}\n"


@pytest.mark.parametrize("name", [
    "DB_PASSWORD", "DB_SECRET", "API_SECRET_KEY", "GITHUB_TOKEN", "STRIPE_API_KEY", "TLS_PRIVATE_KEY",
    "db_password",
])
def test_literal_credential_fires(tmp_path: Path, name: str) -> None:
    findings = _run(tmp_path, _env(name, "value: hunter2hunter2"))
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "high"


def test_quoted_value_and_line_number(tmp_path: Path) -> None:
    findings = _run(tmp_path, _env("DB_SECRET", 'value: "abc123"'))
    assert len(findings) == 1
    assert findings[0].location.endswith(":12")


def test_flow_style_entry_fires(tmp_path: Path) -> None:
    block = "          env:\n            - {name: API_TOKEN, value: abcdef123456}\n"
    assert len(_run(tmp_path, block)) == 1


def test_second_document_and_two_entries(tmp_path: Path) -> None:
    block = (
        "          env:\n            - name: A_PASSWORD\n              value: one111\n"
        "            - name: B_TOKEN\n              value: two222\n"
    )
    assert len(_run(tmp_path, block, head="---\nkind: ConfigMap\n---\n" + _HEAD)) == 2


# FP bait

@pytest.mark.parametrize(("name", "value_line"), [
    ("SECRET_NAME", "value: my-secret"),
    ("PASSWORD_FILE", "value: /run/secrets/pw"),
    ("DB_PASSWORD", "value: ''"),
    ("DB_PASSWORD", 'value: "$(DB_PASS_FROM_INIT)"'),
    ("DB_PASSWORD", "value: ${DB_PASSWORD}"),
    ("DB_PASSWORD", "value: '{{ .Values.dbPassword }}'"),
    ("DB_PASSWORD", "value: changeme"),
    ("DB_PASSWORD", "value: CHANGE_ME"),
    ("DB_PASSWORD", "value: <your-password>"),
    ("API_TOKEN", "value: /var/run/secrets/token"),
    ("TOKEN_TTL", "value: '3600'"),
    ("TOKEN_PATH", "value: /tmp/x"),
    ("APP_MODE", "value: production"),
    ("LOG_LEVEL", "value: debug"),
    ("OAUTH_TOKEN_URL", "value: https://auth.example.com/oauth/token"),
    ("ALLOW_EMPTY_PASSWORD", "value: 'yes'"),
])
def test_benign_entries_silent(tmp_path: Path, name: str, value_line: str) -> None:
    assert _run(tmp_path, _env(name, value_line)) == []


def test_value_from_secret_key_ref_silent(tmp_path: Path) -> None:
    block = (
        "          env:\n            - name: DB_PASSWORD\n              valueFrom:\n"
        "                secretKeyRef:\n                  name: db\n                  key: password\n"
    )
    assert _run(tmp_path, block) == []


def test_comment_silent(tmp_path: Path) -> None:
    block = "          env:\n            # - name: DB_PASSWORD\n            #   value: hunter2hunter2\n"
    assert _run(tmp_path, block) == []


def test_non_workload_document_silent(tmp_path: Path) -> None:
    (tmp_path / "cm.yaml").write_text(
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  env:\n    - name: DB_PASSWORD\n"
        "      value: hunter2hunter2\n",
        encoding="utf-8",
    )
    assert K8sCredentialEnvLiteralGuard().run(tmp_path, mkprofile(tmp_path, features={"k8s"})) == []


def test_pragma_silences(tmp_path: Path) -> None:
    head = "# security: allow-k8s-credential-env-literal\n" + _HEAD
    assert _run(tmp_path, _env("DB_PASSWORD", "value: hunter2hunter2"), head=head) == []


def test_applies_gate() -> None:
    g = K8sCredentialEnvLiteralGuard()
    assert g.applies(mkprofile(Path("."), features={"k8s"})) is True
    assert g.applies(mkprofile(Path("."), features=set())) is False


# Review fixes: path-valued and identifier-valued entries are not literal secrets.

@pytest.mark.parametrize(("name", "value"), [
    ("GOOGLE_APPLICATION_CREDENTIALS", "/etc/credentials/gcs_key.json"),
    ("GOOGLE_APPLICATION_CREDENTIALS", "/var/secrets/google/key.json"),
    ("TLS_PRIVATE_KEY", "/certs/tls.key"),
    ("VAULT_TOKEN", "/var/run/vault/token"),
    ("GOOGLE_API_KEY", "GOOGLE_API_KEY_VAL"),
    ("API_KEY", "API_KEY_VAL"),
    ("DB_PASSWORD", "DB_PASSWORD_PLACEHOLDER"),
])
def test_path_and_identifier_values_silent(tmp_path: Path, name: str, value: str) -> None:
    assert _run(tmp_path, _env(name, f"value: {value}")) == []


@pytest.mark.parametrize("value", ["hunter2", "minio123", "s3cr3t/pass", "/Zk3x9", "my-secret-name2", "abc/def",
    "correct-horse-battery", "open-sesame", "my-secret-name", "SUPER_SECRET_ADMIN", "SK_LIVE_ABCD"])
def test_real_literals_still_fire_after_path_exemption(tmp_path: Path, value: str) -> None:
    assert len(_run(tmp_path, _env("DB_PASSWORD", f"value: {value}"))) == 1
