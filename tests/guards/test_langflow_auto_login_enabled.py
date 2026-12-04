from __future__ import annotations

from agentsec.findings import Finding, _is_review_finding
from agentsec.guards.langflow_auto_login_enabled import LangflowAutoLoginEnabledGuard
from tests.guards._common import *  # noqa: F401,F403

_RULE = "langflow-auto-login-enabled/auto-login-enabled"
_TEMPLATE = "langflow-auto-login-enabled/auto-login-enabled-in-template"


def _run(tmp_path: Path, name: str, text: str) -> list[Finding]:
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"docker"}, python_dirs=["."])
    return LangflowAutoLoginEnabledGuard().run(tmp_path, profile)


def _compose(env: str, ports: str = '    ports:\n      - "7860:7860"\n') -> str:
    return (
        "services:\n  langflow:\n    image: langflowai/langflow:latest\n"
        f"{ports}    environment:\n{env}"
    )


# --- compose -----------------------------------------------------------------------------------
def test_compose_list_form_published_port_is_high(tmp_path: Path) -> None:
    findings = _run(tmp_path, "docker-compose.yml", _compose("      - LANGFLOW_AUTO_LOGIN=true\n"))
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "high"
    assert findings[0].location == "docker-compose.yml:7"
    assert not _is_review_finding(findings[0])


def test_compose_mapping_form_fires(tmp_path: Path) -> None:
    for value in ("true", '"true"', "'True'", "TRUE"):
        env = f"      LANGFLOW_AUTO_LOGIN: {value}\n"
        findings = _run(tmp_path, "docker-compose.yml", _compose(env))
        assert [f.rule for f in findings] == [_RULE], value


def test_compose_loopback_bind_is_medium(tmp_path: Path) -> None:
    ports = '    ports:\n      - "127.0.0.1:7860:7860"\n'
    findings = _run(tmp_path, "docker-compose.yml", _compose("      - LANGFLOW_AUTO_LOGIN=true\n", ports))
    assert [f.severity for f in findings] == ["medium"]


def test_compose_no_ports_is_medium(tmp_path: Path) -> None:
    findings = _run(tmp_path, "docker-compose.yml", _compose("      - LANGFLOW_AUTO_LOGIN=true\n", ""))
    assert [f.severity for f in findings] == ["medium"]


def test_compose_all_interfaces_and_long_syntax_are_high(tmp_path: Path) -> None:
    env = "      - LANGFLOW_AUTO_LOGIN=true\n"
    ports = '    ports:\n      - "0.0.0.0:7860:7860"\n'
    assert _run(tmp_path, "docker-compose.yml", _compose(env, ports))[0].severity == "high"
    ports = "    ports:\n      - target: 7860\n        published: 7860\n"
    assert _run(tmp_path, "docker-compose.yml", _compose(env, ports))[0].severity == "high"
    ports = "    ports:\n      - target: 7860\n        published: 7860\n        host_ip: 127.0.0.1\n"
    assert _run(tmp_path, "docker-compose.yml", _compose(env, ports))[0].severity == "medium"
    ports = '    ports: ["7860:7860"]\n'
    assert _run(tmp_path, "docker-compose.yml", _compose(env, ports))[0].severity == "high"


def test_compose_port_of_another_service_does_not_raise_severity(tmp_path: Path) -> None:
    text = (
        "services:\n  web:\n    image: nginx\n    ports:\n      - '80:80'\n"
        "  langflow:\n    image: langflowai/langflow\n    environment:\n"
        "      - LANGFLOW_AUTO_LOGIN=true\n"
    )
    assert [f.severity for f in _run(tmp_path, "docker-compose.yml", text)] == ["medium"]


def test_compose_skip_auth_mentioned_when_both_set(tmp_path: Path) -> None:
    env = "      - LANGFLOW_AUTO_LOGIN=true\n      - LANGFLOW_SKIP_AUTH_AUTO_LOGIN=true\n"
    findings = _run(tmp_path, "docker-compose.yml", _compose(env))
    assert len(findings) == 1 and "SKIP_AUTH_AUTO_LOGIN" in findings[0].message


def test_compose_false_absent_reference_silent(tmp_path: Path) -> None:
    for env in (
        "      - LANGFLOW_AUTO_LOGIN=false\n",
        "      LANGFLOW_AUTO_LOGIN: 'False'\n",
        "      - LANGFLOW_SUPERUSER=admin\n",
        "      - LANGFLOW_AUTO_LOGIN=${LANGFLOW_AUTO_LOGIN:-true}\n",
        "      - LANGFLOW_AUTO_LOGIN=${AUTO}\n",
        "      # - LANGFLOW_AUTO_LOGIN=true\n",
        "      - LANGFLOW_AUTO_LOGIN=true_not\n",
    ):
        assert _run(tmp_path, "docker-compose.yml", _compose(env)) == [], env


def test_skip_auth_alone_is_silent(tmp_path: Path) -> None:
    # Without auto-login the variable does nothing (documented): not a finding on its own.
    env = "      - LANGFLOW_SKIP_AUTH_AUTO_LOGIN=true\n"
    assert _run(tmp_path, "docker-compose.yml", _compose(env)) == []


def test_absent_variable_silent(tmp_path: Path) -> None:
    text = "services:\n  langflow:\n    image: langflowai/langflow\n    ports: ['7860:7860']\n"
    assert _run(tmp_path, "docker-compose.yml", text) == []


def test_dev_compose_and_nonproduct_paths_silent(tmp_path: Path) -> None:
    env = "      - LANGFLOW_AUTO_LOGIN=true\n"
    assert _run(tmp_path, "docker-compose.dev.yml", _compose(env)) == []
    assert _run(tmp_path, "tests/docker-compose.yml", _compose(env)) == []
    assert _run(tmp_path, "examples/.env", "LANGFLOW_AUTO_LOGIN=true\n") == []


def test_compose_pragma_comment_suppresses_string_does_not(tmp_path: Path) -> None:
    env = "      - LANGFLOW_AUTO_LOGIN=true\n"
    text = "# security: allow-langflow-auto-login\n" + _compose(env)
    assert _run(tmp_path, "docker-compose.yml", text) == []
    text = _compose(env + '      - NOTE="# security: allow-langflow-auto-login"\n')
    assert [f.rule for f in _run(tmp_path, "docker-compose.yml", text)] == [_RULE]


# --- Dockerfile, env files, k8s, helm ---------------------------------------------------------
def test_dockerfile_env_forms_fire(tmp_path: Path) -> None:
    for line in (
        "ENV LANGFLOW_AUTO_LOGIN=true",
        "ENV LANGFLOW_AUTO_LOGIN true",
        'ENV LANGFLOW_HOST=0.0.0.0 \\\n    LANGFLOW_AUTO_LOGIN="true"',
    ):
        findings = _run(tmp_path, "Dockerfile", f"FROM langflowai/langflow\n{line}\n")
        assert [f.rule for f in findings] == [_RULE], line
        assert findings[0].severity == "medium"


def test_dockerfile_false_and_comment_silent(tmp_path: Path) -> None:
    text = "FROM langflowai/langflow\nENV LANGFLOW_AUTO_LOGIN=false\n# ENV LANGFLOW_AUTO_LOGIN=true\n"
    assert _run(tmp_path, "Dockerfile", text) == []


def test_env_file_fires_and_false_silent(tmp_path: Path) -> None:
    assert [f.rule for f in _run(tmp_path / "a", ".env", "LANGFLOW_AUTO_LOGIN=true\n")] == [_RULE]
    prod = _run(tmp_path / "b", "deploy/.env.production", "export LANGFLOW_AUTO_LOGIN=True\n")
    assert [f.rule for f in prod] == [_RULE]
    assert _run(tmp_path / "c", ".env", "LANGFLOW_AUTO_LOGIN=false\n") == []
    assert _run(tmp_path / "d", ".env", "# LANGFLOW_AUTO_LOGIN=true\n") == []


def test_env_example_is_low_review_signal(tmp_path: Path) -> None:
    findings = _run(tmp_path, ".env.example", "LANGFLOW_AUTO_LOGIN=true\n")
    assert [f.rule for f in findings] == [_TEMPLATE]
    assert findings[0].severity == "low"
    assert _is_review_finding(findings[0])
    assert "template" in findings[0].message


def test_k8s_env_name_value_pair_fires(tmp_path: Path) -> None:
    text = (
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n"
        "        - name: langflow\n          image: langflowai/langflow\n          env:\n"
        "            - name: LANGFLOW_AUTO_LOGIN\n              value: \"true\"\n"
    )
    findings = _run(tmp_path, "k8s/deploy.yaml", text)
    assert [f.rule for f in findings] == [_RULE]
    assert findings[0].severity == "medium"
    assert _run(tmp_path, "k8s/deploy.yaml", text.replace('"true"', '"false"')) == []


def test_helm_values_mapping_fires(tmp_path: Path) -> None:
    text = 'langflow:\n  env:\n    LANGFLOW_AUTO_LOGIN: "true"\n'
    assert [f.rule for f in _run(tmp_path, "charts/values.yaml", text)] == [_RULE]
    assert _run(tmp_path, "charts/values.yaml", text.replace('"true"', '"false"')) == []
