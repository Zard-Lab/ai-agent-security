"""Tests for LitellmProxyConfigGuard: planted violation + FP-bait per rule."""
from __future__ import annotations

import pytest

from agentsec.guards.litellm_proxy_config import LitellmProxyConfigGuard
from tests.guards._common import *  # noqa: F401,F403

_CRED = "litellm-proxy-config/hardcoded-credential"
_HTTP = "litellm-proxy-config/cleartext-api-base"


def _prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"python"}, python_dirs=["."])


def _run(tmp_path: Path, text: str, name: str = "litellm_config.yaml") -> list:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return LitellmProxyConfigGuard().run(tmp_path, _prof(tmp_path))


def _cfg(params: str, extra: str = "") -> str:
    return (
        "model_list:\n"
        "  - model_name: gpt-4o\n"
        "    litellm_params:\n"
        "      model: openai/gpt-4o\n"
        f"{params}"
        f"{extra}"
    )


def _rules(findings: list) -> set[str]:
    return {f.rule for f in findings}


# ── hardcoded-credential ─────────────────────────────────────────────────

def test_literal_api_key_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _cfg("      api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n"))
    hit = next(f for f in findings if f.rule == _CRED)
    assert hit.severity == "high"
    assert hit.location == "litellm_config.yaml:5"


def test_literal_master_key_and_salt_key_fire(tmp_path: Path) -> None:
    text = _cfg("", "general_settings:\n  master_key: Zp4Rt8Kw3NvB6mLq9XeS2uCa\n  salt_key: 'Qv7Lm2Xp9Rs4Td8WcN1bYh3K'\n")
    findings = [f for f in _run(tmp_path, text) if f.rule == _CRED]
    assert len(findings) == 2


@pytest.mark.parametrize("line", [
    '      api_key: "k9Qz7vLm2XpR8sTd4WcN1bYh"',
    "      aws_secret_access_key: k9Qz7vLm2XpR8sTd4WcN1bYh",
    "      vertex_ai_token: k9Qz7vLm2XpR8sTd4WcN1bYh",
    "      client_secret_key: k9Qz7vLm2XpR8sTd4WcN1bYh   # trailing comment",
])
def test_credential_key_variants_fire(tmp_path: Path, line: str) -> None:
    assert _CRED in _rules(_run(tmp_path, _cfg(line + "\n")))


def test_nested_environment_variables_block_fires(tmp_path: Path) -> None:
    """Bypass: the secret sits in `environment_variables`, not `litellm_params`."""
    text = _cfg("", "environment_variables:\n  OPENAI_API_KEY: k9Qz7vLm2XpR8sTd4WcN1bYh\n")
    assert _CRED in _rules(_run(tmp_path, text))


@pytest.mark.parametrize("line", [
    "      api_key: os.environ/OPENAI_API_KEY",
    "      api_key: 'os.environ/OPENAI_API_KEY'",
    "      api_key: aws_secret_manager/openai-key-entry",
    "      api_key: ${OPENAI_API_KEY}",
    "      api_key: <your-key-here>",
    "      api_key: fake-key",
    "      api_key: sk-1234",
    "      api_key: your-api-key-goes-here",
    "      api_key: changeme-changeme",
    "      api_key: xxxxxxxxxxxxxxxxxxxx",
    "      api_key: ''",
    "      api_key:",
    "      key_file: /etc/secrets/key.json",
    "      api_version: 2024-02-15-preview",
])
def test_reference_or_placeholder_is_safe(tmp_path: Path, line: str) -> None:
    """FP-bait: env references, secret-manager references, templating, placeholders, short docs
    values, empty values, and key-NAME fields."""
    assert _CRED not in _rules(_run(tmp_path, _cfg(line + "\n")))


def test_key_outside_litellm_scopes_is_safe(tmp_path: Path) -> None:
    """A `*_key` under an unrelated top-level block (a router setting) is not a credential."""
    text = _cfg("", "router_settings:\n  cache_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n")
    assert _CRED not in _rules(_run(tmp_path, text))


def test_non_litellm_yaml_is_safe(tmp_path: Path) -> None:
    """The structural gate: no top-level `model_list` + `litellm_params`, no findings."""
    text = "service:\n  api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\nmodels:\n  litellm_params:\n    api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n"
    assert _run(tmp_path, text) == []


def test_comment_only_secret_is_safe(tmp_path: Path) -> None:
    text = _cfg("      # api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n      api_key: os.environ/OPENAI_API_KEY\n")
    assert _run(tmp_path, text) == []


def test_credential_under_test_path_is_downgraded(tmp_path: Path) -> None:
    findings = _run(tmp_path, _cfg("      api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n"), name="tests/fixtures/litellm.yaml")
    assert next(f for f in findings if f.rule == _CRED).severity == "medium"


# ── cleartext-api-base ───────────────────────────────────────────────────

@pytest.mark.parametrize("base", [
    "http://api.remote-llm.example.org/v1",
    "http://llm.remote-host.net:8000",
    "http://8.8.8.8/v1",
    '"http://api.remote-llm.example.org/v1"',
])
def test_cleartext_remote_api_base_fires(tmp_path: Path, base: str) -> None:
    findings = _run(tmp_path, _cfg(f"      api_base: {base}\n"))
    hit = next(f for f in findings if f.rule == _HTTP)
    assert hit.severity == "medium"


@pytest.mark.parametrize("base", [
    "https://api.openai.com/v1",
    "http://localhost:11434",
    "http://127.0.0.1:8000/v1",
    "http://0.0.0.0:4000",
    "http://[::1]:8000",
    "http://ollama:11434",
    "http://host.docker.internal:11434",
    "http://10.0.3.7:8000/v1",
    "http://192.168.1.20:8000",
    "http://llm.default.svc.cluster.local:8000",
    "http://gpu-box.local:8000",
    "os.environ/LLM_API_BASE",
    "http://${LLM_HOST}/v1",
])
def test_internal_or_https_api_base_is_safe(tmp_path: Path, base: str) -> None:
    """FP-bait: https, loopback, compose service names, private ranges, internal DNS suffixes and
    env references are ordinary."""
    assert _HTTP not in _rules(_run(tmp_path, _cfg(f"      api_base: {base}\n")))


def test_api_base_outside_litellm_params_is_safe(tmp_path: Path) -> None:
    text = _cfg("", "general_settings:\n  api_base: http://api.remote-llm.example.org/v1\n")
    assert _HTTP not in _rules(_run(tmp_path, text))


# ── pragma / yml / plumbing ──────────────────────────────────────────────

def test_pragma_suppresses(tmp_path: Path) -> None:
    text = "# security: allow-litellm-proxy-config\n" + _cfg("      api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n")
    assert _run(tmp_path, text) == []


def test_pragma_quoted_in_a_scalar_does_not_suppress(tmp_path: Path) -> None:
    text = _cfg("      api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n", "note: 'security: allow-litellm-proxy-config'\n")
    assert _CRED in _rules(_run(tmp_path, text))


def test_yml_extension_is_scanned(tmp_path: Path) -> None:
    assert _CRED in _rules(_run(tmp_path, _cfg("      api_key: k9Qz7vLm2XpR8sTd4WcN1bYh\n"), name="proxy/config.yml"))


def test_guard_applies_universally(tmp_path: Path) -> None:
    assert LitellmProxyConfigGuard().applies(mkprofile(tmp_path, features=set()))
