"""Tests for the runner-secret-in-env guard (#1195 RT002)."""
from __future__ import annotations

import pytest

from agentsec.findings import Finding, _is_review_finding
from agentsec.guards.compose_credential_env_literal import ComposeCredentialEnvLiteralGuard
from agentsec.guards.runner_secret_in_env import RunnerSecretInEnvGuard
from tests.guards._common import *  # noqa: F401,F403

_ENV = "runner-secret-in-env/interpolated-secret"
_ENV_FILE = "runner-secret-in-env/env-file"
_P_ENV = "runner-secret-in-env/probable-interpolated-secret"
_P_ENV_FILE = "runner-secret-in-env/probable-env-file"
_ALIAS = "runner-secret-in-env/unread-alias"

# Archon's upstream shape (coleam00/Archon, `dev`, read 2026-12-21): the agent server is built locally
# from a Dockerfile carrying Archon's OCI source label, loads `.env`, and shares a network with postgres.
_ARCHON_COMPOSE = (
    "services:\n"
    "  app:\n"
    "    build: .\n"
    "    image: archon\n"
    "    env_file: .env\n"
    "    networks:\n"
    "      - archon-network\n"
    "  postgres:\n"
    "    image: postgres:17-alpine\n"
    "    environment:\n"
    "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n"
    "    networks:\n"
    "      - archon-network\n"
)
_ARCHON_DOCKERFILE = (
    "FROM oven/bun:1.2-slim AS production\n"
    'LABEL org.opencontainers.image.source="https://github.com/coleam00/Archon"\n'
    'CMD ["bun", "run", "start"]\n'
)
_LABELLED = "    labels:\n      agentsec.runner: \"true\"\n"


def _run(
    tmp_path: Path, compose: str, files: dict[str, str] | None = None, name: str = "docker-compose.yml"
) -> list[Finding]:
    (tmp_path / name).write_text(compose, encoding="utf-8")
    for path, text in (files or {}).items():
        (tmp_path / path).write_text(text, encoding="utf-8")
    return RunnerSecretInEnvGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))


def _runner(env_lines: str, extra: str = "") -> str:
    return f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}{extra}    environment:\n{env_lines}"


# --- fires -------------------------------------------------------------------------------------


def test_archon_env_file_fires_high_and_names_the_build_reason(tmp_path: Path) -> None:
    """ITMC's field case: the agent server loads `.env`; postgres (not a runner) stays silent."""
    findings = _run(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": _ARCHON_DOCKERFILE})
    assert [(f.rule, f.severity) for f in findings] == [(_ENV_FILE, "high")]
    hit = findings[0]
    assert hit.location.endswith("docker-compose.yml:5")
    assert "env_file: .env" in hit.message
    assert "coleam00/archon" in hit.message  # the marker's reason is quoted
    assert not _is_review_finding(hit)


@pytest.mark.parametrize(
    "env",
    [
        "      GITHUB_TOKEN: ${GITHUB_TOKEN}\n",
        "      GITHUB_TOKEN: $GITHUB_TOKEN\n",
        "      GITHUB_TOKEN: ${GITHUB_TOKEN:-}\n",
        "      GITHUB_TOKEN: ${GITHUB_TOKEN:?set it}\n",
        "      GITHUB_TOKEN: \"${GITHUB_TOKEN}\"\n",
        "      GITHUB_TOKEN:\n",
        "      - GITHUB_TOKEN\n",
        "      - GITHUB_TOKEN=${GITHUB_TOKEN}\n",
        "      - \"ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}\"\n",
    ],
)
def test_secret_supplied_at_run_time_fires_high(tmp_path: Path, env: str) -> None:
    findings = _run(tmp_path, _runner(env))
    assert [(f.rule, f.severity) for f in findings] == [(_ENV, "high")]
    assert findings[0].location.endswith("docker-compose.yml:7")


def test_flow_environment_fires(tmp_path: Path) -> None:
    findings = _run(tmp_path, _runner("").replace("    environment:\n", "    environment: {CLAUDE_CODE_OAUTH_TOKEN: ${T}}\n"))
    assert [f.rule for f in findings] == [_ENV]


def test_multi_service_only_the_runner_fires(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  web:\n    image: nginx:1\n    environment:\n      API_TOKEN: ${API_TOKEN}\n    env_file: web.env\n"
        f"  agent:\n    image: alpine:3\n{_LABELLED}    environment:\n      API_TOKEN: ${{API_TOKEN}}\n"
    )
    findings = _run(tmp_path, compose)
    assert [f.rule for f in findings] == [_ENV]
    assert "'agent'" in findings[0].message


def test_env_file_list_forms_fire_once_per_file(tmp_path: Path) -> None:
    compose = (
        f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}"
        "    env_file:\n      - .env\n      - path: ./secrets.env\n        required: false\n"
    )
    findings = _run(tmp_path, compose)
    assert [f.rule for f in findings] == [_ENV_FILE, _ENV_FILE]
    assert "./secrets.env" in findings[1].message


def test_a_known_runner_image_fires_without_a_label(tmp_path: Path) -> None:
    compose = "services:\n  r:\n    image: ghcr.io/coleam00/archon:latest\n    env_file: .env\n"
    assert [f.rule for f in _run(tmp_path, compose)] == [_ENV_FILE]


# --- probable tier -----------------------------------------------------------------------------


def test_probable_runner_fires_medium_as_a_review_signal(tmp_path: Path) -> None:
    compose = (
        "services:\n  bot:\n    build: .\n"
        "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    env_file: .env\n    environment:\n      GH_TOKEN: ${GH_TOKEN}\n"
    )
    findings = _run(tmp_path, compose)
    assert sorted((f.rule, f.severity) for f in findings) == [(_P_ENV_FILE, "medium"), (_P_ENV, "medium")]
    assert all(_is_review_finding(f) for f in findings)
    assert all("agentsec.runner" in f.message for f in findings)


def test_a_plain_locally_built_service_is_not_a_probable_runner(tmp_path: Path) -> None:
    """FP-bait: built locally, no command, a secret and an env_file, but nothing runner-shaped."""
    compose = "services:\n  api:\n    build: .\n    env_file: .env\n    environment:\n      DB_PASSWORD: ${DB_PASSWORD}\n"
    assert _run(tmp_path, compose) == []


def test_a_locally_built_llm_app_is_not_a_probable_runner_here(tmp_path: Path) -> None:
    """FP-bait (the flagship's `agent-api`): built locally, holds a provider key and other secrets. The
    probable helper reads that key as runner evidence; here it would be the evidence and the finding."""
    compose = (
        "services:\n  agent-api:\n    build: ./backend\n    environment:\n"
        "      OPENROUTER_API_KEY: ${OPENROUTER_API_KEY}\n      SUPABASE_SERVICE_KEY_TOKEN: ${SB}\n"
        "      JWT_SECRET: ${JWT_SECRET}\n"
    )
    assert _run(tmp_path, compose) == []


@pytest.mark.parametrize(
    "mount", ["/var/run/docker.sock:/var/run/docker.sock", "~/.gitconfig:/home/app/.gitconfig:ro"]
)
def test_a_mount_still_makes_a_provider_key_holder_probable(tmp_path: Path, mount: str) -> None:
    """Narrowing check: dropping the provider-key signal keeps the two mount signals."""
    compose = (
        f"services:\n  agent-api:\n    build: .\n    volumes:\n      - {mount}\n"
        "    environment:\n      OPENAI_API_KEY: ${OPENAI_API_KEY}\n"
    )
    assert [(f.rule, f.severity) for f in _run(tmp_path, compose)] == [(_P_ENV, "medium")]


# --- stays silent ------------------------------------------------------------------------------


def test_a_non_runner_with_secrets_is_silent(tmp_path: Path) -> None:
    """FP-bait: the runner gate. An ordinary app service with an env_file and `${SECRET}`."""
    compose = "services:\n  app:\n    image: node:22\n    env_file: .env\n    environment:\n      JWT_SECRET: ${JWT_SECRET}\n"
    assert _run(tmp_path, compose) == []


@pytest.mark.parametrize(
    "env",
    [
        "      MAX_TOKENS: ${MAX_TOKENS}\n",
        "      OPENAI_MAX_TOKENS: ${OPENAI_MAX_TOKENS}\n",
        "      TOKEN_TTL_MINUTES: ${TTL}\n",
        "      PASSWORD_MIN_LENGTH: ${PW_LEN}\n",
        "      API_KEY_HEADER: ${HDR}\n",
        "      CREDENTIALS_PATH: ${CREDS}\n",
        "      DB_PASSWORD_FILE: ${PW_FILE}\n",
        "      LOG_LEVEL: ${LOG_LEVEL}\n",
        "      ACCESS_TOKEN_EXPIRES_IN: ${EXP}\n",
        "      TOKEN_EXPIRED_AFTER: ${EXP}\n",
        "      TOKEN_TIMEOUTS: ${T}\n",
        "      TOKEN_LIMITS: ${T}\n",
        "      TOKEN_COUNTS: ${T}\n",
        "      TOKEN_SIZES: ${T}\n",
        "      DB_PASSWORD: \"\"\n",
        "      - DB_PASSWORD=\n",
    ],
)
def test_names_and_values_that_are_not_a_secret_are_silent(tmp_path: Path, env: str) -> None:
    assert _run(tmp_path, _runner(env)) == []


@pytest.mark.parametrize(
    "env",
    [
        "      DB_PASSWORD: hunter2\n",
        "      DB_PASSWORD: ${DB_PASSWORD:-hunter2}\n",
        "      - DB_PASSWORD=hunter2\n",
    ],
)
def test_a_literal_is_left_to_the_literal_guard(tmp_path: Path, env: str) -> None:
    """Border FP-bait: one value never carries two rule ids. The literal guard still fires on it."""
    compose = _runner(env)
    assert _run(tmp_path, compose) == []
    literal = ComposeCredentialEnvLiteralGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))
    assert [f.rule for f in literal] == ["compose-credential-env-literal/literal-credential"]


def test_commented_out_env_file_is_silent(tmp_path: Path) -> None:
    compose = f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}    # env_file: .env\n"
    assert _run(tmp_path, compose) == []


def test_dev_compose_file_is_skipped(tmp_path: Path) -> None:
    assert _run(tmp_path, _runner("      GH_TOKEN: ${GH_TOKEN}\n"), name="docker-compose.dev.yml") == []


def test_pragma_silences_the_file_and_a_quoted_one_does_not(tmp_path: Path) -> None:
    body = _runner("      GH_TOKEN: ${GH_TOKEN}\n")
    assert _run(tmp_path, "# security: allow-runner-secret-in-env\n" + body) == []
    quoted = body.replace("image: alpine:3", 'image: alpine:3\n    command: "# security: allow-runner-secret-in-env"')
    assert [f.rule for f in _run(tmp_path, quoted)] == [_ENV]


@pytest.mark.parametrize(
    "name", ["SETTLE_API_KEY", "BATTLE_NET_SECRET", "LITTLE_TOKEN", "AWS_MSK_SECRET"]
)
def test_a_secret_whose_name_only_contains_an_exempt_fragment_still_fires(tmp_path: Path, name: str) -> None:
    """Narrowing check for the name exemptions: they match whole `_` words, so `TTL` inside SETTLE and
    `_MS` inside `_MSK` do not drop a real secret (#1284 round 1, M1)."""
    findings = _run(tmp_path, _runner(f"      {name}: ${{X}}\n"))
    assert [f.rule for f in findings] == [_ENV]


# --- aliases -----------------------------------------------------------------------------------


def test_an_aliased_runner_block_is_reported_as_unread(tmp_path: Path) -> None:
    """A clean result would claim the runner's environment was checked; it was not."""
    compose = (
        "x-env: &env\n  GH_TOKEN: ${GH_TOKEN}\n"
        f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}    environment: *env\n"
    )
    findings = _run(tmp_path, compose)
    assert [(f.rule, f.severity) for f in findings] == [(_ALIAS, "low")]
    assert "*env" in findings[0].message
    assert _is_review_finding(findings[0])


def test_an_aliased_probable_runner_block_is_reported_as_unread(tmp_path: Path) -> None:
    """A probable runner (socket mount) whose environment is aliased must not read as clean (M2)."""
    compose = (
        "x-env: &env\n  GH_TOKEN: ${GH_TOKEN}\n"
        "services:\n  bot:\n    build: .\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    environment: *env\n"
    )
    findings = _run(tmp_path, compose)
    assert [(f.rule, f.severity) for f in findings] == [(_ALIAS, "low")]
    assert "probable runner" in findings[0].message
    assert _is_review_finding(findings[0])


@pytest.mark.parametrize(
    "aliased",
    [
        "    <<: *common\n",
        "    environment:\n      <<: *common\n      LOG_LEVEL: info\n",
        "    env_file: *files\n",
        "    environment:\n      - *one\n",
        "    environment:\n    - *one\n",
        "    env_file:\n    - *files\n",
        "    <<:\n      - *a\n      - *b\n",
    ],
)
def test_every_alias_that_can_reach_the_environment_is_reported(tmp_path: Path, aliased: str) -> None:
    """Still-fires for the alias filter: a merge key, a merge inside `environment:`, an aliased
    `env_file:` and an aliased list entry all make the environment unreadable."""
    compose = f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}{aliased}"
    assert [f.rule for f in _run(tmp_path, compose)] == [_ALIAS]


_OWNERSHIP_BODIES = [
    "    environment:\n      A: 1\n    env_file: .env\n",
    "    environment:\n    - A=1\n    - *one\n    env_file:\n    - .env\n    image: x\n",
    "    env_file:\n      - path: ./a.env\n        required: false\n    logging: *l\n",
    "    environment: {A: 1,\n      B: *b}\n    \"env_file\": [a.env]\n",
    "    command: |\n      echo *x\n    environment:\n      <<: *common\n      # a comment\n      B: 2\n",
    "      environment:\n      - A\n      env_file: x\n",
]


@pytest.mark.parametrize("extra", _OWNERSHIP_BODIES)
def test_alias_ownership_agrees_with_the_env_readers(extra: str) -> None:
    """The invariant the alias filter rests on: the lines it attributes to `environment:`/`env_file:`
    are exactly the lines `_service_key_block` (which the env readers use) reads for those keys."""
    from agentsec.guards.base import _service_key_block, _service_key_owners, iter_compose_services

    body = iter_compose_services(f"services:\n  agent:\n{extra}")[0][2]
    owner = _service_key_owners(body)
    for key in ("environment", "env_file"):
        key_line, _inline, deeper = _service_key_block(body, key)
        expected = set() if key_line is None else {key_line, *(n for n, _, _ in deeper)}
        assert {n for n, k in owner.items() if k == key} == expected, key


def test_an_alias_that_cannot_reach_the_environment_is_silent(tmp_path: Path) -> None:
    """FP-bait (the flagship's docker-proxy): `logging: *default-logging` on a probable runner with no
    secrets. The alias cannot put a variable in the environment, so nothing is unread."""
    compose = (
        "x-logging: &default-logging\n  driver: json-file\n"
        "services:\n  docker-proxy:\n    build:\n      context: ./infra/socket-proxy\n"
        "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
        "    logging: *default-logging\n    deploy: *limits\n"
    )
    assert _run(tmp_path, compose) == []


def test_an_alias_on_a_non_runner_is_silent(tmp_path: Path) -> None:
    compose = "x-env: &env\n  GH_TOKEN: ${GH_TOKEN}\nservices:\n  web:\n    image: nginx:1\n    environment: *env\n"
    assert _run(tmp_path, compose) == []


def test_applies_only_with_docker(tmp_path: Path) -> None:
    assert RunnerSecretInEnvGuard().applies(mkprofile(tmp_path, features={"docker"}))
    assert not RunnerSecretInEnvGuard().applies(mkprofile(tmp_path, features={"python"}))


# --- #1286: a locally built docker-socket proxy is not a probable runner -------------------------

_PROXY_COMPOSE = (
    "services:\n"
    "  docker-proxy:\n"
    "    build:\n      context: ./proxy\n"
    "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
    "    environment:\n      GITHUB_TOKEN: ${GITHUB_TOKEN}\n"
)


@pytest.mark.parametrize(
    ("base", "expected"),
    [
        ("tecnativa/docker-socket-proxy:v0.4.2", []),
        ("python:3.12", [(_P_ENV, "medium")]),  # narrowing check: any other base stays probable
    ],
)
def test_a_socket_proxy_build_is_not_a_probable_runner(
    tmp_path: Path, base: str, expected: list[tuple[str, str]]
) -> None:
    (tmp_path / "proxy").mkdir()
    findings = _run(tmp_path, _PROXY_COMPOSE, {"proxy/Dockerfile": f"FROM {base}\n"})
    assert [(f.rule, f.severity) for f in findings] == expected
