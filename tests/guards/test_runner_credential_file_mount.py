"""Tests for the runner-credential-file-mount guard (#1195 RT003)."""
from __future__ import annotations

import pytest

from agentsec.findings import Finding, _is_review_finding
from agentsec.guards.compose_sensitive_host_mount import ComposeSensitiveHostMountGuard
from agentsec.guards.compose_writable_host_root_mount import ComposeWritableHostRootMountGuard
from agentsec.guards.runner_credential_file_mount import RunnerCredentialFileMountGuard, _credential_shape
from tests.guards._common import *  # noqa: F401,F403

_MOUNT = "runner-credential-file-mount/credential-mount"
_P_MOUNT = "runner-credential-file-mount/probable-credential-mount"
_ALIAS = "runner-credential-file-mount/unread-alias"
_PRAGMA = "# security: allow-runner-credential-file-mount"

# Archon's upstream agent server (coleam00/Archon, `dev`, read 2026-12-21), built locally from a
# Dockerfile carrying Archon's OCI source label, with credential mounts a self-hoster adds.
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
    return RunnerCredentialFileMountGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))


def _runner(volume_lines: str, extra: str = "") -> str:
    return f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}{extra}    volumes:\n{volume_lines}"


def _rules(findings: list[Finding]) -> list[tuple[str, str]]:
    return [(f.rule, f.severity) for f in findings]


# --- fires -------------------------------------------------------------------------------------


def test_runner_credential_mounts_fire_high_and_read_only_medium(tmp_path: Path) -> None:
    """The Archon-built runner: a writable key mount is HIGH, a `:ro` one MEDIUM; both name the reason."""
    compose = (
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    image: archon\n"
        "    volumes:\n"
        "      - archon_data:/home/appuser\n"
        "      - ~/.ssh:/home/appuser/.ssh:ro\n"
        "      - ./gcp-service-account.json:/secrets/sa.json\n"
        "  postgres:\n"
        "    image: postgres:17-alpine\n"
        "    volumes:\n"
        "      - ./.env:/run/pg.env\n"
        "volumes:\n"
        "  archon_data:\n"
    )
    findings = _run(tmp_path, compose, {"Dockerfile": _ARCHON_DOCKERFILE})
    assert _rules(findings) == [(_MOUNT, "medium"), (_MOUNT, "high")]
    ro, rw = findings
    assert ro.location.endswith("docker-compose.yml:7")
    assert rw.location.endswith("docker-compose.yml:8")
    assert "SSH key directory" in ro.message and "Read-only" in ro.message
    assert "service-account" in rw.message and "writable" in rw.message
    assert all("coleam00/archon" in f.message for f in findings)  # the marker's reason is quoted
    assert not any(_is_review_finding(f) for f in findings)


@pytest.mark.parametrize(
    "volume",
    [
        "      - ./id_rsa:/root/.ssh/id_rsa\n",
        "      - ./keys/deploy_ed25519:/root/.ssh/id_ed25519\n",
        "      - ~/.aws:/root/.aws\n",
        "      - ${HOME}/.kube:/root/.kube\n",
        "      - $HOME/.gnupg:/root/.gnupg\n",
        "      - ${KEYS_DIR:-~/.ssh}:/root/.ssh\n",
        "      - ~/.config/gh:/root/.config/gh\n",
        "      - ~/.config/gcloud:/root/.config/gcloud\n",
        "      - ~/.docker:/root/.docker\n",
        "      - ~:/host-home\n",
        "      - /Users/dev:/host-home\n",
        "      - ./.env:/app/.env\n",
        "      - ./.env.production:/app/.env\n",
        "      - ./config/prod.env:/app/prod.env\n",
        "      - ./certs/server.key:/certs/server.key\n",
        "      - ./tls/privkey.pem:/tls/privkey.pem\n",
        "      - ./signing.p12:/run/signing.p12\n",
        "      - ./AuthKey_ABC.p8:/run/key.p8\n",
        "      - ./credentials.json:/app/credentials.json\n",
        "      - ./client_secret_123.json:/app/client.json\n",
        "      - ./kubeconfig:/root/.kube/config\n",
        "      - ./.npmrc:/root/.npmrc\n",
        "      - ./.pypirc:/root/.pypirc\n",
        "      - ./secrets:/run/secrets\n",
        "      - ./github_token:/run/token\n",
        "      - \"./id_rsa:/root/.ssh/id_rsa\"\n",
        "      - type: bind\n        source: ~/.ssh\n        target: /root/.ssh\n",
        "      - {type: bind, source: ./.env, target: /app/.env}\n",
    ],
)
def test_a_credential_shaped_host_path_fires_on_a_runner(tmp_path: Path, volume: str) -> None:
    findings = _run(tmp_path, _runner(volume))
    assert _rules(findings) == [(_MOUNT, "high")], volume
    assert findings[0].location.endswith("docker-compose.yml:7")


def test_git_credential_store_mount_fires(tmp_path: Path) -> None:
    # Built at run time: the literal store name would read as a credential-path reference in this file.
    store = "." + "git-credentials"
    findings = _run(tmp_path, _runner(f"      - ~/{store}:/root/{store}\n"))
    assert _rules(findings) == [(_MOUNT, "high")]


@pytest.mark.parametrize(
    ("volume", "severity"),
    [
        ("      - ./id_rsa:/root/.ssh/id_rsa:ro\n", "medium"),
        ("      - ./id_rsa:/root/.ssh/id_rsa:ro,z\n", "medium"),
        ("      - ./id_rsa:/root/.ssh/id_rsa:rw\n", "high"),
        ("      - type: bind\n        source: ./id_rsa\n        target: /k\n        read_only: true\n", "medium"),
    ],
)
def test_read_only_lowers_but_never_silences(tmp_path: Path, volume: str, severity: str) -> None:
    assert _rules(_run(tmp_path, _runner(volume))) == [(_MOUNT, severity)]


def test_flow_volume_list_fires_per_credential(tmp_path: Path) -> None:
    compose = _runner("", "").replace(
        "    volumes:\n", "    volumes: [\"./.env:/app/.env\", \"./src:/app/src\", \"~/.aws:/root/.aws:ro\"]\n"
    )
    assert _rules(_run(tmp_path, compose)) == [(_MOUNT, "high"), (_MOUNT, "medium")]


def test_multi_service_only_the_runner_fires(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  agent:\n"
        "    image: ghcr.io/actions/actions-runner:2.321.0\n"
        "    volumes:\n"
        "      - ./.env:/app/.env\n"
        "  web:\n"
        "    image: nginx:1.27\n"
        "    volumes:\n"
        "      - ./tls/privkey.pem:/etc/nginx/key.pem:ro\n"
        "      - ./.env:/app/.env\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_MOUNT, "high")]
    assert findings[0].location.endswith("docker-compose.yml:5")
    assert "Service 'agent'" in findings[0].message


def test_probable_runner_fires_one_step_lower_as_a_review_signal(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  bot:\n"
        "    build: .\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
        "      - ./.env:/app/.env\n"
        "      - ~/.aws:/root/.aws:ro\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_P_MOUNT, "medium"), (_P_MOUNT, "low")]
    assert all(_is_review_finding(f) for f in findings)
    assert all('agentsec.runner: "true"' in f.message for f in findings)
    assert "docker socket" in findings[0].message


def test_a_git_credential_that_makes_the_runner_probable_is_itself_reported(tmp_path: Path) -> None:
    """The documented self-evidence case: capped at MEDIUM and surfaced."""
    compose = "services:\n  bot:\n    build: .\n    volumes:\n      - ~/.ssh:/root/.ssh\n"
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_P_MOUNT, "medium")]
    assert "mounts a git credential" in findings[0].message


# --- stays silent ------------------------------------------------------------------------------


def test_a_non_runner_mounting_credentials_is_silent(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: nginx:1.27\n"
        "    volumes:\n"
        "      - ./tls/privkey.pem:/etc/nginx/key.pem:ro\n"
        "      - ~/.aws:/root/.aws\n"
        "      - ./.env:/app/.env\n"
    )
    assert _run(tmp_path, compose) == []


def test_a_locally_built_llm_app_with_a_service_account_is_not_a_runner_here(tmp_path: Path) -> None:
    """The provider-key signal is off: a Vertex/Bedrock app mounting its key is the ordinary setup."""
    compose = (
        "services:\n"
        "  api:\n"
        "    build: .\n"
        "    environment:\n"
        "      OPENAI_API_KEY: ${OPENAI_API_KEY}\n"
        "    volumes:\n"
        "      - ./gcp-service-account.json:/secrets/sa.json:ro\n"
    )
    assert _run(tmp_path, compose) == []


@pytest.mark.parametrize(
    "volume",
    [
        "      - .:/workspace\n",
        "      - ./src:/app/src\n",
        "      - ./data:/data\n",
        "      - agent_home:/home/agent\n",
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
        "      - ./id_rsa.pub:/root/.ssh/id_rsa.pub:ro\n",
        "      - ./public.key:/keys/public.key:ro\n",
        "      - ./certs/ca.pem:/certs/ca.pem:ro\n",
        "      - ./certs/fullchain.pem:/certs/fullchain.pem:ro\n",
        "      - ./truststore.jks:/app/truststore.jks:ro\n",
        "      - ./.env.example:/app/.env.example\n",
        "      - ./secrets.template.yaml:/app/secrets.yaml\n",
        "      - ./package.json:/app/package.json\n",
        "      - ./tokenizer.json:/models/tokenizer.json\n",
        "      - ~/.gitconfig:/root/.gitconfig:ro\n",
        "      - ./.envrc:/app/.envrc\n",
        "      - ./secret-santa:/app\n",
        "      - ./token-service:/app\n",
        "      - /home/dev/projects/app:/app\n",
        "      # - ./id_rsa:/root/.ssh/id_rsa\n",
        "      - /tmp\n",
        "      - type: volume\n        source: secrets\n        target: /run/secrets\n",
    ],
)
def test_a_runner_mount_that_is_not_a_credential_is_silent(tmp_path: Path, volume: str) -> None:
    assert _run(tmp_path, _runner(volume)) == [], volume


@pytest.mark.parametrize(
    "volume",
    [
        "      - /home/dev/.ssh:/root/.ssh\n",
        "      - /home/dev/.aws:/root/.aws:ro\n",
        "      - /home/dev:/host-home\n",
        "      - /root/.ssh:/root/.ssh\n",
        "      - /root/.docker:/root/.docker:ro\n",
    ],
)
def test_a_mount_a_sibling_guard_reports_is_left_to_it(tmp_path: Path, volume: str) -> None:
    """Border (Rule 1): the sibling fires on the same line, this guard stays silent there."""
    compose = _runner(volume)
    assert _run(tmp_path, compose) == []
    profile = mkprofile(tmp_path, features={"docker"})
    sibling = [
        *ComposeSensitiveHostMountGuard().run(tmp_path, profile),
        *ComposeWritableHostRootMountGuard().run(tmp_path, profile),
    ]
    assert [f.location.rsplit(":", 1)[1] for f in sibling] == ["7"], volume


def test_a_sibling_pragma_does_not_resurface_the_mount_under_this_id(tmp_path: Path) -> None:
    compose = _runner("      - /home/dev/.ssh:/root/.ssh\n") + "# security: allow-sensitive-host-mount\n"
    assert _run(tmp_path, compose) == []


def test_a_mount_only_this_guard_reads_still_fires_beside_a_sibling_hit(tmp_path: Path) -> None:
    """The long syntax is not the sibling's: the same host path fires here when the sibling is silent."""
    compose = _runner(
        "      - /home/dev/.ssh:/root/.ssh\n"
        "      - type: bind\n        source: /home/dev/.aws\n        target: /root/.aws\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_MOUNT, "high")]
    assert findings[0].location.endswith("docker-compose.yml:8")


def test_dev_compose_file_is_skipped(tmp_path: Path) -> None:
    assert _run(tmp_path, _runner("      - ./.env:/app/.env\n"), name="docker-compose.dev.yml") == []


def test_pragma_silences_the_file_and_a_quoted_one_does_not(tmp_path: Path) -> None:
    body = _runner("      - ./.env:/app/.env\n")
    assert _run(tmp_path, f"{_PRAGMA}\n{body}") == []
    quoted = body.replace("    image: alpine:3\n", f'    image: alpine:3\n    command: ["echo", "{_PRAGMA}"]\n')
    assert _rules(_run(tmp_path, quoted)) == [(_MOUNT, "high")]


def test_applies_only_with_docker(tmp_path: Path) -> None:
    guard = RunnerCredentialFileMountGuard()
    assert guard.applies(mkprofile(tmp_path, features={"docker"}))
    assert not guard.applies(mkprofile(tmp_path, features={"python"}))


# --- aliases -----------------------------------------------------------------------------------


def test_an_aliased_volume_list_on_a_runner_is_reported_as_unread(tmp_path: Path) -> None:
    compose = (
        "x-vols: &vols\n"
        "  - ~/.ssh:/root/.ssh\n"
        "services:\n"
        "  agent:\n"
        "    image: alpine:3\n"
        f"{_LABELLED}"
        "    volumes: *vols\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_ALIAS, "low")]
    assert "*vols" in findings[0].message
    assert _is_review_finding(findings[0])


@pytest.mark.parametrize(
    "aliased",
    [
        "    volumes:\n      - *keys\n",
        "    volumes:\n    - *keys\n",
        "    <<: *keys\n",
    ],
)
def test_every_alias_that_can_add_a_mount_is_reported(tmp_path: Path, aliased: str) -> None:
    compose = f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}{aliased}"
    assert _rules(_run(tmp_path, compose)) == [(_ALIAS, "low")], aliased


def test_an_alias_that_cannot_add_a_mount_is_silent(tmp_path: Path) -> None:
    compose = _runner("      - ./src:/app/src\n", "    logging: *default-logging\n    environment: *env\n")
    assert _run(tmp_path, compose) == []


# --- the classifier ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("${HOME:-/home/x}", "a whole home directory"),
        ("${HOME:-/home/x}/.aws/credentials", "the AWS CLI credentials directory"),
        ("C:\\Users\\me\\.ssh", "the SSH key directory"),
        ("~/.config", "a home .config directory"),
        ("./certs/cert-key.pem", "a private key or keystore"),
        ("/Users/dev/projects/app", None),
        ("..", None),
        ("./secrets.yaml", "a credentials file"),
        ("./config/db-credentials.yml", "a credentials file"),
        ("./secret_key.txt", "a credentials file"),
        ("./.token", "a credentials file"),
        ("", None),
    ],
)
def test_credential_shape_edges(source: str, expected: str | None) -> None:
    got = _credential_shape(source)
    assert (got is None) if expected is None else (got is not None and got.startswith(expected)), got


# --- round-1 review: source trees are code, not credentials (M1), pinned vocabulary (L1) ---------


@pytest.mark.parametrize(
    "volume",
    [
        "      - ./src/secrets:/app/secrets\n",
        "      - ./src/secrets/loader.py:/app/loader.py\n",
        "      - ./docs/secrets/README.md:/app/README.md\n",
        "      - ./src/token.py:/app/token.py\n",
        "      - ./auth/token.go:/app/token.go\n",
        "      - ./src/credentials.py:/app/credentials.py\n",
        "      - ./pkg/secrets.go:/app/secrets.go\n",
        "      - ./lib/credentials:/app/lib/credentials\n",
        "      - ./tests/secrets:/app/tests/secrets\n",
    ],
)
def test_source_code_named_like_a_secret_is_silent(tmp_path: Path, volume: str) -> None:
    assert _run(tmp_path, _runner(volume)) == [], volume


@pytest.mark.parametrize(
    "volume",
    [
        "      - ./secrets:/run/secrets\n",
        "      - ./secrets/gh.json:/run/gh.json\n",
        "      - ./deploy/secrets:/run/secrets\n",
        "      - ./config/credentials:/run/credentials\n",
        "      - ./token.txt:/run/token\n",
        "      - ./src/.env:/app/.env\n",
        "      - ./src/certs/server.key:/certs/server.key\n",
    ],
)
def test_a_secrets_store_still_fires_beside_the_source_exemption(tmp_path: Path, volume: str) -> None:
    """Narrowing check (Rule 1): the source exemption keys on extensions and source-tree parents only."""
    assert _rules(_run(tmp_path, _runner(volume))) == [(_MOUNT, "high")], volume


@pytest.mark.parametrize(
    "volume",
    [
        "      - ~/.ssh/known_hosts:/root/.ssh/known_hosts:ro\n",
        "      - ~/.ssh/config:/root/.ssh/config:ro\n",
        "      - ./tls/server.pem:/etc/tls/server.pem:ro\n",
    ],
)
def test_documented_vocabulary_choices_fire(tmp_path: Path, volume: str) -> None:
    """Pinned on purpose: anything under `.ssh`, and a `.pem` not named as a certificate, are credentials."""
    assert _rules(_run(tmp_path, _runner(volume))) == [(_MOUNT, "medium")], volume


def test_only_a_proven_runner_is_called_one_in_the_message(tmp_path: Path) -> None:
    proven = _run(tmp_path, _runner("      - ./.env:/app/.env\n"))[0]
    assert "Service 'agent' runs code it did not ship" in proven.message
    probable = _run(
        tmp_path,
        "services:\n  bot:\n    build: .\n    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n      - ./.env:/app/.env\n",
    )[0]
    assert "Service 'bot' looks like it runs code it did not ship" in probable.message


# --- round-2 review: the exemptions only ever silence a generic name -----------------------------

# Every specific credential shape the classifier knows. None of them is a "generic" name.
_SPECIFIC_SHAPES = [
    ".env", ".env.production", "prod.env", "secrets.env.sh", "id_rsa", "deploy_ed25519", "server.key",
    "privkey.pem", "signing.p12", "AuthKey_X.p8", "kubeconfig", ".npmrc", ".pypirc", ".netrc",
    "gcp-service-account.json", "client_secret_1.json", "key.json",
]
# Prefixes the source exemptions look at: relative source trees, a secrets dir inside one, and host
# checkout roots, where `src` is not the project's source tree.
_SOURCE_PREFIXES = [
    "./", "./src/", "./lib/", "./tests/", "./docs/", "./internal/", "./src/secrets/", "./src/credentials/",
    "~/src/app/", "${HOME}/src/app/", "/home/dev/src/app/", "/opt/lib/app/",
]


@pytest.mark.parametrize("prefix", _SOURCE_PREFIXES)
@pytest.mark.parametrize("name", _SPECIFIC_SHAPES)
def test_the_exemptions_never_silence_a_specific_shape(prefix: str, name: str) -> None:
    """The invariant both exemptions keep: only a generic name can be silenced, never a specific shape."""
    assert _credential_shape(prefix + name) is not None, prefix + name


@pytest.mark.parametrize(
    "source",
    [
        "~/src/app/secrets",
        "${HOME}/src/app/secrets",
        "/home/dev/docs/secrets",
        "./src/secrets/gh.json",
        "./test/secrets/prod.json",
        "./packages/secrets/gh_token",
        "./src/github_token",
        "./src/token.txt",
        "./src/db-credentials.json",
        "/opt/lib/app/token",
        "./aws-credentials.sh",
        "./creds.sh",
        "~/.ssh/known_hosts.c",
    ],
)
def test_a_generic_name_outside_the_package_exemption_still_fires(tmp_path: Path, source: str) -> None:
    """Narrowing check (Rule 1): a host checkout's `src`, a file inside a `secrets/` dir, a name that is
    not exactly a generic package name, and shell files are not exempt."""
    assert _credential_shape(source) is not None, source
    assert _rules(_run(tmp_path, _runner(f"      - {source}:/run/x\n"))) == [(_MOUNT, "high")], source


def test_an_unreadable_sibling_anchor_defers_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A sibling finding with no line number in its location gives a duplicate, never a crash or a miss."""
    def scan(self: object, text: str, location: str) -> list[Finding]:
        return [Finding(check_id="x", severity="high", title="x", location="no-line", message="x")]

    monkeypatch.setattr(ComposeSensitiveHostMountGuard, "_scan", scan)
    assert _rules(_run(tmp_path, _runner("      - ./.env:/app/.env\n"))) == [(_MOUNT, "high")]


# --- #1286: a locally built docker-socket proxy is not a probable runner -------------------------

_PROXY_COMPOSE = (
    "services:\n"
    "  docker-proxy:\n"
    "    build:\n      context: ./proxy\n"
    "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n      - ./.env:/app/.env\n"
)


@pytest.mark.parametrize(
    ("base", "expected"),
    [
        ("tecnativa/docker-socket-proxy:v0.4.2", []),
        ("python:3.12", [(_P_MOUNT, "medium")]),  # narrowing check: any other base stays probable
    ],
)
def test_a_socket_proxy_build_is_not_a_probable_runner(
    tmp_path: Path, base: str, expected: list[tuple[str, str]]
) -> None:
    (tmp_path / "proxy").mkdir()
    assert _rules(_run(tmp_path, _PROXY_COMPOSE, {"proxy/Dockerfile": f"FROM {base}\n"})) == expected


# --- #1284/#1285 review: agent CLI login stores, Compose secrets ----------------------------------

_SECRET = "runner-credential-file-mount/compose-secret"


@pytest.mark.parametrize(
    ("volume", "label"),
    [
        ("      - ~/.claude:/home/agent/.claude:ro\n", "the Claude Code login store"),
        ("      - ~/.claude.json:/home/agent/.claude.json:ro\n", "the Claude Code account file"),
        ("      - ~/.claude/.credentials.json:/home/agent/.claude/.credentials.json:ro\n",
         "the Claude Code login store"),
        ("      - $HOME/.codex:/root/.codex:ro\n", "the Codex CLI login store"),
        ("      - ${HOME}/.gemini:/root/.gemini:ro\n", "the Gemini CLI login store"),
        ("      - ~/.copilot:/home/agent/.copilot:ro\n", "the GitHub Copilot CLI login store"),
        ("      - /Users/dev/.copilot/config.json:/root/.copilot/config.json:ro\n",
         "the GitHub Copilot CLI login store"),
        ("      - ~/.local/share/opencode:/root/.local/share/opencode:ro\n", "the OpenCode login store"),
        ("      - $HOME/.local/share/opencode/auth.json:/root/.local/share/opencode/auth.json:ro\n",
         "the OpenCode login store"),
        ("      - ${CLAUDE_DIR:-~/.claude}:/home/agent/.claude:ro\n", "the Claude Code login store"),
        ("      - ~/.config/github-copilot:/root/.config/github-copilot:ro\n", "the GitHub Copilot login store"),
        ("      - /home/dev/.claude:/home/agent/.claude:ro\n", "the Claude Code login store"),
        ("      - /home/dev/.claude.json:/home/agent/.claude.json:ro\n", "the Claude Code account file"),
        ("      - /Users/dev/.codex:/root/.codex:ro\n", "the Codex CLI login store"),
        ("      - /home/dev/.config/github-copilot:/root/.config/github-copilot:ro\n",
         "the GitHub Copilot login store"),
        # `/root/...` in the short syntax is the writable-root sibling's; the long syntax is only read here.
        ("      - type: bind\n        source: /root/.claude\n        target: /root/.claude\n"
         "        read_only: true\n", "the Claude Code login store"),
        ("      - type: bind\n        source: /root/.claude.json\n        target: /root/.claude.json\n"
         "        read_only: true\n", "the Claude Code account file"),
    ],
)
def test_an_agent_cli_login_store_fires_even_read_only(tmp_path: Path, volume: str, label: str) -> None:
    """Mounting a login store `:ro` is how a container is handed a subscription login: it still fires."""
    findings = _run(tmp_path, _runner(volume))
    assert _rules(findings) == [(_MOUNT, "medium")], volume
    assert label in findings[0].message, findings[0].message
    assert findings[0].location.endswith("docker-compose.yml:7")


def test_a_writable_login_store_is_high(tmp_path: Path) -> None:
    findings = _run(tmp_path, _runner("      - ~/.claude:/home/agent/.claude\n"))
    assert _rules(findings) == [(_MOUNT, "high")]


@pytest.mark.parametrize(
    "volume",
    [
        "      - ~/.claudeX:/home/agent/.claudeX:ro\n",
        "      - ~/.claude-backup-notes:/notes:ro\n",
        "      - ~/.claude.json.d:/notes:ro\n",
        "      - ~/.codex-notes:/notes:ro\n",
        "      - ~/.gemini_cache:/cache\n",
        "      - ~/claude:/app\n",
        "      - ~/projects/claude:/app\n",
        "      - ~/src/app/.claude:/app/.claude:ro\n",
        "      - ./.claude:/app/.claude:ro\n",
        "      - ./.gemini:/app/.gemini:ro\n",
        "      - ./.codex:/app/.codex:ro\n",
        "      - ./claude.json:/app/claude.json:ro\n",
        "      - ~/.config/github-copilot-themes:/themes:ro\n",
        "      - ./.config/github-copilot-themes:/themes:ro\n",
        "      - ~/.config/claude:/cfg:ro\n",
        "      - ~/.copilot-notes:/notes:ro\n",
        "      - ./.copilot:/app/.copilot:ro\n",
        "      - ~/.local/share/opencode-themes:/themes:ro\n",
        "      - ~/.local/share:/data:ro\n",
        "      - ./.local/share/opencode:/data:ro\n",
        "      - ~/src/app/.local/share/opencode:/data:ro\n",
    ],
)
def test_a_path_that_only_names_an_agent_is_not_a_login_store(tmp_path: Path, volume: str) -> None:
    """FP-bait: only the exact store name, directly under a home directory, is a login store."""
    assert _run(tmp_path, _runner(volume)) == [], volume


def test_a_non_runner_mounting_a_login_store_or_using_secrets_is_silent(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: nginx:1.27\n"
        "    volumes:\n"
        "      - ~/.claude:/root/.claude:ro\n"
        "      - ~/.claude.json:/root/.claude.json\n"
        "      - ~/.config/github-copilot:/root/.config/github-copilot\n"
        "    secrets:\n"
        "      - gh_token\n"
        "      - source: npm_token\n"
        "secrets:\n"
        "  gh_token:\n"
        "    file: ./gh_token.txt\n"
        "  npm_token:\n"
        "    environment: NPM_TOKEN\n"
    )
    assert _run(tmp_path, compose) == []


def _secret_runner(service_secrets: str, top: str = "") -> str:
    return f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}{service_secrets}{top}"


_TOP_FILE = "secrets:\n  gh_token:\n    file: ./gh_token.txt\n  npm_token:\n    environment: NPM_TOKEN\n"


def test_a_runner_given_a_compose_secret_fires_short_form(tmp_path: Path) -> None:
    findings = _run(tmp_path, _secret_runner("    secrets:\n      - gh_token\n", _TOP_FILE))
    assert _rules(findings) == [(_SECRET, "medium")]
    f = findings[0]
    assert f.location.endswith("docker-compose.yml:7")
    assert "the host file `./gh_token.txt`" in f.message
    assert "`/run/secrets/gh_token`" in f.message
    assert "agentsec.runner" in f.message  # the marker's reason is quoted
    assert not _is_review_finding(f)


def test_a_runner_given_a_compose_secret_fires_long_form(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        _secret_runner(
            "    secrets:\n      - source: gh_token\n        target: github\n"
            "      - source: npm_token\n        target: /etc/npm/token\n",
            _TOP_FILE,
        ),
    )
    assert _rules(findings) == [(_SECRET, "medium"), (_SECRET, "medium")]
    gh, npm = findings
    assert gh.location.endswith("docker-compose.yml:7") and npm.location.endswith("docker-compose.yml:9")
    assert "`/run/secrets/github`" in gh.message
    assert "the variable `NPM_TOKEN`" in npm.message and "`/etc/npm/token`" in npm.message


@pytest.mark.parametrize(
    ("service_secrets", "names"),
    [
        ("    secrets: [gh_token, npm_token]\n", ["gh_token", "npm_token"]),
        ("    secrets:\n      - {source: gh_token, target: gh}\n", ["gh_token"]),
        ('    secrets:\n      - "gh_token"\n', ["gh_token"]),
        ("    secrets:\n    - gh_token\n", ["gh_token"]),
        ("    secrets:\n      -\n        source: gh_token\n", ["gh_token"]),
    ],
)
def test_every_compose_secret_syntax_fires(tmp_path: Path, service_secrets: str, names: list[str]) -> None:
    findings = _run(tmp_path, _secret_runner(service_secrets, _TOP_FILE))
    assert [f.rule for f in findings] == [_SECRET] * len(names), service_secrets
    assert all(f"Compose secret `{n}`" in f.message for f, n in zip(findings, names, strict=True))


@pytest.mark.parametrize(
    ("top", "origin"),
    [
        ("secrets:\n  gh_token:\n    file: ./gh_token.txt\n", "the host file `./gh_token.txt`"),
        ("secrets:\n  gh_token: {file: ./gh_token.txt}\n", "the host file `./gh_token.txt`"),
        ("secrets:\n  gh_token:\n    environment: GH_TOKEN\n", "the variable `GH_TOKEN`"),
        ("secrets:\n  gh_token:\n    external: true\n", "an external secret"),
        ("secrets:\n  gh_token:\n    external:\n      name: prod_gh\n", "an external secret"),
        ("secrets:\n  other:\n    file: ./other.txt\n", "not defined in this file"),
        ("", "not defined in this file"),
    ],
)
def test_every_secret_source_fires_and_is_named(tmp_path: Path, top: str, origin: str) -> None:
    """The documented choice: file-, environment- and external-backed secrets all fire."""
    findings = _run(tmp_path, _secret_runner("    secrets:\n      - gh_token\n", top))
    assert _rules(findings) == [(_SECRET, "medium")], top
    assert origin in findings[0].message, findings[0].message


def test_a_runner_without_runtime_secrets_is_silent(tmp_path: Path) -> None:
    """FP-bait: top-level secrets the runner does not list, and `build:`'s build-time secrets."""
    compose = (
        "services:\n"
        "  agent:\n"
        "    image: alpine:3\n"
        f"{_LABELLED}"
        "    build:\n"
        "      context: .\n"
        "      secrets:\n"
        "        - npm_token\n"
        "  web:\n"
        "    image: nginx:1.27\n"
        "    secrets:\n"
        "      - gh_token\n"
        f"{_TOP_FILE}"
    )
    assert _run(tmp_path, compose) == []


def test_a_probable_runner_secret_is_not_read(tmp_path: Path) -> None:
    """Documented scope: the probable tier reads `volumes:` only."""
    compose = (
        "services:\n  bot:\n    build: .\n    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
        "    secrets:\n      - gh_token\n"
        f"{_TOP_FILE}"
    )
    assert _run(tmp_path, compose) == []


def test_an_aliased_secret_list_on_a_runner_is_reported_as_unread(tmp_path: Path) -> None:
    compose = "x-sec: &sec\n  - gh_token\n" + _secret_runner("    secrets: *sec\n", _TOP_FILE)
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_ALIAS, "low")]
    assert "*sec" in findings[0].message


def test_pragma_silences_login_store_and_secret_findings(tmp_path: Path) -> None:
    body = (
        _secret_runner("    volumes:\n      - ~/.claude:/root/.claude:ro\n    secrets:\n      - gh_token\n", _TOP_FILE)
    )
    assert _rules(_run(tmp_path, body)) == [(_MOUNT, "medium"), (_SECRET, "medium")]
    assert _run(tmp_path, f"{_PRAGMA}\n{body}") == []
    quoted = body.replace("    image: alpine:3\n", f'    image: alpine:3\n    command: ["echo", "{_PRAGMA}"]\n')
    assert _rules(_run(tmp_path, quoted)) == [(_MOUNT, "medium"), (_SECRET, "medium")]
