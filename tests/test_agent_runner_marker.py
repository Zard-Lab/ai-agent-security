"""`compose_service_runs_untrusted_code`: the agent-runner marker the runtime-posture rules gate on (#1195)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from agentsec.guards.base import (
    _dockerfile_runner_reason,
    compose_service_probably_runs_untrusted_code,
    compose_service_runs_untrusted_code,
    iter_compose_services,
)
from tests._timing import assert_growth


def _marker(service_yaml: str) -> str | None:
    services = iter_compose_services("services:\n" + service_yaml)
    assert len(services) == 1
    return compose_service_runs_untrusted_code(services[0][2])


@pytest.mark.parametrize(
    "labels",
    [
        '    labels:\n      agentsec.runner: "true"\n',
        "    labels:\n      agentsec.runner: true\n",
        '    labels:\n      - "agentsec.runner=true"\n',
        "    labels:\n      - agentsec.runner=true\n",
        '    labels: ["agentsec.runner=true"]\n',
        '    labels: {agentsec.runner: "true"}\n',
    ],
)
def test_opt_in_label_marks_a_runner(labels: str) -> None:
    assert _marker("  worker:\n    image: myorg/worker:1\n" + labels) == 'label agentsec.runner: "true"'


@pytest.mark.parametrize(
    ("image", "repo"),
    [
        ("myoung34/github-runner:latest", "myoung34/github-runner"),
        ("ghcr.io/actions/actions-runner:2.321.0", "actions/actions-runner"),
        ('"docker.io/gitlab/gitlab-runner@sha256:' + "a" * 64 + '"', "gitlab/gitlab-runner"),
        ("registry.local:5000/buildkite/agent:3", "buildkite/agent"),
        ("ghcr.io/openhands/runtime:0.40-nikolaik", "openhands/runtime"),
    ],
)
def test_known_runner_image_marks_a_runner(image: str, repo: str) -> None:
    assert _marker(f"  runner:\n    image: {image}\n") == f"runner image {repo}"


@pytest.mark.parametrize(
    "command",
    [
        '    command: claude -p "fix the failing tests"\n',
        '    command: ["codex", "exec", "run the suite"]\n',
        "    command:\n      - claude\n      - --dangerously-skip-permissions\n",
        '    entrypoint: ["aider", "--yes"]\n',
    ],
    ids=["inline", "flow-list", "block-list", "entrypoint"],
)
def test_headless_agent_command_marks_a_runner(command: str) -> None:
    reason = _marker("  agent:\n    image: node:22\n" + command)
    assert reason is not None
    assert reason.startswith("headless agent ")


@pytest.mark.parametrize(
    "service",
    [
        # Ordinary services, including the risky-but-not-a-runner shapes other guards already own.
        "  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: ${PW}\n",
        "  api:\n    image: myorg/llm-app:1\n    command: uvicorn app:app\n",
        "  ops:\n    image: docker:27\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        # A look-alike image name, and a bare name that only shares the last segment.
        "  docs:\n    image: myorg/github-runner-docs:1\n",
        "  x:\n    image: actions-runner:latest\n",
        "  y:\n    image: evil.io/foo/actions/actions-runner:1\n",
        # An agent CLI that is not run headless.
        "  cli:\n    image: node:22\n    command: claude --help\n",
        # The label set to false.
        '  w:\n    image: myorg/w:1\n    labels:\n      agentsec.runner: "false"\n',
    ],
)
def test_non_runner_services_are_not_marked(service: str) -> None:
    assert _marker(service) is None


@pytest.mark.parametrize(
    "service",
    [
        "  db:\n    # image: myoung34/github-runner:latest\n    image: postgres:16\n",
        "  app:\n    image: node:22\n    # command: claude -p fix\n    command: npm start\n",
        '  app:\n    image: node:22\n    # labels:\n    #   agentsec.runner: "true"\n',
        '  app:\n    image: node:22\n    labels:\n      tier: web\n      # agentsec.runner: "true"\n',
        "  app:\n    image: node:22\n    command: claude --help  # -p is not passed here\n",
        "  app:\n    image: node:22\n    command:\n      - claude\n      - --help  # --dangerously-skip-permissions\n",
    ],
    ids=["image", "command", "label", "label-entry", "trailing-comment", "block-list-trailing-comment"],
)
def test_commented_out_markers_do_not_count(service: str) -> None:
    assert _marker(service) is None


@pytest.mark.parametrize(
    "service",
    [
        '  app:\n    build:\n      context: .\n      labels:\n        agentsec.runner: "true"\n    image: myorg/app:1\n',
        '  app:\n    image: node:22\n    healthcheck:\n      test: ["CMD", "claude", "-p", "ping"]\n',
        "  app:\n    image: node:22\n    environment:\n      TASK: claude -p fix\n",
    ],
    ids=["build-labels", "healthcheck", "environment"],
)
def test_nested_keys_are_not_service_markers(service: str) -> None:
    # Only the service's own `labels:`/`image:`/`command:`/`entrypoint:` count, not a key further down.
    assert _marker(service) is None


def test_marks_only_the_runner_in_a_multi_service_file() -> None:
    text = (
        "services:\n"
        "  db:\n    image: postgres:16\n"
        "  runner:\n    image: myoung34/github-runner:latest\n    environment:\n      ACCESS_TOKEN: ${GH_PAT}\n"
        "  web:\n    image: nginx:1.27\n"
    )
    marked = {name: compose_service_runs_untrusted_code(body) for name, _, body in iter_compose_services(text)}
    assert marked == {"db": None, "runner": "runner image myoung34/github-runner", "web": None}


# --- round-1 review fixes (#1197) ---


@pytest.mark.parametrize(
    "service",
    [
        "  agent:\n    image: node:22\n    command:\n    - claude\n    - -p\n    - fix the tests\n",
        "  w:\n    image: myorg/w:1\n    labels:\n    - agentsec.runner=true\n",
    ],
    ids=["command", "labels"],
)
def test_block_list_at_the_key_indent_is_read(service: str) -> None:
    # R1 M1: `- item` lines at the key's own indent are valid YAML and very common.
    assert _marker(service) is not None


@pytest.mark.parametrize(
    "service",
    [
        '  w:\n    image: myorg/w:1\n    labels:\n      "agentsec.runner": "true"\n',
        "  w:\n    image: myorg/w:1\n    labels:\n      'agentsec.runner': 'true'\n",
        '  w:\n    image: myorg/w:1\n    "labels":\n      agentsec.runner: "true"\n',
        '  r:\n    "image": myoung34/github-runner:latest\n',
    ],
    ids=["double-quoted-label", "single-quoted-label", "quoted-labels-key", "quoted-image-key"],
)
def test_quoted_keys_are_read(service: str) -> None:
    # R1 M2: formatters quote keys, and `agentsec.runner` contains a dot, so users quote it too.
    assert _marker(service) is not None


@pytest.mark.parametrize(
    "service",
    [
        '  w:\n    image: myorg/w:1\n    labels:\n      desc: "set agentsec.runner: true to opt in"\n',
        "  w:\n    image: myorg/w:1\n    labels:\n      - com.example.agentsec.runner=true\n",
        "  w:\n    image: myorg/w:1\n    labels: [com.example.agentsec.runner=true]\n",
    ],
    ids=["prose-in-a-label-value", "namespaced-block-label", "namespaced-flow-label"],
)
def test_label_text_that_only_mentions_the_opt_in_is_not_a_runner(service: str) -> None:
    # R1 L4: the opt-in is the label KEY `agentsec.runner`, not the words appearing in a label.
    assert _marker(service) is None


@pytest.mark.parametrize(
    ("ref", "repo"),
    [
        ("MyOung34/GitHub-Runner:Latest", "myoung34/github-runner"),
        ("localhost/buildkite/agent:3", "buildkite/agent"),
        ("localhost:5000/buildkite/agent:3", "buildkite/agent"),
        ("docker.io/library/postgres:16", "postgres"),
        ("postgres", "postgres"),
        ("", ""),
    ],
)
def test_image_repository_normalisation(ref: str, repo: str) -> None:
    # R1 L1: each branch of the normaliser, so a dropped branch fails a test.
    from agentsec.guards.base import _image_repository

    assert _image_repository(ref) == repo


def test_long_command_list_scans_in_linear_time() -> None:
    # R1 M3: the block list is joined into one string and the headless-agent patterns carry a lazy
    # `[^\n|&;]*?`, so an uncapped join of N `- claude` items made the scan quadratic (measured 7.1s
    # at N=8000, 49s at 16000).
    from tests._timing import assert_growth

    def workload(n: int) -> object:
        return _marker("  a:\n    image: node:22\n    command:\n" + "      - claude\n" * n)

    assert_growth(workload, [2000, 4000, 8000, 16000], expected="linear")


# --- round-2 review fixes (#1197) ---


@pytest.mark.parametrize(
    "labels",
    [
        '    labels: [\n      "a=b",\n      "agentsec.runner=true",\n      "c=d"\n    ]\n',
        '    labels: {\n      a: b,\n      agentsec.runner: "true",\n    }\n',
        '    labels: [\n      "a=b",\n      "agentsec.runner=true"\n    ]\n',
    ],
    ids=["list-mid-element", "map-trailing-comma", "list-last-element"],
)
def test_multi_line_flow_labels_mark_a_runner(labels: str) -> None:
    # R2 N1: the round-1 L4 narrowing read only the inline value, so a flow collection that formatters
    # spread over several lines lost the opt-in.
    assert _marker("  w:\n    image: myorg/w:1\n" + labels) == 'label agentsec.runner: "true"'


@pytest.mark.parametrize(
    "labels",
    [
        '    labels: [\n      "desc=set agentsec.runner: true to opt in",\n      "a=b"\n    ]\n',
        "    labels: [\n      com.example.agentsec.runner=true,\n      a=b\n    ]\n",
    ],
    ids=["prose", "namespaced"],
)
def test_multi_line_flow_labels_that_only_mention_the_opt_in_are_not_a_runner(labels: str) -> None:
    # The direction N1's fix trades against: the L4 narrowing must hold across lines too.
    assert _marker("  w:\n    image: myorg/w:1\n" + labels) is None


# --- Marconi's review (#1197): the agent name must be its own command word ---


@pytest.mark.parametrize(
    "command",
    [
        "claude-code-router start -p 3456",
        "aider-docs build --yes",
        "litellm --model gemini/gemini-pro -p 4000",
        "echo cursor-agent",
        "qwen-vl-server -p 8080",
        "opencode-proxy run",
        "claude.cmd.bak -p fix",
        "claude.cmdx -p fix",
    ],
)
def test_tool_named_after_an_agent_is_not_a_runner(command: str) -> None:
    # `\b` took `-` and `/` as word boundaries, so each of these matched an agent pattern.
    assert _marker(f"  t:\n    image: node:22\n    command: {command}\n") is None


@pytest.mark.parametrize(
    "command",
    [
        'npx @anthropic-ai/claude-code -p "fix the tests"',
        'npx @google/gemini-cli -p "review"',
        'npx -y @openai/codex exec "run"',
        'npx @qwen-code/qwen-code -p "fix"',
        "npx opencode-ai run fix",
        "uvx --from aider-chat aider --yes",
        "/usr/local/bin/claude -p fix",
        "~/.claude/local/claude -p fix",
        "sh -c 'cd /w && claude -p fix'",
        "claude.exe -p fix",
        "claude.cmd -p fix",
        "codex.cmd exec run",
        "aider.bat --yes",
        "aider --yes",
        "codex exec run",
        'cursor-agent -p "fix"',
    ],
)
def test_agent_cli_and_its_package_forms_still_mark_a_runner(command: str) -> None:
    # The direction the tighter boundary trades against: the package-runner forms are how CI
    # usually invokes these agents.
    assert _marker(f"  t:\n    image: node:22\n    command: {command}\n") is not None


@pytest.mark.parametrize(
    "image",
    [
        "${RUNNER_IMAGE:-myoung34/github-runner:latest}",
        '"${RUNNER_IMAGE-ghcr.io/actions/actions-runner:2.321.0}"',
    ],
)
def test_runner_image_as_an_interpolation_default_marks_a_runner(image: str) -> None:
    assert _marker(f"  r:\n    image: {image}\n") is not None


def test_non_runner_interpolation_default_is_not_a_runner() -> None:
    assert _marker("  r:\n    image: ${APP_IMAGE:-myorg/app:1}\n") is None


def test_block_list_label_with_a_comma_is_not_read_as_a_flow_collection() -> None:
    # Round 3 N3: only a `[`/`{` inline value is joined and read as a flow collection; a block-list
    # label whose value holds a comma is one label, so the opt-in text inside it does not count.
    assert _marker('  w:\n    image: myorg/w:1\n    labels:\n      - "desc=a,agentsec.runner=true"\n') is None


# --- marker v2 (#1195, ITMC field data 2026-12-18): a runner BUILT locally from an agent server ---------
# Archon's own compose file runs its agent server as `build: .` + `image: archon`, with no command: and no
# labels, so v1 read every service as `None`. Its Dockerfile names the source repo in an OCI label.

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
    "    networks:\n"
    "      - archon-network\n"
)
_ARCHON_DOCKERFILE = (
    "FROM oven/bun:1.2-slim AS deps\n"
    "RUN bun install\n"
    "FROM oven/bun:1.2-slim AS production\n"
    'LABEL org.opencontainers.image.source="https://github.com/coleam00/Archon" \\\n'
    '      org.opencontainers.image.licenses="MIT"\n'
    'CMD ["bun", "run", "start"]\n'
)


def _project(root: Path, compose: str, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "docker-compose.yml").write_text(compose, encoding="utf-8")
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root / "docker-compose.yml"


def _markers(compose_file: Path, root: Path | None = None) -> dict[str, str | None]:
    services = iter_compose_services(compose_file.read_text(encoding="utf-8"))
    return {
        name: compose_service_runs_untrusted_code(body, compose_file=compose_file, root=root)
        for name, _, body in services
    }


def test_archon_built_locally_reads_as_a_runner_from_its_oci_source_label(tmp_path: Path) -> None:
    compose = _project(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": _ARCHON_DOCKERFILE})
    got = _markers(compose, tmp_path)
    assert got["app"] == "built from github.com/coleam00/archon (OCI source label)"
    assert got["postgres"] is None


def test_the_build_signal_needs_the_compose_file(tmp_path: Path) -> None:
    # Without `compose_file` the marker keeps v1's behaviour: the body alone says nothing about a build.
    compose = _project(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": _ARCHON_DOCKERFILE})
    services = iter_compose_services(compose.read_text(encoding="utf-8"))
    assert compose_service_runs_untrusted_code(services[0][2]) is None


@pytest.mark.parametrize(
    "dockerfile",
    [
        # An ordinary app image built locally, with its OWN source label: not a runner.
        'FROM python:3.12-slim\nLABEL org.opencontainers.image.source="https://github.com/acme/archon-notes"\n',
        'FROM python:3.12-slim\nLABEL org.opencontainers.image.source="https://github.com/coleam00/Archon-docs"\n',
        # The label only in a comment, or as text in another label's value.
        '# LABEL org.opencontainers.image.source="https://github.com/coleam00/Archon"\nFROM node:22\n',
        'FROM node:22\nLABEL description="fork of org.opencontainers.image.source=github.com/coleam00/Archon"\n',
        # The runner image only in a comment.
        "# FROM ghcr.io/coleam00/archon:latest\nFROM node:22\n",
    ],
)
def test_an_ordinary_local_build_is_not_a_runner(tmp_path: Path, dockerfile: str) -> None:
    compose = _project(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": dockerfile})
    assert _markers(compose, tmp_path)["app"] is None


@pytest.mark.parametrize(
    "label",
    [
        'LABEL org.opencontainers.image.source="https://github.com/coleam00/Archon.git"',
        "LABEL org.opencontainers.image.source=https://github.com/coleam00/archon/",
        "LABEL org.opencontainers.image.source git@github.com:coleam00/Archon.git",
        'LABEL maintainer="x" "org.opencontainers.image.source"="https://github.com/coleam00/Archon"',
        "LABEL org.opencontainers.image.source=deploy@github.com:coleam00/Archon.git",
        "LABEL org.opencontainers.image.source=ssh://git@github.com/coleam00/Archon.git",
    ],
)
def test_source_label_spellings(tmp_path: Path, label: str) -> None:
    compose = _project(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": f"FROM node:22\n{label}\n"})
    assert _markers(compose, tmp_path)["app"] == "built from github.com/coleam00/archon (OCI source label)"


def test_a_user_dockerfile_on_the_archon_image_reads_as_a_runner(tmp_path: Path) -> None:
    dockerfile = "FROM --platform=linux/amd64 ghcr.io/coleam00/archon:latest\nRUN apt-get install -y jq\n"
    compose = _project(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": dockerfile})
    assert _markers(compose, tmp_path)["app"] == "built FROM runner image coleam00/archon"


def test_the_published_archon_image_is_a_known_runner() -> None:
    assert _marker("  app:\n    image: ghcr.io/coleam00/archon:latest\n") == "runner image coleam00/archon"


def test_a_bare_archon_image_name_alone_is_not_a_runner() -> None:
    # `image: archon` is too generic to mean the agent server without the build evidence.
    assert _marker("  app:\n    image: archon\n") is None


@pytest.mark.parametrize(
    "build",
    [
        "    build:\n      context: ./server\n      dockerfile: Dockerfile.prod\n",
        "    build: {context: ./server, dockerfile: Dockerfile.prod}\n",
        '    build:\n      context: "./server"\n      dockerfile: "Dockerfile.prod"\n',
    ],
)
def test_build_mapping_forms_resolve_the_named_dockerfile(tmp_path: Path, build: str) -> None:
    compose = _project(
        tmp_path,
        "services:\n  app:\n" + build,
        {"server/Dockerfile.prod": _ARCHON_DOCKERFILE, "server/Dockerfile": "FROM node:22\n"},
    )
    assert _markers(compose, tmp_path)["app"] == "built from github.com/coleam00/archon (OCI source label)"


@pytest.mark.parametrize(
    "build",
    [
        "    build: https://github.com/coleam00/Archon.git\n",
        "    build: git@github.com:coleam00/Archon.git\n",
        "    build: ${APP_CONTEXT}\n",
        "    build:\n      context: .\n      dockerfile: ${DOCKERFILE}\n",
        "    build: ./missing\n",
        "    # build: .\n    image: archon\n",
    ],
)
def test_unfollowed_builds_read_none_without_raising(tmp_path: Path, build: str) -> None:
    compose = _project(tmp_path, "services:\n  app:\n" + build, {"Dockerfile": _ARCHON_DOCKERFILE})
    assert _markers(compose, tmp_path)["app"] is None


def test_a_build_context_outside_the_scan_root_is_not_followed(tmp_path: Path) -> None:
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "Dockerfile").write_text(_ARCHON_DOCKERFILE, encoding="utf-8")
    root = tmp_path / "repo"
    compose = _project(root, "services:\n  app:\n    build: ../outside\n", {})
    assert _markers(compose, root)["app"] is None
    # The same layout with the scan root one level up is followed: the bound is the root, not the file.
    assert _markers(compose, tmp_path)["app"] == "built from github.com/coleam00/archon (OCI source label)"


# --- the probable-runner tier (ITMC's heuristic, capped severity in the rules) ------------------------------

@pytest.mark.parametrize(
    ("service", "hint"),
    [
        ("    build: .\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", "mounts the docker socket"),
        ("    build: .\n    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /var/run/docker.sock\n",
         "mounts the docker socket"),
        ("    build: .\n    volumes:\n      - ~/.gitconfig:/home/app/.gitconfig:ro\n", "mounts a git credential"),
        ("    build: .\n    volumes:\n      - ${HOME}/.ssh:/root/.ssh\n", "mounts a git credential"),
        ("    build: .\n    volumes:\n      - ~/.git-credentials:/home/app/.git-credentials\n", "mounts a git credential"),
        ("    build: .\n    environment:\n      ANTHROPIC_API_KEY: ${ANTHROPIC_API_KEY}\n", "holds ANTHROPIC_API_KEY in environment"),
        ("    build: .\n    environment:\n      - OPENAI_API_KEY=${OPENAI_API_KEY}\n", "holds OPENAI_API_KEY in environment"),
        ('    build: .\n    environment: ["GEMINI_API_KEY=${K}", "PORT=3000"]\n', "holds GEMINI_API_KEY in environment"),
        ("    build: .\n    environment: {CLAUDE_CODE_OAUTH_TOKEN: x}\n", "holds CLAUDE_CODE_OAUTH_TOKEN in environment"),
    ],
)
def test_probable_runner_hints(service: str, hint: str) -> None:
    body = iter_compose_services("services:\n  app:\n" + service)[0][2]
    assert compose_service_probably_runs_untrusted_code(body) == (
        f"probable runner: built locally, runs its image's own command, {hint}"
    )


@pytest.mark.parametrize(
    "service",
    [
        # Built locally with nothing else: most app services look like this.
        "    build: .\n    ports:\n      - 8000:8000\n",
        # A pulled image, even with the socket: v1's rule, a socket mount alone is not a runner.
        "    image: portainer/portainer-ce\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        # An explicit command: the service does not run an image's own agent-server CMD.
        "    build: .\n    command: uvicorn app:app\n    environment:\n      OPENAI_API_KEY: ${OPENAI_API_KEY}\n",
        "    build: .\n    entrypoint: [\"./start.sh\"]\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        # The key name only in a value or a comment, or a non-LLM key.
        "    build: .\n    environment:\n      PROMPT_HINT: OPENAI_API_KEY\n",
        "    build: .\n    environment:\n      # OPENAI_API_KEY: ${OPENAI_API_KEY}\n      PORT: 3000\n",
        "    build: .\n    environment:\n      STRIPE_API_KEY: ${STRIPE_API_KEY}\n",
        # A key through env_file is not seen (the file is not read): Archon itself stays below this tier.
        "    build: .\n    image: archon\n    env_file: .env\n",
        # Look-alike paths are not credentials.
        "    build: .\n    volumes:\n      - ./docker.sock.d:/etc/x\n      - ./.sshd_config:/etc/ssh/sshd_config\n",
    ],
)
def test_probable_runner_stays_none(service: str) -> None:
    body = iter_compose_services("services:\n  app:\n" + service)[0][2]
    assert compose_service_probably_runs_untrusted_code(body) is None


@pytest.mark.slow
def test_a_hostile_label_line_is_linear() -> None:
    # 1,500 `=`-less words on one `LABEL` line, each `n` characters long. A pair pattern that is
    # re-tried from every character re-scans the rest of the word each time: n^2 per word, so the
    # scan grows 4x per 2x step. Consuming each word in one match keeps it linear in the line.
    # Measured on idle Linux (2026-12-21), 3 runs: healthy 16-19 ms at the smallest size, ratios
    # 1.37-1.83 per 2x step (a fixed per-word cost flattens the first step). The unbounded
    # per-character pattern without the word-skipping alternative took 18.9 s at the SMALLEST size,
    # so the probe stopped before the next size could pass its 60 s ceiling and the test failed.
    def scan(n: int) -> None:
        line = "LABEL a=b " + ("x" * n + " ") * 1500
        assert _dockerfile_runner_reason("FROM node:22\n" + line + "\n") is None

    assert_growth(scan, [1000, 2000, 4000, 8000], expected="linear")



# --- round-1 review (#1281): H1, M1-M4, L1 -------------------------------------------------------------------

@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlink support")
def test_a_symlink_loop_reads_none_without_raising(tmp_path: Path) -> None:
    # Python 3.12's Path.resolve() raises RuntimeError on a loop (3.13+ raises OSError). A scanned
    # repo controls its own symlinks, so the marker must stay total here.
    compose = _project(tmp_path, "services:\n  app:\n    build:\n      context: .\n      dockerfile: loop/a\n", {})
    (tmp_path / "loop").mkdir()
    try:
        os.symlink(tmp_path / "loop" / "b", tmp_path / "loop" / "a")
        os.symlink(tmp_path / "loop" / "a", tmp_path / "loop" / "b")
    except OSError:
        pytest.skip("symlinks not permitted here")
    assert _markers(compose, tmp_path)["app"] is None


@pytest.mark.parametrize(
    "build",
    [
        # A key under `args:` is a build argument, not the build's own context or Dockerfile.
        "    build:\n      args:\n        context: ./other\n      context: ./real\n",
        "    build:\n      context: ./real\n      args:\n        dockerfile: Other\n",
        "    build:\n      labels:\n        dockerfile: Other\n      context: ./real\n",
        "    build: {args: {context: ./other}, context: ./real}\n",
        "    build: {context: ./real, args: {dockerfile: Other}}\n",
    ],
)
def test_nested_build_keys_do_not_override_the_builds_own(tmp_path: Path, build: str) -> None:
    compose = _project(
        tmp_path,
        "services:\n  app:\n" + build,
        {"real/Dockerfile": _ARCHON_DOCKERFILE, "other/Dockerfile": "FROM node:22\n", "real/Other": "FROM node:22\n"},
    )
    assert _markers(compose, tmp_path)["app"] == "built from github.com/coleam00/archon (OCI source label)"


@pytest.mark.parametrize(
    "build",
    [
        "    build:\n      context: ./real\n      dockerfile_inline: |\n        FROM node:22\n",
        "    build: {context: ./real, dockerfile_inline: 'FROM node:22'}\n",
    ],
)
def test_an_inline_dockerfile_is_what_gets_built_so_the_file_on_disk_is_not_read(tmp_path: Path, build: str) -> None:
    compose = _project(tmp_path, "services:\n  app:\n" + build, {"real/Dockerfile": _ARCHON_DOCKERFILE})
    assert _markers(compose, tmp_path)["app"] is None


def test_an_escaped_quote_does_not_expose_text_inside_a_label_value(tmp_path: Path) -> None:
    label = 'LABEL description="a \\" org.opencontainers.image.source=https://github.com/coleam00/Archon \\" b"'
    compose = _project(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": f"FROM node:22\n{label}\n"})
    assert _markers(compose, tmp_path)["app"] is None


def test_a_real_label_after_an_escaped_quote_still_counts(tmp_path: Path) -> None:
    label = 'LABEL description="say \\"hi\\"" org.opencontainers.image.source="https://github.com/coleam00/Archon"'
    compose = _project(tmp_path, _ARCHON_COMPOSE, {"Dockerfile": f"FROM node:22\n{label}\n"})
    assert _markers(compose, tmp_path)["app"] == "built from github.com/coleam00/archon (OCI source label)"


def test_a_key_name_inside_a_block_scalar_value_is_not_an_env_name() -> None:
    service = "    build: .\n    environment:\n      SYSTEM_PROMPT: |\n        OPENAI_API_KEY\n      PORT: 3000\n"
    body = iter_compose_services("services:\n  app:\n" + service)[0][2]
    assert compose_service_probably_runs_untrusted_code(body) is None


def test_accepted_fp_a_locally_built_llm_web_app_reads_as_probable() -> None:
    # Deliberately broad (M3, #1281): the tier does not inspect the image's CMD, so a plain FastAPI
    # RAG app holding an LLM key reads as a probable runner. The RT rules cap severity for this
    # tier. If a later change tightens it, this test should change visibly with it.
    service = "    build: .\n    ports:\n      - 8000:8000\n    environment:\n      OPENAI_API_KEY: ${OPENAI_API_KEY}\n"
    body = iter_compose_services("services:\n  api:\n" + service)[0][2]
    assert compose_service_probably_runs_untrusted_code(body) == (
        "probable runner: built locally, runs its image's own command, holds OPENAI_API_KEY in environment"
    )



# --- #1281 round-2 deferred Lows (#1282) ----------------------------------------------------------------------
# L-A was a defect and is fixed here: its test fails on #1281. The L-B cases are regression PINS: they
# already pass on #1281 and were missing coverage, not a defect.

def test_a_quoted_bracket_in_a_flow_build_does_not_hide_the_context(tmp_path: Path) -> None:
    # L-A (fixed here): an unbalanced bracket inside a quoted flow value used to blank every later entry.
    compose = _project(
        tmp_path,
        'services:\n  app:\n    build: {args: ["a[b"], context: ./real}\n',
        {"real/Dockerfile": _ARCHON_DOCKERFILE},
    )
    assert _markers(compose, tmp_path)["app"] == "built from github.com/coleam00/archon (OCI source label)"


@pytest.mark.parametrize(
    "build",
    [
        # L-B pin (1): `dockerfile_inline` that is not the build's own key does not suppress the build.
        "    build:\n      context: ./real\n      args:\n        dockerfile_inline: FROM node\n",
        "    build:\n      context: ./real\n      dockerfile_inlinex: FROM node\n",
        "    build: {context: ./real, args: {dockerfile_inline: x}}\n",
    ],
)
def test_only_the_builds_own_dockerfile_inline_suppresses_it(tmp_path: Path, build: str) -> None:
    compose = _project(tmp_path, "services:\n  app:\n" + build, {"real/Dockerfile": _ARCHON_DOCKERFILE})
    assert _markers(compose, tmp_path)["app"] == "built from github.com/coleam00/archon (OCI source label)"


@pytest.mark.parametrize(
    "env",
    [
        # L-B pin (2): a provider key AFTER a block scalar is still read.
        "    environment:\n      SYSTEM_PROMPT: |\n        be brief\n      OPENAI_API_KEY: ${K}\n",
        # L-B pin (3): the brace and bare flow forms.
        "    environment: {PORT: 1, OPENAI_API_KEY: 2}\n",
        "    environment: [PORT=1, OPENAI_API_KEY]\n",
    ],
)
def test_probable_tier_reads_keys_in_every_env_form(env: str) -> None:
    body = iter_compose_services("services:\n  app:\n    build: .\n" + env)[0][2]
    assert compose_service_probably_runs_untrusted_code(body) == (
        "probable runner: built locally, runs its image's own command, holds OPENAI_API_KEY in environment"
    )


# --- a docker-socket proxy is not a probable runner (#1195 RT005) --------------------------------

_SOCKET_PROXY_SERVICE = (
    "services:\n"
    "  docker-proxy:\n"
    "    build:\n"
    "      context: ./infra/socket-proxy\n"
    "    image: hwh-socket-proxy:local\n"
    "    volumes:\n"
    "      - /var/run/docker.sock:/var/run/docker.sock:ro\n"
)


def _probable(compose_file: Path, root: Path | None = None) -> dict[str, str | None]:
    services = iter_compose_services(compose_file.read_text(encoding="utf-8"))
    return {
        name: compose_service_probably_runs_untrusted_code(body, compose_file=compose_file, root=root)
        for name, _, body in services
    }


@pytest.mark.parametrize(
    "base",
    [
        "tecnativa/docker-socket-proxy:v0.4.2",
        "docker.io/tecnativa/docker-socket-proxy@sha256:" + "a" * 64,
        "lscr.io/linuxserver/socket-proxy:latest",
        "--platform=linux/amd64 wollomatic/socket-proxy:1",
        # A build stage before the shipped proxy stage does not matter.
        "golang:1.23 AS tools\nFROM tecnativa/docker-socket-proxy:v0.4.2",
    ],
)
def test_a_locally_built_socket_proxy_is_not_a_probable_runner(tmp_path: Path, base: str) -> None:
    """The flagship's hardened `docker-proxy`: a socket proxy rebuilt locally, not an agent server."""
    compose = _project(tmp_path, _SOCKET_PROXY_SERVICE, {"infra/socket-proxy/Dockerfile": f"FROM {base}\nRUN apk upgrade\n"})
    assert _probable(compose, tmp_path) == {"docker-proxy": None}


@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM python:3.12-slim\nCOPY . /app\n",
        "FROM alpine:3 AS proxy-docs\n",  # a name that only mentions a proxy
        "FROM acme/llm-proxy-agent:2\n",  # an image whose name contains "proxy" but is not a socket proxy
        "# FROM tecnativa/docker-socket-proxy\nFROM node:22\n",  # a commented-out proxy base
        # The proxy only as a build stage: the shipped (last) stage is Python.
        "FROM tecnativa/docker-socket-proxy:v0.4.2 AS base\nFROM python:3.12\nCOPY . /app\n",
    ],
)
def test_a_socket_mount_still_makes_any_other_build_probable(tmp_path: Path, dockerfile: str) -> None:
    """Narrowing check (Rule 1): only a socket-proxy base image clears the socket signal."""
    compose = _project(tmp_path, _SOCKET_PROXY_SERVICE, {"infra/socket-proxy/Dockerfile": dockerfile})
    assert _probable(compose, tmp_path) == {
        "docker-proxy": "probable runner: built locally, runs its image's own command, mounts the docker socket"
    }


def test_without_the_compose_file_a_socket_proxy_still_reads_probable() -> None:
    """The documented limit: the Dockerfile is only read when the caller passes `compose_file`."""
    body = iter_compose_services(_SOCKET_PROXY_SERVICE)[0][2]
    assert compose_service_probably_runs_untrusted_code(body) is not None
