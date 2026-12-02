"""`compose_service_runs_untrusted_code`: the agent-runner marker the runtime-posture rules gate on (#1195)."""
from __future__ import annotations

import pytest

from agentsec.guards.base import compose_service_runs_untrusted_code, iter_compose_services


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
