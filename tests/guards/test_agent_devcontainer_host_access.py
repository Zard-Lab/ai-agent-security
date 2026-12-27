"""Tests for AgentDevcontainerHostAccessGuard: an agent plus host access fires, either alone does not."""
from __future__ import annotations

import json

import pytest

from agentsec.guards.agent_devcontainer_host_access import AgentDevcontainerHostAccessGuard
from tests._timing import assert_growth
from tests.guards._common import *  # noqa: F401,F403

_CLAUDE = {"ghcr.io/anthropics/devcontainer-features/claude-code:1": {}}
_SSH = "source=${localEnv:HOME}/.ssh,target=/home/vscode/.ssh,type=bind,readonly"
_SOCK = "source=/var/run/docker.sock,target=/var/run/docker.sock,type=bind"


def _run(root: Path, config: dict[str, object] | str, name: str = ".devcontainer/devcontainer.json") -> list[tuple[str, str]]:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(config if isinstance(config, str) else json.dumps(config, indent=2), encoding="utf-8")
    found = AgentDevcontainerHostAccessGuard().run(root, mkprofile(root))
    return [(f.rule.split("/")[1], f.severity) for f in found]


def _agent(**config: object) -> dict[str, object]:
    return {"features": _CLAUDE, **config}


def test_agent_with_host_credentials_and_socket_fires(tmp_path: Path) -> None:
    assert _run(tmp_path, _agent(mounts=[_SSH, _SOCK])) == [("host-credentials", "medium"), ("host-control", "high")]


@pytest.mark.parametrize("name", [".devcontainer.json", ".devcontainer/api/devcontainer.json"])
def test_other_config_locations_are_read(tmp_path: Path, name: str) -> None:
    assert _run(tmp_path, _agent(mounts=[_SSH]), name) == [("host-credentials", "medium")]


@pytest.mark.parametrize("source", [
    "${localEnv:HOME}/.aws",
    "${localEnv:HOME}${localEnv:USERPROFILE}/.ssh/",
    "${localEnv:USERPROFILE:/home/me}/.ssh",
    "${env:HOME}/.config/gh/hosts.yml",
    "${localEnv:HOME}/.config/gcloud",
    "${localEnv:HOME}/.config",
    "${localEnv:HOME}/.kube/config",
    "~/.netrc",
    "/home/me/.ssh/id_ed25519",
    "C:\\\\Users\\\\me\\\\.aws",
    "${localEnv:HOME}",
])
def test_host_credential_sources_fire(tmp_path: Path, source: str) -> None:
    source = source.replace("\\\\", "\\")
    want = [("host-credentials", "medium")]
    assert _run(tmp_path, _agent(mounts=[f"source={source},target=/x,type=bind"])) == want
    assert _run(tmp_path, _agent(mounts=[{"source": source, "target": "/x", "type": "bind"}])) == want
    assert _run(tmp_path, _agent(runArgs=["-v", f"{source}:/x:ro"])) == want
    assert _run(tmp_path, _agent(runArgs=[f"--volume={source}:/x"])) == want
    assert _run(tmp_path, _agent(runArgs=["--mount", f"type=bind,src={source},dst=/x"])) == want


@pytest.mark.parametrize("config", [
    {"runArgs": ["--privileged"]},
    {"privileged": True},
    {"runArgs": ["-v", "/var/run/docker.sock:/var/run/docker.sock"]},
    {"features": {**_CLAUDE, "ghcr.io/devcontainers/features/docker-outside-of-docker:1": {}}},
])
def test_host_control_fires_high(tmp_path: Path, config: dict[str, object]) -> None:
    assert _run(tmp_path, {**_agent(), **config}) == [("host-control", "high")]


@pytest.mark.parametrize("mount", [
    "source=claude-config,target=/home/node/.claude,type=volume",
    "source=dev-ssh,target=/home/node/.ssh,type=volume",
    "source=${localEnv:HOME}/.claude,target=/home/node/.claude,type=bind",
    # a key made for this container, a public file, a project directory of the same name
    "source=${localEnv:HOME}/.ssh/project-deploy-ed25519,target=/k,type=bind",
    "source=${localEnv:HOME}/.ssh/known_hosts,target=/k,type=bind",
    "source=${localEnv:HOME}/.ssh/id_ed25519.pub,target=/k,type=bind",
    "source=${localWorkspaceFolder}/.aws,target=/k,type=bind",
    "source=${localEnv:HOME}/.awsome,target=/k,type=bind",
    # only the target names a credential directory
    "source=${localWorkspaceFolder}/keys,target=/home/node/.ssh,type=bind",
])
def test_volumes_own_config_and_scoped_files_are_silent(tmp_path: Path, mount: str) -> None:
    assert _run(tmp_path, _agent(mounts=[mount], privileged=False, runArgs=["--init", "-e", "A=b"])) == []


@pytest.mark.parametrize("extra", [
    {},
    {"customizations": {"vscode": {"extensions": ["GitHub.copilot", "ms-python.python"]}}},
    {"features": {"ghcr.io/acme/features/claude-code-notes:1": {}}},
    {"workspaceFolder": "/src/claude-code/docs"},
    {"workspaceFolder": "/workspaces/claude-code"},
    {"name": "see https://github.com/anthropics/claude-code"},
])
def test_host_access_without_an_agent_is_silent(tmp_path: Path, extra: dict[str, object]) -> None:
    """The container is not standing in for a boundary there, so the mount changes little."""
    assert _run(tmp_path, {"image": "x", "mounts": [_SSH, _SOCK], **extra}) == []


@pytest.mark.parametrize("extra", [
    {"customizations": {"vscode": {"extensions": ["Anthropic.claude-code"]}}},
    {"features": {"ghcr.io/anthropics/devcontainer-features/claude-code:1.0.2": {}}},
    {"features": {"ghcr.io/anthropics/devcontainer-features/claude-code:latest": {}}},
    {"features": {"ghcr.io/anthropics/devcontainer-features/claude-code": {}}},
    {"features": {"./Claude-Code": {}}},
    {"features": {"ghcr.io/anthropics/devcontainer-features/claude-code@sha256:0f1e": {}}},
    {"postCreateCommand": "npm i -g @openai/codex"},
    {"containerEnv": {"CLAUDE_CONFIG_DIR": "/home/node/.claude"}},
    {"mounts": [_SSH, "source=codex,target=/home/node/.codex,type=volume"]},
])
def test_each_agent_marker_counts(tmp_path: Path, extra: dict[str, object]) -> None:
    assert _run(tmp_path, {"image": "x", "mounts": [_SSH], **extra}) == [("host-credentials", "medium")]


@pytest.mark.parametrize("key", [{"build": {"dockerfile": "Dockerfile"}}, {"dockerFile": "Dockerfile"}])
def test_an_agent_installed_by_the_dockerfile_counts(tmp_path: Path, key: dict[str, object]) -> None:
    config = {**key, "mounts": [_SSH]}
    assert _run(tmp_path, config) == []  # no Dockerfile there
    dockerfile = tmp_path / ".devcontainer" / "Dockerfile"
    dockerfile.write_text("FROM node\n# RUN npm i -g @anthropic-ai/claude-code\n", encoding="utf-8")
    assert _run(tmp_path, config) == []
    dockerfile.write_text("FROM node\nRUN npm i -g @anthropic-ai/claude-code\n", encoding="utf-8")
    assert _run(tmp_path, config) == [("host-credentials", "medium")]


def test_comments_are_neither_grants_nor_agents(tmp_path: Path) -> None:
    live = '{\n  // claude-code notes\n  "features": {%s},\n  "mounts": [\n    // "%s",\n  ],\n}\n'
    feature = '"ghcr.io/anthropics/devcontainer-features/claude-code:1": {}'
    assert _run(tmp_path, live % (feature, _SSH)) == []
    mention = '{\n  // "anthropic.claude-code"\n  "mounts": ["' + _SSH + '"],\n}\n'
    assert _run(tmp_path, mention) == []


def test_line_and_pragma(tmp_path: Path) -> None:
    text = (
        '{\n  "features": {"ghcr.io/anthropics/devcontainer-features/claude-code:1": {}},\n'
        '  "initializeCommand": "mkdir -p ${localEnv:HOME}/.ssh",\n'
        '  "mounts": [\n%s    {"source": "${localEnv:HOME}/.ssh", "target": "/x", "type": "bind"}\n  ]\n}\n'
    )
    _run(tmp_path, text % "")
    found = AgentDevcontainerHostAccessGuard().run(tmp_path, mkprofile(tmp_path))
    assert [f.location.replace("\\", "/") for f in found] == [".devcontainer/devcontainer.json:5"]
    assert _run(tmp_path, text % "    // security: allow-agent-devcontainer-host-access\n") == []
    in_string = text.replace("mkdir -p", "echo security: allow-agent-devcontainer-host-access") % ""
    assert len(_run(tmp_path, in_string)) == 1


def test_a_pragma_does_not_cover_a_second_mount_of_the_same_store(tmp_path: Path) -> None:
    text = (
        '{\n  "features": {"ghcr.io/anthropics/devcontainer-features/claude-code:1": {}},\n  "mounts": [\n'
        "    // security: allow-agent-devcontainer-host-access\n"
        '    "source=${localEnv:HOME}/.ssh,target=/a,type=bind",\n'
        '    "source=${localEnv:USERPROFILE}/.ssh,target=/b,type=bind"\n  ]\n}\n'
    )
    assert _run(tmp_path, text) == [("host-credentials", "medium")]
    assert len(_run(tmp_path, text.replace("security:", "note:"))) == 1  # still one finding per store


_HEAD = '{\n  "features": {"ghcr.io/anthropics/devcontainer-features/claude-code:1": {}},\n  "mounts": [\n'
_PRAGMA_LINE = "    // security: allow-agent-devcontainer-host-access\n"


def _lines_found(root: Path, text: str) -> list[int]:
    _run(root, text)
    found = AgentDevcontainerHostAccessGuard().run(root, mkprofile(root))
    return [int(f.location.rsplit(":", 1)[1]) for f in found]


@pytest.mark.parametrize(("reviewed", "other"), [
    ("${localEnv:HOME}/.ssh", "${localEnv:HOME}/.ssh"),
    ("${localEnv:HOME}/.ssh/id_rsa", "${localEnv:HOME}/.ssh"),
    ("${localEnv:HOME}/.ssh", "${localEnv:HOME}"),
    ("${localEnv:HOME}/.ssh", "${localEnv:HOME}/"),
])
@pytest.mark.parametrize("form", [
    '    "source=%s,target=%s,type=bind"', '    {"source": "%s", "target": "%s", "type": "bind"}',
])
def test_a_pragma_covers_only_the_mount_it_is_on(tmp_path: Path, form: str, reviewed: str, other: str) -> None:
    # The container path repeats the host path: that is not a second mount.
    first, second = form % (reviewed, reviewed), form % (other, "/b")
    text = _HEAD + _PRAGMA_LINE + first + ",\n    \"source=x,target=/x\",\n" + second + "\n  ]\n}\n"
    assert _lines_found(tmp_path, text) == [7]
    swapped = _HEAD + second + ",\n    \"source=x,target=/x\",\n" + _PRAGMA_LINE + first + "\n  ]\n}\n"
    assert _lines_found(tmp_path, swapped) == [4]


_TRAILING = " // security: allow-agent-devcontainer-host-access"


@pytest.mark.parametrize("other", [
    "source=${localEnv:HOME},target=/b,type=bind",
    "source=/var/run/docker.sock,target=/var/run/docker.sock,type=bind",
])
def test_a_trailing_pragma_does_not_cover_the_next_line(tmp_path: Path, other: str) -> None:
    text = _HEAD + '    "source=${localEnv:HOME}/.ssh,target=/a,type=bind",' + _TRAILING + f'\n    "{other}"\n  ]\n}}\n'
    assert _lines_found(tmp_path, text) == [5]
    assert _lines_found(tmp_path, text.replace(f'"{other}"', f'"{other}"' + _TRAILING)) == []


@pytest.mark.parametrize("path", ["${localEnv:HOME}", "${localEnv:HOME}/.ssh"])
def test_a_trailing_slash_is_the_same_path(tmp_path: Path, path: str) -> None:
    mounts = _PRAGMA_LINE + f'    "source={path}/,target=/a",\n    "source=x,target=/x",\n    "source={path},target=/b"\n'
    assert _lines_found(tmp_path, _HEAD + mounts + "  ]\n}\n") == [7]


@pytest.mark.parametrize("mount", [
    '"mounts": ["source=${localEnv:HOME},target=/a"]',
    '"mounts": [{"source": "${localEnv:HOME}", "target": "/a", "type": "bind"}]',
    '"runArgs": ["-v", "${localEnv:HOME}:/a"]',
    '"runArgs": ["--volume=${localEnv:HOME}:/a"]',
    '"workspaceMount": "source=${localEnv:HOME},target=/workspace,type=bind"',
])
def test_the_same_path_in_another_setting_does_not_take_the_place(tmp_path: Path, mount: str) -> None:
    env = '  "remoteEnv": {"HOST_HOME": "${localEnv:HOME}"},\n'
    text = _HEAD.replace('  "mounts": [\n', env) + "  " + mount
    assert _lines_found(tmp_path, text + "\n}\n") == [4]
    assert _lines_found(tmp_path, text + _TRAILING + "\n}\n") == []


def test_a_workspace_mount_of_a_project_directory_is_silent(tmp_path: Path) -> None:
    mount = "source=${localWorkspaceFolder},target=/workspace,type=bind"
    assert _run(tmp_path, _agent(workspaceMount=mount)) == []


def test_each_grant_is_reported_on_its_own_line(tmp_path: Path) -> None:
    text = _HEAD + '    "source=${localEnv:HOME}/.ssh,target=/a",\n    "source=${localEnv:HOME},target=/b"\n  ]\n}\n'
    assert _lines_found(tmp_path, text) == [4, 5]


def test_a_byte_order_mark_does_not_hide_the_file(tmp_path: Path) -> None:
    text = json.dumps(_agent(mounts=[_SSH]))
    assert _run(tmp_path, "\ufeff" + text) == _run(tmp_path, text) == [("host-credentials", "medium")]


@pytest.mark.parametrize("text", ["", "[]", "{", '{"mounts": 3, "runArgs": {}, "features": []}', '{"runArgs": ["-v"], "x": "CODEX_HOME"}'])
def test_unusable_config_is_silent(tmp_path: Path, text: str) -> None:
    assert _run(tmp_path, text) == []


def test_scan_stays_linear_on_many_mounts(tmp_path: Path) -> None:
    def scan(n: int) -> None:
        mounts = ["source=${localEnv:HOME}/.awsome,target=/x,type=bind"] * n + [_SSH]
        assert len(_run(tmp_path, _agent(mounts=mounts))) == 1

    assert_growth(scan, [2000, 4000, 8000, 16000], expected="linear")


def test_scan_stays_cheap_on_many_different_mounts(tmp_path: Path) -> None:
    def scan(n: int) -> None:
        mounts = [f"source=${{localEnv:HOME}}/.aws/f{i:05},target=/x,type=bind" for i in range(n)]
        _write_config(tmp_path, mounts)
        assert len(AgentDevcontainerHostAccessGuard().run(tmp_path, mkprofile(tmp_path))) == n

    assert_growth(scan, [250, 500, 1000, 2000], expected="linear")


def _write_config(root: Path, mounts: list[str]) -> None:
    f = root / ".devcontainer/devcontainer.json"
    f.parent.mkdir(exist_ok=True)
    f.write_text(json.dumps(_agent(mounts=mounts), indent=1), encoding="utf-8")


def test_scan_stays_linear_on_one_long_line_of_reviewed_mounts(tmp_path: Path) -> None:
    def scan(n: int) -> None:
        mounts = ", ".join(['"source=${localEnv:HOME}/.ssh,target=/x,type=bind"'] * n)
        assert _run(tmp_path, _HEAD + _PRAGMA_LINE + mounts + "]\n}\n") == []

    assert_growth(scan, [1000, 2000, 4000, 8000], expected="linear")
