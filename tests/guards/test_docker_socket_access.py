from __future__ import annotations

from agentsec.guards.docker_socket_access import DockerSocketAccessGuard
from tests.guards._common import *  # noqa: F401,F403


def test_docker_socket_access_flags_socket_path(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  builder:\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python"}, python_dirs=["."])
    findings = DockerSocketAccessGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "docker-socket-access/socket-reference"
    assert findings[0].severity == "high"

def test_docker_socket_access_flags_docker_from_env(tmp_path: Path) -> None:
    (tmp_path / "agent_tool.py").write_text(
        "client = docker.from_env()\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python"}, python_dirs=["."])
    findings = DockerSocketAccessGuard().run(tmp_path, profile)
    assert len(findings) == 1

def test_docker_socket_access_flags_docker_client_ctor(tmp_path: Path) -> None:
    (tmp_path / "agent_tool.py").write_text(
        'client = DockerClient(base_url="unix:///var/run/docker.sock")\n',
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python"}, python_dirs=["."])
    findings = DockerSocketAccessGuard().run(tmp_path, profile)
    assert len(findings) >= 1

def test_docker_socket_access_silent_unrelated_code(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "client = SomeOtherClient()\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python"}, python_dirs=["."])
    assert DockerSocketAccessGuard().run(tmp_path, profile) == []

def test_docker_socket_access_silent_comment(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "# We deliberately do NOT use docker.from_env() here\n"
        "x = 1\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"python"}, python_dirs=["."])
    assert DockerSocketAccessGuard().run(tmp_path, profile) == []

def test_docker_socket_access_pragma_silences(tmp_path: Path) -> None:
    content = (
        "# security: allow-docker-socket\n"
        "client = docker.from_env()\n"
    )
    (tmp_path / "ci_runner.py").write_text(content, encoding="utf-8")
    profile = mkprofile(tmp_path, features={"python"}, python_dirs=["."])
    assert DockerSocketAccessGuard().run(tmp_path, profile) == []

def test_docker_socket_access_covers_compose_only_repo(tmp_path: Path) -> None:
    # Regression (PR #393 review #1, same mis-gating class): a compose-only repo (no `python`
    # feature) still has its docker.sock bind-mount flagged now that the guard is universal.
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  builder:\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"docker"})
    assert DockerSocketAccessGuard().applies(profile) is True
    assert len(DockerSocketAccessGuard().run(tmp_path, profile)) == 1

def test_docker_socket_access_skips_nonproduct_path(tmp_path: Path) -> None:
    # Regression (PR #393 review #2): a docker.from_env() in a test file is skipped.
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_client.py").write_text("client = docker.from_env()\n", encoding="utf-8")
    profile = mkprofile(tmp_path, features={"python"}, python_dirs=["."])
    assert DockerSocketAccessGuard().run(tmp_path, profile) == []

def test_docker_socket_access_applies_universally() -> None:
    # Universal guard: docker.sock references can appear in any stack.
    assert DockerSocketAccessGuard().applies(mkprofile(Path("/tmp"), features={"java"})) is True
    assert DockerSocketAccessGuard().applies(mkprofile(Path("/tmp"), features=set())) is True



# runtime-socket variants, use_api_socket, socket parent dirs

import pytest  # noqa: E402


def _sock_run(tmp_path: Path, text: str, name: str = "docker-compose.yml"):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return DockerSocketAccessGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))


def _vol(entry: str) -> str:
    return f"services:\n  app:\n    image: x:1\n    volumes:\n      - {entry}\n"


@pytest.mark.parametrize("entry", [
    "/run/docker.sock:/var/run/docker.sock:ro", "/run/docker.sock:/s", "/run/containerd/containerd.sock:/s",
    "/run/crio/crio.sock:/s", "/run/podman/podman.sock:/s", "/run/systemd/private:/x",
    "/srv/containerd.sock:/s",
])
def test_runtime_socket_variants_fire(tmp_path: Path, entry: str) -> None:
    f = _sock_run(tmp_path, _vol(entry))
    assert [x.rule for x in f] == ["docker-socket-access/socket-reference"]


@pytest.mark.parametrize("entry", [
    "/run:/hostrun", "/var/run:/var/run", "/var/run/:/x", '"/run/containerd:/x"', "//run/./containerd:/x",
    "/run/systemd:/x:ro",
])
def test_socket_parent_dir_mount_fires(tmp_path: Path, entry: str) -> None:
    f = _sock_run(tmp_path, _vol(entry))
    assert [x.rule for x in f] == ["docker-socket-access/runtime-dir-mount"]


def test_long_form_source_parent_dir_fires(tmp_path: Path) -> None:
    f = _sock_run(tmp_path, "services:\n  a:\n    volumes:\n      - type: bind\n        source: /var/run\n        target: /x\n")
    assert [x.rule for x in f] == ["docker-socket-access/runtime-dir-mount"]


def test_use_api_socket_true_fires(tmp_path: Path) -> None:
    f = _sock_run(tmp_path, "services:\n  a:\n    image: x:1\n    use_api_socket: true\n")
    assert [x.rule for x in f] == ["docker-socket-access/api-socket"]
    assert f[0].severity == "high"
    f = _sock_run(tmp_path, "services:\n  a:\n    image: x:1\n    use_api_socket: true  # needs login\n")
    assert len(f) == 1


@pytest.mark.parametrize("text", [
    "services:\n  a:\n    use_api_socket: false\n",
    "services:\n  a:\n    # use_api_socket: true\n    image: x\n",
    'services:\n  a:\n    use_api_socket: "true"\n',
    "services:\n  a:\n    use_api_socket: false # true\n",
])
def test_use_api_socket_non_true_silent(tmp_path: Path, text: str) -> None:
    assert _sock_run(tmp_path, text) == []


@pytest.mark.parametrize("entry", [
    "/run/user/1000:/run/user/1000", "/run/myapp:/x", "/var/run/myapp.pid:/x", "./run:/run",
    "/srv/mydocker.sock.bak:/x", "/var/runner:/x", "pgrun:/run",
])
def test_unrelated_run_paths_silent(tmp_path: Path, entry: str) -> None:
    assert _sock_run(tmp_path, _vol(entry)) == []


def test_runtime_variants_pragma_silences(tmp_path: Path) -> None:
    text = "# security: allow-docker-socket\n" + _vol("/run:/run") + "    use_api_socket: true\n"
    assert _sock_run(tmp_path, text) == []


def test_original_socket_reference_message_head_is_stable(tmp_path: Path) -> None:
    # The fingerprint hashes the message head, so the long-standing socket-reference wording must
    # not change or users' accepted exceptions for this HIGH rule stop applying.
    f = _sock_run(tmp_path, _vol("/var/run/docker.sock:/var/run/docker.sock"))
    assert f[0].message.startswith(
        "This line references `/var/run/docker.sock` — the Docker daemon's control socket. "
        "Access to it from inside a container is "
    )


@pytest.mark.parametrize("text", [
    "DOCKER_HOST=unix:///run/user/${RUNNER_UID}/docker.sock docker info\n",
    "DOCKER_HOST=unix:///run/user/1000/docker.sock docker info\n",
    "export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock\n",
    'sock="${XDG_RUNTIME_DIR}/podman/podman.sock"\n',
    "# the docker.sock is mounted elsewhere\necho see docker.sock docs\n",
    "x = 'docker.sock'\n",
])
def test_rootless_and_bare_socket_names_silent(tmp_path: Path, text: str) -> None:
    assert _sock_run(tmp_path, text, name="run.sh") == []


def test_rootless_socket_compose_source_is_silent_but_host_socket_fires(tmp_path: Path) -> None:
    assert _sock_run(tmp_path, _vol("/run/user/1000/docker.sock:/s")) == []
    assert len(_sock_run(tmp_path, _vol("/run/docker.sock:/s"))) == 1


@pytest.mark.parametrize("text", [
    "services:\n  a:\n    image: x:1\n    tmpfs:\n      - /run:mode=1777\n",
    "services:\n  a:\n    image: x:1\n    tmpfs:\n    - /run:mode=1777,size=64m\n",
    "services:\n  a:\n    image: x:1\n    tmpfs:\n      - /tmp\n      - /var/run:size=1m\n",
])
def test_tmpfs_run_entry_is_not_a_bind_mount(tmp_path: Path, text: str) -> None:
    assert _sock_run(tmp_path, text) == []


def test_volumes_entry_after_tmpfs_still_fires(tmp_path: Path) -> None:
    text = (
        "services:\n  a:\n    image: x:1\n    tmpfs:\n      - /run:mode=1777\n"
        "    volumes:\n      - ./data:/d\n      - /run:/hostrun\n"
    )
    f = _sock_run(tmp_path, text)
    assert [(x.rule, x.location) for x in f] == [("docker-socket-access/runtime-dir-mount", "docker-compose.yml:8")]
    assert len(_sock_run(tmp_path, "services:\n  a:\n    volumes:\n    - /run:/r\n")) == 1


def test_runtime_socket_scan_is_linear_on_a_long_unbroken_run() -> None:
    """A base64 blob or data URI in a `.yml`/`.js` is one huge run of path characters.

    The socket regex must not rescan the whole run from every start position (the lazy-prefix
    form measured 0.2s at 5k, 3.3s at 20k characters: x4 per doubling). Growth-ratio assertion.
    """
    from agentsec.guards.docker_socket_access import _runtime_socket_tokens
    from tests._timing import assert_growth

    # The first run never matches (the shape the lazy prefix is quadratic on); the second ends in
    # a real socket, so the backward token recovery is exercised over a long run too.
    sizes = (8000, 16000, 32000, 64000)
    lines = {n: "A" * n + "!" + "B" * n + "/docker.sock" for n in sizes}
    assert_growth(lambda n: _runtime_socket_tokens(lines[n]), sizes, expected="linear")


def test_long_unbroken_run_before_a_real_socket_still_fires_and_rootless_stays_silent(
    tmp_path: Path,
) -> None:
    blob = "A" * 30000
    f = _sock_run(tmp_path, f"x = '{blob}'\nDOCKER_HOST=unix://{blob}/docker.sock\n", name="run.sh")
    assert [(x.rule, x.location) for x in f] == [("docker-socket-access/socket-reference", "run.sh:2")]
    assert _sock_run(tmp_path, f"DOCKER_HOST=unix:///run/user/{blob}/docker.sock\n", name="run.sh") == []
    assert _sock_run(tmp_path, f"x = '{blob}'\n", name="run.sh") == []


def test_rootless_socket_then_host_socket_on_one_line_still_fires(tmp_path: Path) -> None:
    line = "a=/run/user/1000/docker.sock b=/run/podman/podman.sock\n"
    f = _sock_run(tmp_path, line, name="run.sh")
    assert len(f) == 1 and "/run/podman/podman.sock" in f[0].message
