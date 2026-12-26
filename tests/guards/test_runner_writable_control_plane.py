"""Tests for the runner-writable-control-plane guard (#1195 RT004)."""
from __future__ import annotations

import pytest

from agentsec.findings import Finding, _is_review_finding
from agentsec.guards.compose_sensitive_host_mount import ComposeSensitiveHostMountGuard
from agentsec.guards.compose_writable_host_root_mount import ComposeWritableHostRootMountGuard
from agentsec.guards.runner_credential_file_mount import RunnerCredentialFileMountGuard
from agentsec.guards.runner_writable_control_plane import RunnerWritableControlPlaneGuard
from tests.guards._common import *  # noqa: F401,F403

_MOUNT = "runner-writable-control-plane/writable-control-plane"
_P_MOUNT = "runner-writable-control-plane/probable-writable-control-plane"
_ALIAS = "runner-writable-control-plane/unread-alias"
_PRAGMA = "# security: allow-runner-writable-control-plane"

# Archon's upstream agent server (coleam00/Archon, `dev`, read 2026-12-21), built locally from a
# Dockerfile carrying Archon's OCI source label.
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
    return RunnerWritableControlPlaneGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))


def _runner(volume_lines: str, extra: str = "") -> str:
    return f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}{extra}    volumes:\n{volume_lines}"


def _rules(findings: list[Finding]) -> list[tuple[str, str]]:
    return [(f.rule, f.severity) for f in findings]


def _lines(findings: list[Finding]) -> list[str]:
    return [f.location.rsplit(":", 1)[1] for f in findings]


# --- fires -------------------------------------------------------------------------------------


def test_archon_runner_writing_host_agent_config_and_path_fires_medium(tmp_path: Path) -> None:
    """The Archon-built runner keeps its workspace, and the two mounts around it fire, naming the reason."""
    compose = (
        "services:\n"
        "  app:\n"
        "    build: .\n"
        "    image: archon\n"
        "    working_dir: /workspace\n"
        "    volumes:\n"
        "      - .:/workspace\n"
        "      - ~/.claude:/home/appuser/.claude\n"
        "      - /usr/local/bin:/opt/host-bin\n"
        "      - archon_data:/home/appuser/data\n"
        "volumes:\n"
        "  archon_data:\n"
    )
    findings = _run(tmp_path, compose, {"Dockerfile": _ARCHON_DOCKERFILE})
    assert _rules(findings) == [(_MOUNT, "medium"), (_MOUNT, "medium")]
    assert _lines(findings) == ["8", "9"]
    claude, path_dir = findings
    assert "`.claude` directory) from the host" in claude.message
    assert "coding agent loads it" in claude.message
    assert "host's PATH" in path_dir.message
    assert all("coleam00/archon" in f.message for f in findings)  # the marker's reason is quoted
    assert all(" runs code it did not ship" in f.message for f in findings)
    assert not any(_is_review_finding(f) for f in findings)
    assert all(f.standards == ["OWASP-LLM:LLM06", "CWE-250"] for f in findings)


@pytest.mark.parametrize(
    ("source", "what"),
    [
        ("~/.claude", "`.claude` directory"),
        ("${HOME}/.codex", "`.codex` directory"),
        ("$HOME/.cursor", "`.cursor` directory"),
        ("/home/dev/.gemini/settings.json", "`.gemini` directory"),
        ("${CFG_DIR:-~/.claude}", "`.claude` directory"),
        ("${HOME}/.claude/projects", "`.claude` directory"),
        ("C:\\Users\\dev\\.claude", "`.claude` directory"),
        ("./CLAUDE.md", "`CLAUDE.md`"),
        ("./docs/CLAUDE.local.md", "`CLAUDE.local.md`"),
        ("./AGENTS.md", "`AGENTS.md`"),
        ("./GEMINI.md", "`GEMINI.md`"),
        ("./.mcp.json", "`.mcp.json`"),
        ("~/.claude.json", "`.claude.json`"),
        ("./.github", "GitHub Actions"),
        ("./.github/workflows", "GitHub Actions"),
        ("./.github/actions/setup", "GitHub Actions"),
        ("./.gitlab-ci.yml", "GitLab CI"),
        ("./.git", "git directory"),
        ("./.git/hooks", "git directory"),
        ("./.git/config", "git directory"),
        ("/usr/local/bin", "host's PATH"),
        ("/usr/bin/gh", "host's PATH"),
        ("/bin", "host's PATH"),
        ("/usr/sbin", "host's PATH"),
        ("/opt/homebrew/bin", "host's PATH"),
        ("/usr", "holds the host's PATH"),
        ("/usr/local", "holds the host's PATH"),
        ("~/.local/bin", "host user's PATH"),
        ("~/bin", "host user's PATH"),
        ("~/.cargo/bin", "host user's PATH"),
        ("/home/dev/go/bin", "host user's PATH"),
        ("~/.local", "holds one on the host user's PATH"),
        ("~/.bashrc", "`.bashrc`"),
        ("/home/dev/.zshrc", "`.zshrc`"),
        ("/Users/dev/.profile", "`.profile`"),
    ],
)
def test_a_writable_host_control_plane_path_fires(tmp_path: Path, source: str, what: str) -> None:
    findings = _run(tmp_path, _runner(f'      - "{source}:/mnt/x"\n'))
    assert _rules(findings) == [(_MOUNT, "medium")], source
    assert what in findings[0].message and "from the host" in findings[0].message, findings[0].message


@pytest.mark.parametrize(
    "volume",
    [
        "      - ./agent-cfg:/home/agent/.claude\n",
        "      - ${CLAUDE_USER_DIR:-/tmp/.claude-docker}:/home/agent/.claude\n",
        "      - ./skills/art:/root/.claude/skills/art\n",
        "      - ./data/codex:/home/tessera/.codex\n",
        "      - ./mcp-servers.json:/app/.mcp.json\n",
        "      - ./notes.md:/srv/AGENTS.md\n",
        "      - ./data:/app/.github/workflows\n",
        "      - ./data:/usr/local/bin\n",
        "      - ./data:/root/.bashrc\n",
    ],
)
def test_only_the_host_path_is_read(tmp_path: Path, volume: str) -> None:
    """A runner-owned state dir over its own `.claude` is how it keeps its login: nothing else loads it."""
    assert _run(tmp_path, _runner(volume)) == [], volume
    # The same container path fed from the HOST's own config fires.
    host = "      - ~/.claude:" + volume.rsplit(":", 1)[-1]
    assert _rules(_run(tmp_path, _runner(host))) == [(_MOUNT, "medium")], host


def test_long_syntax_and_flow_lists_fire(tmp_path: Path) -> None:
    compose = _runner(
        "      - type: bind\n        source: ~/.claude\n        target: /root/.claude\n"
        "      - {type: bind, source: ./.github, target: /repo/.github}\n"
    )
    assert _rules(_run(tmp_path, compose)) == [(_MOUNT, "medium"), (_MOUNT, "medium")]
    flow = (
        "services:\n  agent:\n    image: alpine:3\n" + _LABELLED
        + '    volumes: ["~/.claude:/root/.claude", "./AGENTS.md:/repo/AGENTS.md"]\n'
    )
    assert _rules(_run(tmp_path, flow)) == [(_MOUNT, "medium"), (_MOUNT, "medium")]


@pytest.mark.parametrize(
    "volume",
    [
        "      - ~/.claude:/root/.claude:ro\n",
        "      - ~/.claude:/root/.claude:ro,z\n",
        "      - /usr/local/bin:/host-bin:ro\n",
        "      - ./.github:/repo/.github:readonly\n",
        "      - type: bind\n        source: ~/.codex\n        target: /root/.codex\n        read_only: true\n",
    ],
)
def test_a_read_only_mount_is_silent(tmp_path: Path, volume: str) -> None:
    """Read-only is the fix this rule asks for (the opposite of RT003, where reading is the harm)."""
    assert _run(tmp_path, _runner(volume)) == []
    writable = volume.replace(":ro,z", "").replace(":ro", "").replace(":readonly", "")
    writable = writable.replace("        read_only: true\n", "")
    assert _rules(_run(tmp_path, _runner(writable))) == [(_MOUNT, "medium")], writable


@pytest.mark.parametrize(
    "volume",
    [
        "      - ./bin:/app/bin\n",
        "      - ./node_modules/.bin:/app/node_modules/.bin\n",
        "      - /opt/app/bin:/opt/app/bin\n",
        "      - /usr/share/zoneinfo:/usr/share/zoneinfo\n",
        "      - ./.github/ISSUE_TEMPLATE:/x\n",
        "      - ./.git/objects:/x\n",
        "      - ~/.claude-docker:/data\n",
        "      - ./my.github:/x\n",
        "      - ~/projects/app:/app\n",
        "      - claude_state:/root/.claude\n",
        "      - ${CLAUDE_DIR}:/data\n",
        "      - ./src:/app/src\n",
    ],
)
def test_a_runner_mount_that_is_not_a_control_plane_is_silent(tmp_path: Path, volume: str) -> None:
    assert _run(tmp_path, _runner(volume)) == [], volume


@pytest.mark.parametrize("name", ["CLAUDE.md", "AGENTS.md", "GEMINI.md"])
def test_a_named_volume_is_never_a_host_path(tmp_path: Path, name: str) -> None:
    """`CLAUDE.md:/app/CLAUDE.md` with no `./` is a named volume called `CLAUDE.md`, not the host file."""
    assert _run(tmp_path, _runner(f"      - {name}:/app/{name}\n")) == [], name
    assert _rules(_run(tmp_path, _runner(f"      - ./{name}:/app/{name}\n"))) == [(_MOUNT, "medium")], name


# --- SSH login and git config (#1287 review) -------------------------------------------------------

_HOME_FORMS = ["~/", "$HOME/", "${HOME}/", "/home/dev/", "/Users/dev/"]
_LOGIN_AND_GIT = [
    (".ssh/authorized_keys", "log into the host"),
    (".ssh/authorized_keys2", "log into the host"),
    (".ssh", "log into the host"),
    (".ssh/config", "`ProxyCommand` or `LocalCommand`"),
    (".ssh/rc", "sshd runs it on the host"),
    (".gitconfig", "core.fsmonitor"),
    (".config/git", "core.fsmonitor"),
    (".config/git/config", "core.fsmonitor"),
]


@pytest.mark.parametrize("home", _HOME_FORMS)
@pytest.mark.parametrize(("path", "consequence"), _LOGIN_AND_GIT)
def test_a_writable_ssh_login_or_git_config_path_fires(
    tmp_path: Path, home: str, path: str, consequence: str
) -> None:
    """A key added to `authorized_keys` logs into the host; a git config sets `core.fsmonitor` or
    `core.hooksPath`, which git on the host runs at the user's next command."""
    source = home + path
    findings = _run(tmp_path, _runner(f'      - "{source}:/mnt/x"\n'))
    assert _rules(findings) == [(_MOUNT, "medium")], source
    assert consequence in findings[0].message and "from the host" in findings[0].message, findings[0].message


@pytest.mark.parametrize(
    ("source", "consequence"),
    [
        ("${SSH_DIR:-~/.ssh}", "log into the host"),
        ("${KEYS:-~/.ssh/authorized_keys}", "log into the host"),
        ("${HOME:?set HOME}/.gitconfig", "core.fsmonitor"),
        ("${GITCFG:-~/.config/git}", "core.fsmonitor"),
    ],
)
def test_a_defaulted_ssh_login_or_git_config_source_fires(tmp_path: Path, source: str, consequence: str) -> None:
    findings = _run(tmp_path, _runner(f'      - "{source}:/mnt/x"\n'))
    assert _rules(findings) == [(_MOUNT, "medium")], source
    assert consequence in findings[0].message


@pytest.mark.parametrize(
    "volume",
    [
        "      - ~/.ssh/authorized_keys:/home/agent/.ssh/authorized_keys:ro\n",
        "      - ~/.ssh:/home/agent/.ssh:ro\n",
        "      - ~/.ssh/config:/home/agent/.ssh/config:ro\n",
        "      - $HOME/.ssh/rc:/home/agent/.ssh/rc:ro\n",
        "      - /home/dev/.ssh:/home/agent/.ssh:ro,z\n",
        "      - $HOME/.gitconfig:/root/.gitconfig:ro\n",
        "      - ${HOME}/.config/git:/root/.config/git:readonly\n",
        "      - /Users/dev/.config/git/config:/root/.config/git/config:ro\n",
        "      - type: bind\n        source: ~/.gitconfig\n        target: /root/.gitconfig\n        read_only: true\n",
    ],
)
def test_a_read_only_ssh_login_or_git_config_mount_is_silent(tmp_path: Path, volume: str) -> None:
    """FP-bait: read-only is the fix. The writable twin fires."""
    assert _run(tmp_path, _runner(volume)) == [], volume
    writable = volume.replace(":ro,z", "").replace(":ro", "").replace(":readonly", "")
    writable = writable.replace("        read_only: true\n", "")
    assert _rules(_run(tmp_path, _runner(writable))) == [(_MOUNT, "medium")], writable


@pytest.mark.parametrize(
    "source",
    [
        "~/.gitconfig.d-notes",
        "~/.config/gitk",
        "~/.config/git-credential-helper-docs",
        "~/.config/git/ignore",
        "~/docs/.gitconfig",
        "./.gitconfig",
        "./fixtures/authorized_keys",
        "./fixtures/.ssh/authorized_keys",
        "~/.ssh/known_hosts",
        "./fixtures/.ssh/config",
        "./.ssh/rc",
        "~/.ssh/config.bak",
        "~/.ssh/rc.d",
        "~/.ssh/config/notes",
    ],
)
def test_a_near_miss_of_an_ssh_login_or_git_config_path_is_silent(tmp_path: Path, source: str) -> None:
    """FP-bait: only the paths git and sshd load from a home directory count. A repo's own `.gitconfig`,
    a fixture `authorized_keys`, and `known_hosts` (RT003's, as part of `.ssh`) are not doors."""
    assert _run(tmp_path, _runner(f'      - "{source}:/mnt/x"\n')) == [], source


def test_a_non_runner_writing_ssh_login_or_git_config_is_silent(tmp_path: Path) -> None:
    volumes = (
        "    volumes:\n"
        "      - ~/.ssh/authorized_keys:/root/.ssh/authorized_keys\n"
        "      - ~/.gitconfig:/root/.gitconfig\n"
        "      - ~/.config/git:/root/.config/git\n"
    )
    assert _run(tmp_path, "services:\n  web:\n    image: node:22\n" + volumes) == []
    # Built locally but running its own `command:`: not even a probable runner.
    assert _run(tmp_path, "services:\n  tool:\n    build: .\n    command: make\n" + volumes) == []
    labelled = f"services:\n  agent:\n    image: node:22\n{_LABELLED}" + volumes
    assert _rules(_run(tmp_path, labelled)) == [(_MOUNT, "medium")] * 3


def test_a_writable_git_config_on_a_probable_runner_is_a_low_review_signal(tmp_path: Path) -> None:
    """The marker reads a `.gitconfig` mount as git-credential evidence, so the mount is both the evidence
    and the finding: capped LOW and surfaced, as RT003 does for the same shape."""
    compose = "services:\n  bot:\n    build: .\n    volumes:\n      - ~/.gitconfig:/root/.gitconfig\n"
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_P_MOUNT, "low")]
    assert _is_review_finding(findings[0]) and "mounts a git credential" in findings[0].message


@pytest.mark.parametrize(
    ("source", "sibling"),
    [
        ("~/.ssh/authorized_keys", RunnerCredentialFileMountGuard),
        ("${HOME}/.ssh", RunnerCredentialFileMountGuard),
        ("/Users/dev/.ssh/authorized_keys", RunnerCredentialFileMountGuard),
        ("/home/dev/.ssh/authorized_keys", ComposeSensitiveHostMountGuard),
        ("/home/dev/.ssh", ComposeSensitiveHostMountGuard),
        ("~/.ssh/config", RunnerCredentialFileMountGuard),
        ("/home/dev/.ssh/rc", ComposeSensitiveHostMountGuard),
    ],
)
def test_an_ssh_login_path_carries_the_read_and_the_write_finding(
    tmp_path: Path, source: str, sibling: type[RunnerCredentialFileMountGuard | ComposeSensitiveHostMountGuard]
) -> None:
    """The one exception to "one mount, one rule id": RT003 or compose-sensitive-host-mount reports `.ssh`
    as a credential the runner can READ; this rule reports a login it can WRITE. Different claims, so a
    sibling's pragma does not silence this one."""
    compose = _runner(f"      - {source}:/home/agent/.ssh\n")
    findings = _run(tmp_path, compose)
    assert _lines(findings) == ["7"] and "host user's SSH" in findings[0].message, source
    assert _lines(sibling().run(tmp_path, mkprofile(tmp_path, features={"docker"}))) == ["7"], source
    pragma = "# security: allow-runner-credential-file-mount\n# security: allow-sensitive-host-mount\n"
    assert _lines(_run(tmp_path, pragma + compose)) == ["9"], source


@pytest.mark.parametrize(
    "source", ["~/.claude", "~/.claude.json", "${HOME}/.codex", "/home/dev/.gemini/settings.json", "~/.claude/projects"]
)
def test_a_writable_agent_login_store_carries_the_read_and_the_write_finding(tmp_path: Path, source: str) -> None:
    """The second exception to "one mount, one rule id": RT003 reports the login the runner can READ, this
    rule the hooks, MCP servers and permissions it can WRITE. RT003's pragma does not silence this one."""
    compose = _runner(f"      - {source}:/home/agent/.claude\n")
    assert _rules(_run(tmp_path, compose)) == [(_MOUNT, "medium")], source
    profile = mkprofile(tmp_path, features={"docker"})
    assert _lines(RunnerCredentialFileMountGuard().run(tmp_path, profile)) == ["7"], source
    pragma = "# security: allow-runner-credential-file-mount\n"
    assert _lines(_run(tmp_path, pragma + compose)) == ["8"], source


def test_a_credential_file_inside_a_login_store_stays_rt003s_alone(tmp_path: Path) -> None:
    """Writing a token file plants nothing that runs, so only RT003's read claim applies (narrowing check
    for the login-store exception above)."""
    compose = _runner("      - ~/.claude/.credentials.json:/home/agent/.claude/.credentials.json\n")
    assert _run(tmp_path, compose) == []
    profile = mkprofile(tmp_path, features={"docker"})
    assert _lines(RunnerCredentialFileMountGuard().run(tmp_path, profile)) == ["7"]


@pytest.mark.parametrize("source", ["~/.gitconfig", "~/.config/git", "/home/dev/.config/git/config"])
def test_git_config_is_not_a_credential_so_only_this_rule_reports_it(tmp_path: Path, source: str) -> None:
    """No overlap with RT003 here: a git config is not a credential shape (a credential HELPER's store is,
    and stays RT003's)."""
    findings = _run(tmp_path, _runner(f"      - {source}:/root/.gitconfig\n"))
    assert _rules(findings) == [(_MOUNT, "medium")], source
    profile = mkprofile(tmp_path, features={"docker"})
    assert RunnerCredentialFileMountGuard().run(tmp_path, profile) == [], source
    assert ComposeSensitiveHostMountGuard().run(tmp_path, profile) == [], source


def test_a_locally_built_llm_app_is_not_a_runner_here(tmp_path: Path) -> None:
    """The probable tier's provider-key signal stays off, as in RT002 and RT003: an LLM app is not a runner."""
    compose = (
        "services:\n"
        "  api:\n"
        "    build: .\n"
        "    environment:\n"
        "      ANTHROPIC_API_KEY: ${ANTHROPIC_API_KEY}\n"
        "    volumes:\n"
        "      - ./prompts/AGENTS.md:/app/prompts/AGENTS.md\n"
    )
    assert _run(tmp_path, compose) == []
    socket = compose.replace("    volumes:\n", "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n")
    assert _rules(_run(tmp_path, socket)) == [(_P_MOUNT, "low")]


# --- the workspace exclusion (Marconi, #1195) ------------------------------------------------------


def test_control_plane_files_inside_the_workspace_are_excluded(tmp_path: Path) -> None:
    """A coding runner writes its own checkout, `.github/workflows` and `CLAUDE.md` included."""
    workspace = "      - .:/workspace\n"
    inside = (
        "      - ./.github/workflows:/workspace/.github/workflows\n"
        "      - ./CLAUDE.md:/workspace/CLAUDE.md\n"
        "      - ./.claude:/home/agent/.claude\n"
    )
    assert _run(tmp_path, _runner(workspace + inside)) == []
    # The same three mounts without the workspace fire: the exclusion is what silenced them.
    assert _rules(_run(tmp_path, _runner(inside))) == [(_MOUNT, "medium")] * 3


@pytest.mark.parametrize("root", [".", "./", "$PWD", "${PWD}"])
def test_every_spelling_of_the_project_root_is_a_workspace(tmp_path: Path, root: str) -> None:
    inside = "      - ./.git:/repo/.git\n"
    assert _run(tmp_path, _runner(f'      - "{root}:/repo"\n' + inside)) == [], root
    assert _rules(_run(tmp_path, _runner(inside))) == [(_MOUNT, "medium")]


def test_the_bind_at_working_dir_is_the_workspace(tmp_path: Path) -> None:
    volumes = "      - ./app:/repo/\n      - ./app/.claude:/home/agent/.claude\n"
    assert _run(tmp_path, _runner(volumes, extra='    working_dir: "/repo"\n')) == []
    # Without `working_dir:`, `./app` is not a workspace and its `.claude` fires.
    assert _rules(_run(tmp_path, _runner(volumes))) == [(_MOUNT, "medium")]
    # And a sibling directory of the workspace is not inside it.
    other = "      - ./app:/repo\n      - ./other/.claude:/home/agent/.claude\n"
    assert _rules(_run(tmp_path, _runner(other, extra="    working_dir: /repo\n"))) == [(_MOUNT, "medium")]


@pytest.mark.parametrize(
    "volumes",
    [
        "      - .:/workspace\n      - ~/.claude:/root/.claude\n",  # outside the checkout
        "      - .:/workspace\n      - ../shared/.claude:/root/.claude\n",  # climbs out of it
        "      - .:/workspace\n      - /usr/local/bin:/host-bin\n",
        "      - .:/workspace:ro\n      - ./.github:/workspace/.github\n",  # a read-only workspace
    ],
)
def test_the_workspace_excludes_only_what_it_already_exposes(tmp_path: Path, volumes: str) -> None:
    assert _rules(_run(tmp_path, _runner(volumes))) == [(_MOUNT, "medium")], volumes


def _run_in(tmp_path: Path, subdir: str, compose: str) -> list[Finding]:
    (tmp_path / subdir).mkdir(parents=True, exist_ok=True)
    return _run(tmp_path, compose, name=f"{subdir}/docker-compose.yml")


def test_a_parent_dir_workspace_excludes_the_control_plane_inside_it(tmp_path: Path) -> None:
    """#1287 R1 M1: from `docker/`, `..:/workspace` at `working_dir:` is the checkout; `../.github` is inside it."""
    inside = "      - ../.github/workflows:/workspace/.github/workflows\n      - ../CLAUDE.md:/workspace/CLAUDE.md\n"
    wd = "    working_dir: /workspace\n"
    assert _run_in(tmp_path / "a", "docker", _runner("      - ..:/workspace\n" + inside, extra=wd)) == []
    assert _rules(_run_in(tmp_path / "b", "docker", _runner(inside, extra=wd))) == [(_MOUNT, "medium")] * 2
    # A `..` AFTER the workspace climbs out of it, and out of the repo.
    out = "      - ..:/workspace\n      - ../../shared/.claude:/root/.claude\n"
    assert _lines(_run_in(tmp_path / "c", "docker", _runner(out, extra=wd))) == ["9"]


@pytest.mark.parametrize("subdir", ["docker", ".devcontainer", "deploy/compose"])
def test_a_bind_of_the_repo_root_from_a_subdir_is_the_workspace(tmp_path: Path, subdir: str) -> None:
    """`..` from `docker/docker-compose.yml` names the repo root: the checkout, with no `working_dir:`."""
    up = "/".join([".."] * len(subdir.split("/")))
    inside = f"      - {up}/.github/workflows:/workspace/.github/workflows\n"
    assert _run_in(tmp_path, subdir, _runner(f"      - {up}:/workspace\n" + inside)) == [], subdir
    assert _rules(_run_in(tmp_path, subdir, _runner(inside))) == [(_MOUNT, "medium")], subdir


@pytest.mark.parametrize(
    ("subdir", "volumes"),
    [
        # From a root-level file `..` is the directory ABOVE the checkout: every sibling repo.
        ("", "      - ..:/workspace\n      - ../.github/workflows:/workspace/.github/workflows\n"),
        ("docker", "      - ../..:/workspace\n      - ../../.claude:/root/.claude\n"),
        # #1287 R2 M1: `$PWD` is the shell's directory, so `${PWD}/..` may be above the repo too.
        ("docker", "      - ${PWD}/..:/workspace\n      - ${PWD}/../sibling/.claude:/x\n"),
        ("docker", "      - $PWD/app:/workspace\n      - $PWD/app/.claude:/x\n"),
    ],
)
@pytest.mark.parametrize("working_dir", ["", "    working_dir: /workspace\n"])  # #1287 R2 L1
def test_a_bind_not_provably_inside_the_repo_is_not_a_workspace(
    tmp_path: Path, subdir: str, volumes: str, working_dir: str
) -> None:
    compose = _runner(volumes, extra=working_dir)
    findings = _run_in(tmp_path, subdir, compose) if subdir else _run(tmp_path, compose)
    assert _rules(findings) == [(_MOUNT, "medium")], (subdir, volumes, working_dir)


@pytest.mark.parametrize("var", ["${UP:-..}", "${UP}", "$UP", "app/${SUB:-x}"])
def test_a_variable_after_the_start_is_never_inside_the_repo(tmp_path: Path, var: str) -> None:
    """#1287 R3 M1: `./${UP:-..}` can expand to `..`, so it is not provably the checkout."""
    volumes = f'      - "./{var}:/w"\n      - "./{var}/.claude:/x"\n'
    assert _lines(_run(tmp_path, _runner(volumes, extra="    working_dir: /w\n"))) == ["9"], var


@pytest.mark.parametrize("source", ["${APP:-./app}", "${APP:-./app/}", "./app"])
def test_a_leading_default_is_still_read_as_a_workspace(tmp_path: Path, source: str) -> None:
    """The twin: a LEADING `${VAR:-default}` is resolved to its default first, so it still excuses."""
    volumes = f'      - "{source}:/w"\n      - "./app/.claude:/x"\n'
    assert _run(tmp_path, _runner(volumes, extra="    working_dir: /w\n")) == [], source
    assert _lines(_run(tmp_path, _runner('      - "./app/.claude:/x"\n', extra="    working_dir: /w\n"))) == ["8"]


def test_an_intermediate_parent_inside_the_repo_is_a_workspace(tmp_path: Path) -> None:
    """`..` from `deploy/compose/` is `deploy/`, inside the repo: what lies under it is already writable."""
    inside = "      - ../.github/workflows:/x\n"
    assert _run_in(tmp_path / "a", "deploy/compose", _runner("      - ..:/workspace\n" + inside)) == []
    assert _rules(_run_in(tmp_path / "b", "deploy/compose", _runner(inside))) == [(_MOUNT, "medium")]


@pytest.mark.parametrize(
    ("workspace", "inner"),
    [
        ("/", "/usr/local/bin"),  # no guard reports `/` itself: excusing under it was a silent miss
        ("C:\\\\", "C:\\\\Users\\\\dev\\\\.claude"),
        ("/home", "/home/dev/.claude"),
        ("/Users", "/Users/dev/.claude"),  # #1287 R2 L2: parents no guard reports
        ("/opt", "/opt/homebrew/bin"),
        ("/mnt", "/mnt/data/.git/hooks"),
        ("~/code/app", "~/code/app/.claude"),  # an absolute checkout cannot be shown to be this repo
    ],
)
def test_a_host_path_outside_the_repo_is_never_a_workspace(tmp_path: Path, workspace: str, inner: str) -> None:
    """THE INVARIANT: the workspace exclusion only excuses what is provably inside the scanned repo."""
    volumes = f'      - "{workspace}:/workspace"\n      - "{inner}:/x"\n'
    assert _lines(_run(tmp_path, _runner(volumes, extra="    working_dir: /workspace\n"))) == ["9"], workspace
    # The same shape with a real checkout at `working_dir:` is still excused.
    checkout = '      - "./app:/workspace"\n      - "./app/.claude:/x"\n'
    assert _run(tmp_path, _runner(checkout, extra="    working_dir: /workspace\n")) == []


@pytest.mark.parametrize(
    ("volumes", "line"),
    [
        ("      - ~/.claude:/workspace\n      - ~/.claude/commands:/root/.claude/commands\n", ["8", "9"]),
        ("      - ./.github:/workspace\n      - ./.github/workflows:/x\n", ["8", "9"]),
        ("      - ~:/workspace\n      - ~/.claude:/root/.claude\n", ["9"]),  # `~` is RT003's
    ],
)
def test_a_control_plane_or_credential_at_working_dir_is_not_a_workspace(
    tmp_path: Path, volumes: str, line: list[str]
) -> None:
    findings = _run(tmp_path, _runner(volumes, extra="    working_dir: /workspace\n"))
    assert _lines(findings) == line, volumes


# --- runner gate, tiers, borders ---------------------------------------------------------------


def test_multi_service_only_the_runner_fires(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: nginx:1.27\n"
        "    volumes:\n"
        "      - ~/.claude:/root/.claude\n"
        "  agent:\n"
        "    image: alpine:3\n"
        f"{_LABELLED}"
        "    volumes:\n"
        "      - ~/.claude:/root/.claude\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_MOUNT, "medium")]
    assert _lines(findings) == ["11"] and "'agent'" in findings[0].message


def test_a_non_runner_writing_control_plane_paths_is_silent(tmp_path: Path) -> None:
    compose = "services:\n  web:\n    image: node:22\n    volumes:\n      - ~/.claude:/root/.claude\n"
    assert _run(tmp_path, compose) == []


def test_probable_runner_fires_low_as_a_review_signal(tmp_path: Path) -> None:
    compose = (
        "services:\n"
        "  bot:\n"
        "    build: .\n"
        "    volumes:\n"
        "      - /var/run/docker.sock:/var/run/docker.sock\n"
        "      - ~/.claude:/home/bot/.claude\n"
        "      - ./.github:/repo/.github:ro\n"
    )
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_P_MOUNT, "low")]
    assert _is_review_finding(findings[0])
    assert 'agentsec.runner: "true"' in findings[0].message
    assert "looks like it runs code it did not ship" in findings[0].message
    assert "docker socket" in findings[0].message


@pytest.mark.parametrize(
    "volume",
    [
        "      - /root/.claude:/root/.claude\n",
        "      - /root/.local/bin:/host-bin\n",
        "      - /root/.bashrc:/root/.bashrc\n",
        # The SSH login exception does not reach a writable `/root`: the sibling already reports the write.
        "      - /root/.ssh/authorized_keys:/root/.ssh/authorized_keys\n",
        "      - /root/.ssh:/root/.ssh\n",
        "      - /root/.gitconfig:/root/.gitconfig\n",
        "      - /root/.config/git/config:/root/.config/git/config\n",
    ],
)
def test_a_mount_the_writable_host_root_guard_reports_is_left_to_it(tmp_path: Path, volume: str) -> None:
    """Border (Rule 1): the sibling fires on the same line, this guard stays silent there."""
    compose = _runner(volume)
    assert _run(tmp_path, compose) == []
    sibling = ComposeWritableHostRootMountGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))
    assert _lines(sibling) == ["7"], volume


def test_a_sibling_pragma_does_not_resurface_the_mount_under_this_id(tmp_path: Path) -> None:
    compose = _runner("      - /root/.claude:/root/.claude\n") + "# security: allow-writable-host-root-mount\n"
    assert _run(tmp_path, compose) == []


@pytest.mark.parametrize(
    "volume",
    [
        "      - ~/.claude/.credentials.json:/root/.claude/.credentials.json\n",
        "      - ./.github/deploy.pem:/repo/.github/deploy.pem\n",
        "      - ~/.config/gh:/root/.claude/gh\n",
    ],
)
def test_a_mount_the_credential_mount_guard_reports_is_left_to_it(tmp_path: Path, volume: str) -> None:
    """Border with RT003: a control-plane path that is also a credential carries RT003's id only."""
    compose = _runner(volume)
    assert _run(tmp_path, compose) == []
    rt003 = RunnerCredentialFileMountGuard().run(tmp_path, mkprofile(tmp_path, features={"docker"}))
    assert _lines(rt003) == ["7"], volume


def test_an_unreadable_sibling_anchor_defers_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def scan(self: object, text: str, location: str) -> list[Finding]:
        return [Finding(check_id="x", severity="high", title="x", location="no-line", message="x")]

    monkeypatch.setattr(ComposeWritableHostRootMountGuard, "_scan", scan)
    assert _rules(_run(tmp_path, _runner("      - ~/.claude:/root/.claude\n"))) == [(_MOUNT, "medium")]


def test_dev_compose_file_is_skipped(tmp_path: Path) -> None:
    assert _run(tmp_path, _runner("      - ~/.claude:/root/.claude\n"), name="docker-compose.dev.yml") == []


def test_pragma_silences_the_file_and_a_quoted_one_does_not(tmp_path: Path) -> None:
    body = _runner("      - ~/.claude:/root/.claude\n")
    assert _run(tmp_path, f"{_PRAGMA}\n{body}") == []
    quoted = body.replace("    image: alpine:3\n", f'    image: alpine:3\n    command: ["echo", "{_PRAGMA}"]\n')
    assert _rules(_run(tmp_path, quoted)) == [(_MOUNT, "medium")]


def test_applies_only_with_docker(tmp_path: Path) -> None:
    guard = RunnerWritableControlPlaneGuard()
    assert guard.applies(mkprofile(tmp_path, features={"docker"}))
    assert not guard.applies(mkprofile(tmp_path, features={"python"}))


# --- aliases -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "aliased",
    [
        "    volumes: *vols\n",
        "    volumes:\n      - *one\n",
        "    <<: *base\n",
    ],
)
def test_every_alias_that_can_add_a_mount_is_reported(tmp_path: Path, aliased: str) -> None:
    compose = f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}{aliased}"
    findings = _run(tmp_path, compose)
    assert _rules(findings) == [(_ALIAS, "low")], aliased
    assert _is_review_finding(findings[0])


def test_an_alias_that_cannot_add_a_mount_is_silent(tmp_path: Path) -> None:
    compose = f"services:\n  agent:\n    image: alpine:3\n{_LABELLED}    environment: *env\n"
    assert _run(tmp_path, compose) == []


# --- #1286: a locally built docker-socket proxy is not a probable runner -------------------------

_PROXY_COMPOSE = (
    "services:\n"
    "  docker-proxy:\n"
    "    build:\n      context: ./proxy\n"
    "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n      - ~/.claude:/root/.claude\n"
)


@pytest.mark.parametrize(
    ("base", "expected"),
    [
        ("tecnativa/docker-socket-proxy:v0.4.2", []),
        ("python:3.12", [(_P_MOUNT, "low")]),  # narrowing check: any other base stays probable
    ],
)
def test_a_socket_proxy_build_is_not_a_probable_runner(
    tmp_path: Path, base: str, expected: list[tuple[str, str]]
) -> None:
    (tmp_path / "proxy").mkdir()
    assert _rules(_run(tmp_path, _PROXY_COMPOSE, {"proxy/Dockerfile": f"FROM {base}\n"})) == expected


# --- stack review round 6: OpenCode's store keeps its write finding beside RT003's read -----------


@pytest.mark.parametrize(
    "source", ["~/.local/share/opencode/AGENTS.md", "$HOME/.local/share/opencode/.mcp.json"]
)
def test_a_config_file_in_the_opencode_login_store_carries_the_read_and_the_write_finding(
    tmp_path: Path, source: str
) -> None:
    """RT003 claims `~/.local/share/opencode` as a login store (#1285); like `~/.claude`, a config file
    inside it is still this rule's write claim, so both fire (it fired here before RT003 knew the store)."""
    compose = _runner(f"      - {source}:/home/agent/x\n")
    assert _rules(_run(tmp_path, compose)) == [(_MOUNT, "medium")], source
    profile = mkprofile(tmp_path, features={"docker"})
    assert _lines(RunnerCredentialFileMountGuard().run(tmp_path, profile)) == ["7"], source


def test_the_opencode_login_file_itself_stays_rt003s_alone(tmp_path: Path) -> None:
    compose = _runner("      - ~/.local/share/opencode/auth.json:/home/agent/auth.json\n")
    assert _run(tmp_path, compose) == []
    profile = mkprofile(tmp_path, features={"docker"})
    assert _lines(RunnerCredentialFileMountGuard().run(tmp_path, profile)) == ["7"]
