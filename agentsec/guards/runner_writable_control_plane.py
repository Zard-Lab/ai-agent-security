"""Guard: an agent runner can write a control-plane path (#1195 RT004, credit ITMC Ltd).

    services:
      agent:
        build: .                                  # its Dockerfile is FROM an agent-runner image
        working_dir: /workspace
        volumes:
          - .:/workspace                          # its workspace: excluded, a coding runner writes it
          - ~/.claude:/home/agent/.claude         # the host's agent config: hooks, MCP, permissions
          - /usr/local/bin:/opt/host-bin          # a directory on the host's PATH

An agent runner is a service that executes code it did not ship: an agent's tool calls, a
repository's build or test commands, PR-supplied scripts. RT003 is about what that code can READ.
This rule is about what it can CHANGE that something outside the run trusts later: a file another
program loads as instructions, configuration or an executable. A prompt injection or a malicious PR
that writes one of them runs again after the task ends, on the host, in CI, or in every later task
of the runner itself. A runner is what `compose_service_runs_untrusted_code` says it is, and its
reason is quoted in every finding.

Fires on a WRITABLE bind mount (no `:ro`, no `read_only: true`) whose HOST path is:
  * agent configuration or instructions: a `.claude`, `.codex`, `.cursor` or `.gemini` directory
    (or anything inside one), `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.mcp.json`,
    `.claude.json`;
  * CI or VCS control: `.github` (whole, `workflows/`, `actions/`), `.gitlab-ci.yml`, `.git` (whole,
    `hooks/`, `config`);
  * a directory on the host's PATH: `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`,
    `/usr/local/sbin`, `/opt/homebrew/bin` (or a file in one), the whole `/usr`, `/usr/local` or
    `/opt/homebrew`, and under a home directory `bin`, `.local/bin`, `.cargo/bin`, `go/bin` (and
    `.local`, `.cargo` whole);
  * a shell startup file in a home directory (`.bashrc`, `.bash_profile`, `.profile`, `.zshrc`,
    `.zprofile`);
  * a host user's SSH login (the `.ssh` directory whole, or the `authorized_keys` or `authorized_keys2`
    file in it): a key the runner adds logs into the host; and the two files in it that run commands
    on the host, `config` (a `ProxyCommand` runs at the user's next ssh) and `rc` (sshd runs it at
    the user's next SSH login);
  * a host user's git configuration (`.gitconfig`, `.config/git` whole, `.config/git/config`):
    `core.fsmonitor` or `core.hooksPath` set there runs on the host at the user's next git command.
Only the HOST path is read. The runner's own agent state, kept in a directory or named volume only
the runner uses (`./runner-claude:/home/agent/.claude`), is how a containerised agent keeps its login:
it persists what a task writes, but nothing outside the runner loads it. Sharing the HOST's
`~/.claude` is different: the operator's own next session on the host loads what the runner wrote.

The runner's WORKSPACE is excluded (Marconi, #1195): a coding runner is meant to write its own
checkout, `.github/workflows` and `CLAUDE.md` included. THE INVARIANT: the exclusion only excuses what
is provably inside the scanned repo. Host paths are resolved from the compose file's directory; an
absolute, home or drive path, `$PWD` followed by anything, or a `..` that climbs above the repo is
never inside it, and neither is a path with a variable after its start (`./${UP:-..}`). A workspace
is a writable, in-repo bind that is the project root (the compose file's
directory, `.`, `$PWD`, or a `..` above it that stays in the repo, so `..` from
`docker/docker-compose.yml`) or sits at the service's `working_dir:`, and is not itself a
control-plane path. A mount whose in-repo path lies under a workspace's is skipped: the runner could
already write it through the checkout. So `/`, `/Users`, `~/code/app`, `${PWD}/..` or a root-level
`..` never excuse anything, whatever `working_dir:` says.

Severity: MEDIUM on a proven runner. A service that only `compose_service_probably_runs_untrusted_code`
(built locally, runs its image's own command, and mounts the docker socket or a git credential) gets
LOW, as a review signal. A `:ro` mount is silent: read-only is the fix.

Stays silent on a mount `compose-sensitive-host-mount`, `compose-writable-host-root-mount` or
`runner-credential-file-mount` already reports (`/root/.local/bin`, a whole home directory,
`~/.claude/.credentials.json`): one mount never carries two rule ids, and those are recomputed without
their pragma, so a mount audited under one of them does not re-surface here. THE TWO EXCEPTIONS are an
SSH login path (RT003 and `compose-sensitive-host-mount` report `.ssh` as a credential the runner can
READ, this rule as a login it can WRITE) and an agent login store mounted at its root or at a config file
inside it (RT003 reports the login it can READ, this rule the hooks, MCP servers and permissions it can
WRITE): the line carries both ids and their pragmas do not silence this one. `compose-writable-host-root-mount` reports the write itself, so `/root/.ssh` stays its alone.
A runner whose `volumes:`
(or a `<<:` merge key) uses a YAML alias gets one LOW review finding saying the aliased part was not
read. Not read, so silent: a named volume (not a host path, though it persists), `volumes_from:`,
`extends:`, and a `${VAR}` source with no default.

Dev compose files (`is_dev_compose_file`) are skipped, as by every compose guard.
Suppress an audited file with `# security: allow-runner-writable-control-plane` anywhere in it.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    ComposeMount,
    Guard,
    compose_service_aliases_under,
    compose_service_keys,
    compose_service_mounts,
    compose_service_probably_runs_untrusted_code,
    compose_service_runs_untrusted_code,
    is_dev_compose_file,
    iter_compose_files,
    iter_compose_services,
    pragma_present,
    read,
    rel,
)
from .compose_writable_host_root_mount import ComposeWritableHostRootMountGuard
from .runner_credential_file_mount import (
    _HOME_AGENT_LOGIN_PATHS,
    _HOME_AGENT_LOGIN_STORES,
    _credential_file,
    _credential_shape,
    _home_depth,
    _resolve,
    _sibling_lines,
)

_ID = "runner-writable-control-plane"
_PRAGMA = f"# security: allow-{_ID}"
_STANDARDS = ["OWASP-LLM:LLM06", "CWE-250"]

_RULE_MOUNT = f"{_ID}/writable-control-plane"
_RULE_PROBABLE_MOUNT = f"{_ID}/probable-writable-control-plane"
_RULE_ALIAS = f"{_ID}/unread-alias"

# The service-level keys through which an alias can add a mount.
_MOUNT_REACHING_KEYS = frozenset({"volumes", "<<"})

# (what the path is, what happens after the runner writes it).
_Shape = tuple[str, str]

_AGENT_CONSEQUENCE = (
    "the host's coding agent loads it on its next session: instructions, hooks that run commands, MCP "
    "servers and permission rules"
)
_AGENT_DIRS = frozenset({".claude", ".codex", ".cursor", ".gemini"})
_AGENT_FILES = frozenset({"claude.md", "claude.local.md", "agents.md", "gemini.md", ".mcp.json", ".claude.json"})
_CI_CONSEQUENCE = "a workflow it changes runs in CI, with the repository's secrets, once it is committed"
_GIT_CONSEQUENCE = "git runs its hooks and config on the host at the next git command in that checkout"
_BIN_CONSEQUENCE = "the host runs whatever it plants there the next time that command is called"

# Directories on a host's PATH (a file inside one counts too), and their parents, which hold them.
_BIN_DIRS: tuple[tuple[str, ...], ...] = (
    ("bin",), ("sbin",), ("usr", "bin"), ("usr", "sbin"), ("usr", "local", "bin"), ("usr", "local", "sbin"),
    ("opt", "homebrew", "bin"),
)
_BIN_PARENTS: frozenset[tuple[str, ...]] = frozenset({("usr",), ("usr", "local"), ("opt", "homebrew")})
_HOME_BIN_DIRS: tuple[tuple[str, ...], ...] = (("bin",), (".local", "bin"), (".cargo", "bin"), ("go", "bin"))
_HOME_BIN_PARENTS: frozenset[tuple[str, ...]] = frozenset({(".local",), (".cargo",)})
_SHELL_RC = frozenset({".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile"})
# sshd's default `AuthorizedKeysFile` is `.ssh/authorized_keys .ssh/authorized_keys2`, under the user's home.
_AUTHORIZED_KEYS = frozenset({"authorized_keys", "authorized_keys2"})
_SSH_CONSEQUENCE = (
    "a public key it adds lets whoever holds the private half log into the host as that user over SSH"
)
# The files in `.ssh` that run a command on the host: ssh's client config and sshd's per-user login script.
_SSH_COMMAND_FILES: dict[str, _Shape] = {
    "config": (
        "a host user's SSH client config (`.ssh/config`)",
        "a `ProxyCommand` or `LocalCommand` it sets runs on the host at the user's next ssh",
    ),
    "rc": (
        "a host user's SSH login script (`.ssh/rc`)",
        "sshd runs it on the host at the user's next SSH login",
    ),
}
# Where git reads a user's global config: `~/.gitconfig` and `$XDG_CONFIG_HOME/git/config`.
_GIT_CONFIG_PATHS: frozenset[tuple[str, ...]] = frozenset({
    (".gitconfig",), (".config", "git"), (".config", "git", "config"),
})
_GIT_CONFIG_CONSEQUENCE = (
    "git on the host runs the commands it sets there (`core.fsmonitor`, `core.hooksPath`) at the user's "
    "next git command, in any repository"
)

# The project root as a compose source spells it (after `${VAR:-default}` resolution).
_PROJECT_ROOT_TOKENS = frozenset({"$PWD", "${PWD}"})


def _parts(path: str) -> list[str]:
    return [c for c in re.split(r"[\\/]+", path) if c not in ("", ".")]


def _repo_path(source: str, compose_dir: tuple[str, ...]) -> tuple[str, ...] | None:
    """A host path as components relative to the scanned repo's root, or `None` when it cannot be shown
    to lie inside the repo: an absolute, home or drive path, a `..` that climbs above the root, a
    variable anywhere after the start (`./${UP:-..}`), or `$PWD` followed by anything. `$PWD` alone is
    read as the compose file's directory (the shell's directory is that or the repo root; reading it
    as the narrower one only ever fires more). Relative paths resolve from the compose file's
    directory; a leading `${VAR:-default}` is read as its default first."""
    path = _resolve(source)
    parts = _parts(path)
    if parts and parts[0] in _PROJECT_ROOT_TOKENS:
        return compose_dir if len(parts) == 1 else None
    if path.startswith(("/", "\\", "~", "$")) or (parts and _DRIVE.match(parts[0])):
        return None
    if any("$" in part for part in parts):
        return None  # a variable mid-path (`./${UP:-..}`) can expand to anything, `..` included
    out = list(compose_dir)
    for part in parts:
        if part == "..":
            if not out:
                return None
            out.pop()
        else:
            out.append(part)
    return tuple(out)


_DRIVE = re.compile(r"^[A-Za-z]:$")


def _starts(parts: list[str], prefix: tuple[str, ...]) -> bool:
    return tuple(parts[: len(prefix)]) == prefix


def _agent_or_ci(parts: list[str]) -> _Shape | None:
    """Agent config, CI or git control anywhere in a path's components."""
    low = [p.lower() for p in parts]
    for i, part in enumerate(low):
        if part in _AGENT_DIRS:
            return f"agent configuration (a `{parts[i]}` directory)", _AGENT_CONSEQUENCE
        nxt = low[i + 1] if i + 1 < len(low) else None
        if part == ".github" and nxt in (None, "workflows", "actions"):
            return "the repository's GitHub Actions configuration", _CI_CONSEQUENCE
        if part == ".git" and nxt in (None, "hooks", "config"):
            return "the repository's git directory", _GIT_CONSEQUENCE
    if low and low[-1] in _AGENT_FILES:
        return f"agent instructions or configuration (`{parts[-1]}`)", _AGENT_CONSEQUENCE
    if low and low[-1] == ".gitlab-ci.yml":
        return "the repository's GitLab CI pipeline", _CI_CONSEQUENCE
    return None


def _home_rest(source: str) -> tuple[str, list[str], int]:
    """A HOST path resolved, as components, and how many of the leading ones name a home directory."""
    path = _resolve(source)
    parts = _parts(path)
    return path, parts, _home_depth(parts, path.startswith("/"))


def _ssh_login(source: str) -> _Shape | None:
    """A host user's SSH login, the `.ssh` directory, its `authorized_keys`, or a file in it that runs a
    command on the host (`config`, `rc`), or `None`. Home-scoped:
    sshd reads the file from the user's home, so `./fixtures/authorized_keys` is not one."""
    _path, parts, depth = _home_rest(source)
    rest = parts[depth:]
    if not depth or not rest or rest[0] != ".ssh":
        return None
    if len(rest) == 1:
        return "a host user's SSH directory (`.ssh`, which holds `authorized_keys`)", _SSH_CONSEQUENCE
    if len(rest) == 2 and rest[1] in _AUTHORIZED_KEYS:
        return f"a host user's SSH login keys (`{rest[1]}`)", _SSH_CONSEQUENCE
    if len(rest) == 2 and rest[1] in _SSH_COMMAND_FILES:
        return _SSH_COMMAND_FILES[rest[1]]
    return None


def _host_control_plane(source: str) -> _Shape | None:
    """What control-plane path a bind-mount HOST path is, or `None`. The container path is never read."""
    path, parts, depth = _home_rest(source)
    if not parts:
        return None
    absolute = path.startswith("/")
    rest = parts[depth:]
    if depth:
        login = _ssh_login(source)
        if login is not None:
            return login
        if tuple(rest) in _GIT_CONFIG_PATHS:
            return f"the host user's git configuration (`{'/'.join(rest)}`)", _GIT_CONFIG_CONSEQUENCE
        if len(rest) == 1 and rest[0] in _SHELL_RC:
            return f"a shell startup file (`{rest[0]}`)", "the host user's next shell runs what it adds"
        if any(_starts(rest, d) for d in _HOME_BIN_DIRS):
            return "a directory on the host user's PATH", _BIN_CONSEQUENCE
        if tuple(rest) in _HOME_BIN_PARENTS:
            return "a directory that holds one on the host user's PATH", _BIN_CONSEQUENCE
    elif absolute and any(_starts(parts, d) for d in _BIN_DIRS):
        return "a directory on the host's PATH", _BIN_CONSEQUENCE
    elif absolute and tuple(parts) in _BIN_PARENTS:
        return "a directory that holds the host's PATH directories", _BIN_CONSEQUENCE
    return _agent_or_ci(parts)


def _login_store_config(source: str) -> bool:
    """A host agent login store RT003 reports (`~/.claude`, `~/.claude.json`, `~/.codex`, `~/.gemini`,
    `~/.copilot`, `~/.local/share/opencode`),
    mounted at its root or at a non-credential file inside it. RT003 reports the login the runner can READ;
    this rule the hooks, MCP servers and permissions it can WRITE, so both fire, as for an SSH login. A
    credential file inside one (`~/.claude/.credentials.json`) stays RT003's alone."""
    _path, parts, depth = _home_rest(source)
    rest = parts[depth:]
    if not depth or not rest:
        return False
    lowered = tuple(p.lower() for p in rest)
    if lowered[0] in _HOME_AGENT_LOGIN_STORES:
        store_len = 1
    else:
        store_len = next((len(s) for s in _HOME_AGENT_LOGIN_PATHS if lowered[: len(s)] == s), 0)
        if not store_len:
            return False
    last = rest[-1].lower()
    return len(rest) == store_len or ("credential" not in last and _credential_file(rest[-1], generic_exempt=False) is None)


def _writable_root_lines(text: str) -> set[int]:
    """The lines `compose-writable-host-root-mount` reports, pragma or not. It reports the WRITE, so an SSH
    login path under `/root` stays its alone (`_sibling_lines` covers the other borders)."""
    lines: set[int] = set()
    for f in ComposeWritableHostRootMountGuard()._scan(text, ""):
        line = f.location.rpartition(":")[2]
        if line.isdigit():  # an unreadable anchor defers nothing: a duplicate, never a silent miss
            lines.add(int(line))
    return lines


def _norm_container(path: str) -> str:
    return path.strip().strip("\"'").rstrip("/") or "/"


def _workspaces(
    mounts: list[ComposeMount], working_dir: str | None, compose_dir: tuple[str, ...]
) -> list[tuple[str, ...]]:
    """The repo paths of the runner's writable workspace binds. THE INVARIANT: a workspace only ever
    excuses what is provably inside the scanned repo, so a bind outside it (`/`, `/Users`, `~/code`,
    `${PWD}/..`, `..` from a root-level file) is never one, whatever `working_dir:` says."""
    out: list[tuple[str, ...]] = []
    for m in mounts:
        if m.kind not in ("bind", "unknown") or m.read_only:  # `${PWD}` alone reads as `unknown`
            continue
        repo = _repo_path(m.source, compose_dir)
        if repo is None:
            continue
        project_root = repo == compose_dir[: len(repo)]  # the compose dir or a directory above it
        at_working_dir = working_dir is not None and _norm_container(m.target) == working_dir
        if not (project_root or at_working_dir):
            continue
        if _host_control_plane(m.source) is not None:
            continue  # a control-plane path is never a checkout: it would excuse what it holds
        out.append(repo)
    return out


def _inside(source: str, compose_dir: tuple[str, ...], workspaces: list[tuple[str, ...]]) -> bool:
    repo = _repo_path(source, compose_dir)
    return repo is not None and any(repo[: len(w)] == w for w in workspaces)


class RunnerWritableControlPlaneGuard(Guard):
    id = _ID
    title = "An agent runner can write a control-plane path"
    area = "Containers"
    surfacing_rule_prefixes = (f"{_ID}/probable-", _RULE_ALIAS)

    # FIRE-strings: the runner label + a writable bind of the repository's workflows.
    canary_plant = CanaryPlant(
        files={
            "docker-compose.runner-control-plane.yml": (
                "services:\n"
                "  agent:\n"
                "    image: alpine:3\n"
                "    labels:\n"
                '      agentsec.runner: "true"\n'
                "    volumes:\n"
                "      - ./.github/workflows:/repo/.github/workflows\n"
            ),
        },
        expects=frozenset({_RULE_MOUNT}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "docker" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in iter_compose_files(root):
            if is_dev_compose_file(f.name):
                continue
            text = read(f)
            if pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            location = rel(root, f)
            try:
                compose_dir = f.parent.relative_to(root).parts
            except ValueError:  # defensive: compose files come from under `root`; if not, only `.` counts
                compose_dir = ()
            sibling_lines: set[int] | None = None
            root_lines: set[int] = set()
            for name, _start, body in iter_compose_services(text):
                reason = compose_service_runs_untrusted_code(body, compose_file=f, root=root)
                is_probable = False
                if reason is None:
                    reason = compose_service_probably_runs_untrusted_code(
                        body, provider_key_counts=False, compose_file=f, root=root
                    )
                    is_probable = True
                if reason is None:
                    continue
                if sibling_lines is None:
                    sibling_lines = _sibling_lines(text)
                    root_lines = _writable_root_lines(text)
                mounts = compose_service_mounts(body)
                wd_values = compose_service_keys(body).get("working_dir", [])
                working_dir = _norm_container(wd_values[0]) if wd_values and wd_values[0] else None
                workspaces = _workspaces(mounts, working_dir, compose_dir)
                for mount in mounts:
                    if mount.kind != "bind" or mount.read_only or mount.lineno in root_lines:
                        continue
                    if _inside(mount.source, compose_dir, workspaces):
                        continue  # the workspace already exposes it
                    shape = _ssh_login(mount.source)
                    if shape is None:  # an SSH login is a write claim beside RT003's read claim: both fire
                        handed = mount.lineno in sibling_lines or (
                            _credential_shape(mount.source) is not None and not _login_store_config(mount.source)
                        )
                        if handed:
                            continue  # a border guard or RT003 reports it
                        shape = _host_control_plane(mount.source)
                    if shape is not None:
                        out.append(self._mount_finding(name, reason, mount, shape, location, is_probable))
                aliases = compose_service_aliases_under(body, _MOUNT_REACHING_KEYS)
                if aliases:
                    out.append(self._alias_finding(name, reason, aliases, location, is_probable))
        return out

    def _mount_finding(
        self, name: str, reason: str, mount: ComposeMount, shape: _Shape, location: str, probable: bool
    ) -> Finding:
        what, consequence = shape
        severity: Severity = "low" if probable else "medium"
        confirm = (
            " This is a review signal: the service only looks like an agent runner. If it is one,"
            ' add the label `agentsec.runner: "true"` to confirm it; if not, suppress with'
            f" `{_PRAGMA}`."
            if probable
            else ""
        )
        runs = "looks like it runs" if probable else "runs"
        return self._finding(
            severity, _RULE_PROBABLE_MOUNT if probable else _RULE_MOUNT, f"{location}:{mount.lineno}",
            f"Service '{name}' {runs} code it did not ship. Runner evidence: {reason}. It mounts {what} "
            f"from the host, writable (`{mount.source}` at `{mount.target}`). Code the runner executes, "
            f"including agent tool calls and repository or PR-supplied code, can change it, and "
            f"{consequence}.{confirm}",
        )

    def _alias_finding(
        self, name: str, reason: str, aliases: list[tuple[int, str]], location: str, probable: bool
    ) -> Finding:
        lineno, alias = aliases[0]
        runs = "looks like it runs" if probable else "runs"
        return self._finding(
            "low", _RULE_ALIAS, f"{location}:{lineno}",
            f"Service '{name}' {runs} code it did not ship. Runner evidence: {reason}. Part of its "
            f"definition comes from a YAML alias, {alias}. Aliases are not resolved, so a writable "
            "control-plane mount added through it was not checked. Review the anchored block by hand.",
        )

    def _finding(self, severity: Severity, rule: str, location: str, message: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=location,
            message=message,
            remediation=(
                "Mount it read-only (`:ro`), or not at all. Give the runner its own agent config (a named "
                "volume or a directory nothing else loads) instead of sharing the host's, and keep CI "
                "files, git hooks, git config, SSH keys and PATH directories out of what it can write. The runner's own "
                "workspace mount is not affected by this rule. "
                f"Suppress an audited file with `{_PRAGMA}`."
            ),
            rule=rule,
            standards=list(_STANDARDS),
        )
