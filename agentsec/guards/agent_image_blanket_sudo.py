r"""Guard: a container image that installs a coding agent also grants blanket passwordless sudo
(checklist §4, `4-agent-image-blanket-sudo`).

Agent images run the CLI (`claude`, `codex`, `gemini`, ...) as a non-root user, usually because it
refuses to skip permission prompts as root. One line in the same Dockerfile then undoes that:

    RUN npm install -g @anthropic-ai/claude-code
    RUN echo "node ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/node

Every command the agent runs, including one a prompt injection asked for, can now be root in the
container with no password: it can flush the image's own egress firewall, rewrite root-owned hooks
and settings, or use whatever the container was given (a mounted socket, an added capability). The
common reference setup grants one script instead (`node ALL=(root) NOPASSWD:
/usr/local/bin/init-firewall.sh`), which stays silent.

Fires MEDIUM once per grant, when one build stage (with the stages it is built FROM) holds both:

  * a `RUN` that installs a coding-agent CLI, and
  * a `RUN` that writes a sudoers rule giving root on `NOPASSWD: ALL`.

A grant that a later `RUN` of the same stage removes stays silent, and so does a runas list that
cannot become root (`ALL=(app) NOPASSWD: ALL`).

Suppress a reviewed case with a comment on the instruction or the line above it:

    # security: allow-agent-image-blanket-sudo
"""
from __future__ import annotations

import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import NamedTuple

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    drop_dockerfile_continuation_comments,
    iter_dockerfiles,
    join_dockerfile_continuations,
    pragma_line_set,
    read,
    rel,
)

_PRAGMA = "security: allow-agent-image-blanket-sudo"
_STANDARDS = ["OWASP-LLM:LLM06", "OWASP-ASI:ASI03", "CWE-250"]

_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(?P<base>\S+)(?:\s+AS\s+(?P<name>\S+))?", re.I)
_RUN = re.compile(r"^\s*RUN\s", re.I)
_HEREDOC = re.compile(r"<<-?\s*[\"']?([A-Za-z_]\w*)")

# The package or installer URL of a coding-agent CLI, as an install command names it.
AGENT_CLI = re.compile(
    r"@anthropic-ai/claude-code(?![\w-])|claude\.ai/install\.sh"
    r"|@openai/codex(?![\w-])|@google/gemini-cli(?![\w-])|@github/copilot(?![\w-])"
    r"|@qwen-code/qwen-code(?![\w-])|(?<![\w@/-])opencode-ai(?![\w-])|opencode\.ai/install"
    r"|cursor\.com/install|(?<![\w@/-])aider-(?:chat|install)(?![\w-])",
    re.I,
)
# `ALL=(runas) NOPASSWD: ALL`, with sudoers' other tags around it and a shell's `\(` escapes.
_BLANKET = re.compile(
    r"\bALL\s*=\s*(?:\\?\((?P<runas>[^()\\]*)\\?\)\s*)?(?:[A-Z_]+:\s*){0,8}NOPASSWD:\s*(?:[A-Z_]+:\s*){0,8}ALL\b(?P<tail>/d)?"
)
_SUDOERS = re.compile(r"/etc/sudoers|\bvisudo\b")
_SUDOERS_FILE = re.compile(r"/etc/sudoers[^\s\"';&|()<>]*")
_WRITTEN = re.compile(r"(?:>\s*|\btee\s+(?:(?:-a|--append)\s+)?)(?P<path>/etc/sudoers[^\s;&|()<>]*)")
_SED = re.compile(r"\bsed\s(?P<args>(?:[^&\n]|&(?!&))*)")
_IN_PLACE = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*i|--in-place)")
# `rm` as a command: at the start, or after a separator, a shell keyword or `sh -c`. `echo rm x` is text.
_RM = re.compile(
    r"(?:^\s*(?:RUN\s+(?:--\S+\s+)*)?|[;&|({\n][ \t]*|\b(?:then|do|else)[ \t]+|\s-\w*c[ \t]+)"
    r"(?:(?:sudo|command)[ \t]+)*(?:/usr)?(?:/bin/)?rm\s(?P<args>[^&;|\n]*)",
    re.I,
)
_QUOTES = str.maketrans("", "", "\"'")
# What `_shell` reads: an escape, a quoted span, a trailing comment.
_SPAN = re.compile(
    r"""\\.|(?P<quoted>'[^']*'|"(?:[^"\\]|\\.)*(?:"|\\?\Z))|(?P<comment>(?<=\s)\#[^\n]*)""", re.DOTALL
)
_SCRIPT_FLAG = re.compile(r"\s-\w*c\s+\Z")
_RM_WORD = re.compile(r"\brm(?=\s)", re.I)
_MAX_GRANTS = 100  # tracked per stage: a real image has one or two, a crafted one could have thousands
_NO_FILE = "\0"  # stands for the grants past the cap: no `rm` names it, so only removing sudo clears it
_COMMAND_END = re.compile(r"[&;|\n]")
# Removing sudo itself: these three in order within one command. One pattern with `.*` between them
# rescans the command from every package-manager word.
_SUDO_REMOVED = (
    re.compile(r"\b(?:apt-get|apt|apk|dnf|yum)\s"),
    re.compile(r"\b(?:remove|purge|del)\s"),
    re.compile(r"\bsudo\b"),
)
_CONDITIONAL = re.compile(r"\|\||\bif\b")


class _Grant(NamedTuple):
    line: int
    last_line: int
    paths: frozenset[str]  # the sudoers files it was written to


class _Stage(NamedTuple):
    """What a build stage holds so far, its base stages included."""

    agent: bool = False
    grants: tuple[_Grant, ...] = ()


def _instructions(text: str) -> list[tuple[int, int, str]]:
    """(first line, last line, text) of each instruction, 1-based, with continuations joined and a
    `RUN <<EOF` body kept with its instruction."""
    lines = join_dockerfile_continuations(drop_dockerfile_continuation_comments(text)).split("\n")
    out: list[tuple[int, int, str]] = []
    i, n = 0, len(lines)
    while i < n:
        line, start = lines[i], i
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _RUN.match(line) and (m := _HEREDOC.search(line)) is not None:
            body = [line]
            while i < n and lines[i].strip() != m.group(1):
                if not lines[i].lstrip().startswith("#"):
                    body.append(lines[i])
                i += 1
            i += 1
            out.append((start + 1, min(i, n), "\n".join(body)))
            continue
        while i < n and not lines[i].strip():  # the blanks left by joined continuation lines
            i += 1
        out.append((start + 1, i, line))
    return out


def _grants_root(run: str) -> bool:
    """True if a `RUN` writes a sudoers rule that gives root on every command."""
    if not _SUDOERS.search(run):
        return False
    for m in _BLANKET.finditer(run):
        if m.group("tail"):  # `sed '/... NOPASSWD:ALL/d'` deletes the rule
            continue
        runas = m.group("runas")
        users = {u.strip() for u in (runas or "root").split(":")[0].split(",")}
        if users & {"ALL", "root"}:
            return True
    return False


def _plain(path: str) -> str:
    return re.sub(r"\$\{(\w+)\}", r"$\1", path).rstrip("/")


def _grant_paths(run: str) -> frozenset[str]:
    """The sudoers files a granting `RUN` writes: `>`/`tee` targets and any a `sed -i` puts the rule in,
    else the ones it names."""
    found = [m.group("path") for m in _WRITTEN.finditer(run)]
    for m in _SED.finditer(run):
        if _IN_PLACE.search(m.group("args")) and _BLANKET.search(m.group("args")):
            found += _SUDOERS_FILE.findall(m.group("args"))
    found = found or _SUDOERS_FILE.findall(run)
    return frozenset(_plain(p) for p in found) or frozenset({"/etc/sudoers"})


def _shell(run: str) -> str:
    """`run` without its quotes, so `/etc/sudoers.d/"$USERNAME"` is one path, and without trailing
    comments. An `rm` inside a quoted string is text and is blanked, unless the string is a script
    (`sh -c '...'`)."""
    def plain(m: re.Match[str]) -> str:
        if m.group("comment") is not None:
            return ""
        quoted = m.group("quoted")
        if quoted is None:
            return m.group()
        text = quoted.translate(_QUOTES)
        script = _SCRIPT_FLAG.search(run, max(0, m.start() - 20), m.start())
        return text if script else _RM_WORD.sub("__", text)

    return _SPAN.sub(plain, run)


def _removes_sudo(run: str) -> bool:
    for command in _COMMAND_END.split(run):
        at = 0
        for part in _SUDO_REMOVED:
            m = part.search(command, at)
            if m is None:
                break
            at = m.end()
        else:
            return True
    return False


def _removed_by_its_own_run(rest: str) -> bool:
    """Whether the text after a rule ends by taking the rule back for certain. An `rm` on a failure
    branch (`visudo -c || rm`), or one before the file is put in place, leaves the grant in the image."""
    if _removes_sudo(rest):
        return True
    if _CONDITIONAL.search(rest):
        return False
    last = max((m.start() for m in _SUDOERS_FILE.finditer(rest)), default=-1)
    return any(m.start("args") <= last < m.end("args") for m in _RM.finditer(rest))


def _still_granted(grants: tuple[_Grant, ...], run: str) -> tuple[_Grant, ...]:
    """`grants` without the ones this shell text takes back: every file of a grant removed, or sudo itself."""
    if _removes_sudo(run):
        return ()
    removed = [_plain(p) for m in _RM.finditer(run) for p in _SUDOERS_FILE.findall(m.group("args"))]
    if not removed:
        return grants
    globs = [r for r in removed if any(c in r for c in "*?[")]
    exact = set(removed)

    def gone(path: str) -> bool:
        parents = (path[:i] for i, c in enumerate(path) if c == "/")  # `rm -r` of a directory
        return path in exact or any(p in exact for p in parents) or any(fnmatchcase(path, g) for g in globs)

    return tuple(g for g in grants if not all(gone(p) for p in g.paths))


def _after_run(grants: tuple[_Grant, ...], first: int, last: int, run: str) -> tuple[_Grant, ...]:
    """The grants in force once this `RUN` is done, a rule it writes and removes again left out."""
    shell = _shell(run)
    grants = _still_granted(grants, shell) if grants else grants
    if not _grants_root(run) or len(grants) > _MAX_GRANTS:
        return grants
    rest = shell[max((m.end() for m in _BLANKET.finditer(shell)), default=0):]
    paths = _grant_paths(shell) if len(grants) < _MAX_GRANTS else frozenset({_NO_FILE})
    grant = (_Grant(first, last, paths),)
    return grants + (_still_granted(grant, rest) if _removed_by_its_own_run(rest) else grant)


class AgentImageBlanketSudoGuard(Guard):
    id = "agent-image-blanket-sudo"
    title = "Coding-agent image grants blanket passwordless sudo"
    area = "AI agent"

    # agent-image-canary/Dockerfile: installs Claude Code, then gives its user NOPASSWD:ALL.
    canary_plant = CanaryPlant(
        files={
            "agent-image-canary/Dockerfile": (
                "FROM node:22\n"
                "RUN npm install -g @anthropic-ai/claude-code@2.0.0\n"
                "RUN echo 'node ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/node\n"
                "USER node\n"
            ),
        },
        expects=frozenset({"agent-image-blanket-sudo/nopasswd-all"}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in iter_dockerfiles(root):
            text = read(f)
            if "NOPASSWD" not in text or not AGENT_CLI.search(text):
                continue
            pragma = pragma_line_set(_PRAGMA, text, dialect="hash")
            for grant in self._grants_beside_an_agent(text):
                if any(n in pragma for n in range(grant.line - 1, grant.last_line + 1)):
                    continue
                out.append(self._finding(f"{rel(root, f)}:{grant.line}"))
        return out

    @staticmethod
    def _grants_beside_an_agent(text: str) -> list[_Grant]:
        """Each grant still in force at the end of a stage that also has an agent CLI."""
        stages: dict[str, _Stage] = {}
        ends: list[_Stage] = []
        name, cur = "", _Stage()
        for first, last, ins in _instructions(text):
            if (m := _FROM.match(ins)) is not None:
                if name:
                    stages[name] = cur
                ends.append(cur)
                cur = stages.get(m.group("base").lower(), _Stage())
                name = (m.group("name") or "").lower()
            elif _RUN.match(ins):
                cur = cur._replace(grants=_after_run(cur.grants, first, last, ins))
                if AGENT_CLI.search(ins):
                    cur = cur._replace(agent=True)
        ends.append(cur)
        # One finding per stage: the first grant left. Fixing it brings up the next, if there is one.
        return sorted({s.grants[0] for s in ends if s.agent and s.grants}, key=lambda g: g.line)

    def _finding(self, location: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=location,
            message=(
                "This image installs a coding-agent CLI and gives its user passwordless sudo on every "
                "command (NOPASSWD: ALL), so anything the agent is talked into running can run as root in "
                "the container. The non-root user no longer limits it, and root-owned controls such as an "
                "egress firewall can be switched off."
            ),
            remediation=(
                "Grant only the command the agent needs, by full path (e.g. `node ALL=(root) NOPASSWD: "
                "/usr/local/bin/init-firewall.sh`), in a file the agent's user cannot write, and install "
                "packages at build time instead of at run time."
            ),
            rule="agent-image-blanket-sudo/nopasswd-all",
            standards=list(_STANDARDS),
        )
