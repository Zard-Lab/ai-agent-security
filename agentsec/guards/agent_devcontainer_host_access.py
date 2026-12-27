r"""Guard: a dev container that holds a coding agent is also given the host's credentials or the
host itself (checklist §4, `4-agent-devcontainer-host-access`).

People put a coding agent in a dev container so that a bad command stays inside it. These lines of
`devcontainer.json` hand the agent what the container was meant to keep away:

    "mounts": [
      "source=${localEnv:HOME}/.ssh,target=/home/vscode/.ssh,type=bind,readonly",
      "source=/var/run/docker.sock,target=/var/run/docker.sock,type=bind"
    ],
    "runArgs": ["--privileged"]

Two rules, only when the container holds an agent (a Claude Code / Codex / Gemini / OpenCode feature,
extension, package, or config directory, or a Dockerfile beside it that installs one):

  * `host-credentials` (MEDIUM): a bind mount of a host credential store (`~/.ssh`, `~/.aws`,
    `~/.kube`, `~/.config/gcloud`, `~/.config/gh`, ...) or of the whole home directory. `readonly`
    does not help: reading is the leak.
  * `host-control` (HIGH): the host's Docker socket, the `docker-outside-of-docker` feature, or a
    privileged container. Each is a short step to root on the host.

A named volume, the agent's own config directory, and one purpose-made key file
(`~/.ssh/project-deploy-ed25519`) stay silent.

Suppress a reviewed case with a comment on the line or the one above it:

    // security: allow-agent-devcontainer-host-access
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .agent_image_blanket_sudo import AGENT_CLI
from .base import CanaryPlant, Guard, iter_files_named, pragma_line_set, read, rel, strip_js_comments
from .vscode_tasks_auto_exec import _parse_tasks_jsonc as _parse_jsonc

_PRAGMA = "security: allow-agent-devcontainer-host-access"
_NAMES = ("devcontainer.json", ".devcontainer.json")

# An agent that runs commands, as devcontainer.json names one besides its CLI package. Copilot's
# editor extension is left out: most repos list it for completions.
_AGENT = re.compile(
    r"\"anthropic\.claude-code\"|\"saoudrizwan\.claude-dev\"|\"openai\.chatgpt\""
    r"|\bCLAUDE_CONFIG_DIR\b|\bCODEX_HOME\b|/\.(?:claude|codex|gemini)(?=[\"',/]|$)",
    re.I | re.M,
)

# `${localEnv:HOME}`, both-platform `${localEnv:HOME}${localEnv:USERPROFILE}`, `~`, `$HOME`, or a
# literal home directory.
_HOME = re.compile(
    r"^(?:(?:\$\{(?:localEnv|env):(?:HOME|USERPROFILE)(?::[^}]*)?\})+|\$\{?HOME\}?|~"
    r"|/root|/(?:home|Users)/[^/]+|[A-Za-z]:/Users/[^/]+)(?P<rest>/.*)?$",
    re.I,
)
# Under the home directory: a store, or a file in it. `.ssh` counts whole or by its default key names,
# so a key made for one project does not.
_CREDENTIAL = re.compile(
    r"^/(?:\.ssh(?:/id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?)?"
    r"|\.(?:aws|azure|gnupg)(?:/.+)?|\.kube(?:/config)?|\.docker(?:/config\.json)?"
    r"|\.config(?:/(?:gcloud|gh)(?:/.+)?)?|\.netrc|\.git-credentials|\.npmrc|\.pypirc)$",
    re.I,
)
# `host:/container...`: the container path is absolute, so the host path ends at the first `:/` outside
# a drive letter (`C:/Users`) and a variable (`${localEnv:HOME:/home/me}`).
_VOLUME = re.compile(r"^(?P<host>(?:[A-Za-z]:(?=[/\\]))?(?:\$\{[^}]*\}|\$(?!\{)|[^:$])*):/")
_SOCKET = re.compile(r"/docker\.sock$", re.I)
_CLAUDE_FEATURE = re.compile(r"(?:^|/)claude-code(?:[:@].*)?$", re.I)
_SOCKET_FEATURE = re.compile(r"/docker-(?:outside-of|from)-docker(?::|$)", re.I)


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _mount_source(spec: str) -> str:
    """The host path of a `--mount`-style `key=value,...` string, or "" for a named volume."""
    fields = dict(part.split("=", 1) for part in spec.split(",") if "=" in part)
    if fields.get("type", "bind").strip() != "bind":
        return ""
    return (fields.get("source") or fields.get("src") or "").strip()


def _volume_source(spec: str) -> str:
    """The host path of a `-v host:container[:opts]` value, or "" when it does not have that shape."""
    m = _VOLUME.match(spec)
    return m.group("host") if m else ""


def _sources(config: dict[str, object]) -> Iterator[str]:
    """Every host path the config binds into the container."""
    mounts = config.get("mounts")
    for mount in mounts if isinstance(mounts, list) else []:
        if isinstance(mount, str):
            yield _mount_source(mount)
        elif isinstance(mount, dict) and mount.get("type", "bind") == "bind":
            source = mount.get("source", mount.get("src"))
            if isinstance(source, str):
                yield source
    workspace = config.get("workspaceMount")
    if isinstance(workspace, str):
        yield _mount_source(workspace)
    args = _strings(config.get("runArgs"))
    for i, arg in enumerate(args):
        flag, eq, value = arg.partition("=")
        if flag not in ("-v", "--volume", "--mount"):
            continue
        spec = value if eq else (args[i + 1] if i + 1 < len(args) else "")
        yield _mount_source(spec) if flag == "--mount" else _volume_source(spec)


def _grants(config: dict[str, object]) -> Iterator[tuple[str, str, str]]:
    """(rule, what is given, text to locate it by) for each way the config opens the host."""
    for source in _sources(config):
        path = source.replace("\\", "/").rstrip("/")
        if _SOCKET.search(path):
            yield "host-control", "the host's Docker socket", source
        elif (m := _HOME.match(path)) is not None:
            rest = m.group("rest")
            if not rest:
                yield "host-credentials", "the whole host home directory", source
            elif _CREDENTIAL.match(rest):
                yield "host-credentials", f"the host's `~{rest}`", source
    features = config.get("features")
    for name in features if isinstance(features, dict) else {}:
        if _SOCKET_FEATURE.search(name):
            yield "host-control", "the host's Docker socket (docker-outside-of-docker)", name
    if config.get("privileged") is True:
        yield "host-control", "a privileged container", '"privileged"'
    if any(a in ("--privileged", "--privileged=true") for a in _strings(config.get("runArgs"))):
        yield "host-control", "a privileged container", "--privileged"


_CONTAINER_SIDE = re.compile(r"(?:\b(?:target|dst|destination)=|\"(?:target|dst|destination)\"\s*:\s*\")$")
# What stands before the host's side of a mount. A `-v` value is known by the `:` after it instead.
_HOST_SIDE = re.compile(r"(?:\b(?:source|src)=|\"(?:source|src)\"\s*:\s*\")\s*$")


class _Places:
    """Finds needles in one file. The text is searched whole, not line by line, so that a file with
    thousands of different mounts stays cheap."""

    def __init__(self, lines: list[str]) -> None:
        self._text = "\n".join(lines)
        self._starts = [0, *(m.end() for m in re.finditer("\n", self._text))]
        # A lifecycle command (`initializeCommand`) may name the same path; it is not the grant.
        self._command = ['Command"' in line for line in lines]

    def of(self, needle: str) -> Iterator[int]:
        """The 1-based line of each place `needle` is written as a whole value: the places that read as a
        mount first, then any other (the same path in `remoteEnv`), each in file order.

        `${localEnv:HOME}` inside `${localEnv:HOME}/.ssh` is another mount, and a path after `target=` is
        the container's side."""
        text = self._text
        exact = needle.startswith(('"', "--"))
        others: list[int] = []
        i = text.find(needle)
        while i >= 0:
            end = i + len(needle)
            while end < len(text) and text[end] == "/":
                end += 1
            n = bisect_right(self._starts, i)
            before = text[max(self._starts[n - 1], i - 40):i]
            whole = exact or (
                before[-1:] in ("", '"', "=", " ", "\t")
                and text[end:end + 1] in ("", "\n", '"', ",", ":", " ")
                and not _CONTAINER_SIDE.search(before)
            )
            if whole and not self._command[n - 1]:
                if exact or text[end:end + 1] == ":" or _HOST_SIDE.search(before):
                    yield n
                else:
                    others.append(n)
            i = text.find(needle, end)
        yield from others


class AgentDevcontainerHostAccessGuard(Guard):
    id = "agent-devcontainer-host-access"
    title = "Dev container gives a coding agent host credentials or host control"
    area = "AI agent"

    # agent-devcontainer-canary/.devcontainer/devcontainer.json: Claude Code, the host's ~/.ssh and
    # its Docker socket.
    canary_plant = CanaryPlant(
        files={
            "agent-devcontainer-canary/.devcontainer/devcontainer.json": (
                "{\n"
                '  "image": "mcr.microsoft.com/devcontainers/base:ubuntu",\n'
                '  "features": {"ghcr.io/anthropics/devcontainer-features/claude-code:1": {}},\n'
                '  "mounts": [\n'
                '    "source=${localEnv:HOME}/.ssh,target=/home/vscode/.ssh,type=bind,readonly",\n'
                '    "source=/var/run/docker.sock,target=/var/run/docker.sock,type=bind"\n'
                "  ]\n"
                "}\n"
            ),
        },
        expects=frozenset({
            "agent-devcontainer-host-access/host-credentials",
            "agent-devcontainer-host-access/host-control",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in iter_files_named(root, *_NAMES):
            raw = read(f)
            config = _parse_jsonc(raw.lstrip("\ufeff"))  # some Windows editors write a BOM
            if not isinstance(config, dict):
                continue
            grants = list(_grants(config))
            if not grants or not self._holds_agent(f, raw, config):
                continue
            pragma = pragma_line_set(_PRAGMA, raw, dialect="js")
            lines = strip_js_comments(raw).splitlines()
            find = _Places(lines)
            seen: set[tuple[str, str]] = set()
            places: dict[str, Iterator[int]] = {}
            for rule, what, needle in grants:
                if (rule, what) in seen:
                    continue
                # A JSON string escapes a backslash; every other needle appears as it is written.
                needle = needle.replace("\\", "\\\\")
                if not needle.startswith('"'):
                    needle = needle.rstrip("/")  # `X` and `X/` are one path, so they share one set of places
                # The same source bound twice is written twice: each grant takes the next place.
                if needle not in places:
                    places[needle] = find.of(needle)
                line = next(places[needle], 1)
                # A comment line covers the line below it; one that trails a mount covers only that mount.
                if line in pragma or (line - 1 in pragma and not lines[line - 2].strip()):
                    continue  # reviewed; the same store bound again on another line is not
                seen.add((rule, what))
                out.append(self._finding(f"{rel(root, f)}:{line}", rule, what))
        return out

    @staticmethod
    def _holds_agent(path: Path, raw: str, config: dict[str, object]) -> bool:
        live = strip_js_comments(raw)
        features = config.get("features")
        if any(_CLAUDE_FEATURE.search(name) for name in (features if isinstance(features, dict) else {})):
            return True
        if _AGENT.search(live) or AGENT_CLI.search(live):
            return True
        build = config.get("build")
        name = config.get("dockerFile") or (build.get("dockerfile") if isinstance(build, dict) else None)
        if not isinstance(name, str):
            return False
        dockerfile = path.parent / name
        if not dockerfile.is_file():
            return False
        return any(
            AGENT_CLI.search(line) for line in read(dockerfile).splitlines() if not line.lstrip().startswith("#")
        )

    def _finding(self, location: str, rule: str, what: str) -> Finding:
        severity: Severity = "high" if rule == "host-control" else "medium"
        if rule == "host-control":
            effect = "Commands the agent is talked into running can take over the host, not only the container."
            fix = (
                "Drop the socket, the feature or the privileged flag from the agent's container. If it must "
                "build images, use a rootless builder or a separate remote Docker context."
            )
        else:
            effect = (
                "Anything the agent is talked into running can read them and send them out; mounting them "
                "read-only does not change that."
            )
            fix = (
                "Remove the mount. Give the container its own narrow credential: a deploy key or fine-grained "
                "token for this repo, or short-lived cloud credentials."
            )
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=location,
            message=f"This dev container holds a coding agent and is given {what}. {effect}",
            remediation=fix,
            rule=f"agent-devcontainer-host-access/{rule}",
            standards=["OWASP-LLM:LLM06", "OWASP-ASI:ASI03", "CWE-250" if rule == "host-control" else "CWE-522"],
        )
