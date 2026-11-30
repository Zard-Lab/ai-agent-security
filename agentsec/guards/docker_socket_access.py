"""Guard: code references the Docker socket, a container-escape vector (checklist §6c).

    client = docker.from_env()
    client.containers.run("alpine", "sh", privileged=True, volumes={"/": {"bind": "/host"}})

Access to `/var/run/docker.sock` from inside a container is equivalent to root on the
host: the socket is the Docker daemon's own control API, and the daemon runs as root.
Code (application code, or an AI agent skill/tool) that can talk to this socket can
spawn a new, arbitrarily-privileged container with the host filesystem bind-mounted in
— a well-documented, reliable container-escape technique. This is the SkillSpector
project's PE4 category ("Docker Socket Access"), applied to application/agent-tool code
generally rather than only agent skill files. CWE-269 (Improper Privilege Management),
OWASP:A05.

Fires HIGH on any of:

  * a literal reference to `/var/run/docker.sock` (a bind-mount source, a `docker -H
    unix:///var/run/docker.sock` invocation, an `http+unix://` URL through it);
  * `docker.from_env()` — the Python Docker SDK's default client, which connects to
    the local daemon socket;
  * `DockerClient(` — the Docker SDK's explicit client constructor (Python or the
    equivalent `Docker.getInstance`/`new Docker(` shape in Node's `dockerode`).

Also fires HIGH (compose and shell/YAML, any suffix scanned) on:

  * a runtime-socket path that avoids the literal `/var/run/docker.sock`: a path ending
    `/docker.sock` (e.g. `/run/docker.sock`), `/containerd.sock`, `/crio.sock`, `/podman.sock`, or
    `/run/systemd/private` (the systemd manager socket); a rootless daemon's socket under
    `/run/user/<uid>/` or `$XDG_RUNTIME_DIR` is not root-on-host and stays silent — mined from compose-lint's
    runtime-socket list;
  * a compose bind-mount SOURCE that is a directory holding those sockets: `/run`,
    `/var/run`, `/run/containerd`, `/run/crio`, `/run/podman`, `/run/systemd`, `/run/docker`
    (`/run/user/1000` and application dirs such as `/run/myapp` hold no daemon socket and
    stay silent);
  * the compose key `use_api_socket: true` (a YAML boolean, not a quoted string), which mounts
    the host Docker socket read-write into the service AND copies the user's registry logins
    into it — a form with no `docker.sock` text at all.

A false-positive-prone context (a `# example:`/`**note**`-style documentation comment,
or a fenced code block inside a Markdown file) is common for a security tool's own
README explaining what NOT to do — this guard does not attempt that filtering, since
agentsec's own scan targets are application/deployment code, not documentation.

Suppress an audited case (e.g. a legitimate CI runner or a Docker-in-Docker build
pipeline that genuinely needs socket access) with `# security: allow-docker-socket`
anywhere in the file.
"""
from __future__ import annotations

import posixpath
import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    comment_dialect_for,
    is_nonproduct_path,
    iter_files,
    pragma_present,
    read,
    rel,
)

_DOCKER_SOCK_PATH = re.compile(r"/var/run/docker\.sock")
_DOCKER_FROM_ENV = re.compile(r"\bdocker\s*\.\s*from_env\s*\(")
_DOCKER_CLIENT_CTOR = re.compile(r"\bDockerClient\s*\(")
# Any runtime daemon socket as a path ending `/docker.sock`, `/containerd.sock`, ... (a bare
# `docker.sock` in prose or a variable name does not count), plus the systemd manager socket.
# Only the socket-path core is matched (linear); `_runtime_socket_tokens` recovers the whole
# surrounding path token by scanning backward, so rootless user-runtime-dir sockets can be told
# apart (see `_ROOTLESS_PATH`) without a lazy-prefix regex, which is quadratic on a long
# unbroken run of word characters.
_RUNTIME_SOCKET = re.compile(
    r"/(?:docker|containerd|crio|podman)\.sock\b|/run/systemd/private\b"
)
_TOKEN_EXTRA = frozenset(".${}@/-_")
# A rootless daemon's socket lives in the user's runtime dir, not root-on-host: `/run/user/<uid>/`
# (also under `/var/run`) or `$XDG_RUNTIME_DIR`.
_ROOTLESS_PATH = re.compile(r"/run/user/|XDG_RUNTIME_DIR")
_API_SOCKET = re.compile(r"^\s*use_api_socket\s*:\s*true\s*(?:#.*)?$")
# Compose volume sources: short `- <src>:<dst>[:opts]` entries and long-form `source: <src>`.
_SHORT_VOLUME = re.compile(r"^\s*-\s*[\"']?(?P<src>/[^:\"'\s]*):")
_VOLUMES_KEY = re.compile(r"^\s*volumes\s*:\s*(?:#.*)?$")
_LONG_SOURCE = re.compile(r"^\s*(?:-\s*)?source\s*:\s*[\"']?(?P<src>/[^\"'\s#]*)")
# Directories that hold a container-runtime or systemd control socket.
_SOCKET_DIRS = frozenset({
    "/run", "/var/run", "/run/docker", "/run/containerd", "/run/crio", "/run/podman",
    "/run/systemd", "/var/run/docker", "/var/run/containerd", "/var/run/crio",
    "/var/run/podman", "/var/run/systemd",
})
_PRAGMA = re.compile(r"#\s*security:\s*allow-docker-socket")

_SUFFIXES = (".py", ".js", ".ts", ".jsx", ".tsx", ".sh", ".bash", ".yml", ".yaml")
_STANDARDS = ["OWASP:A05", "CWE-269"]


def _runtime_socket_tokens(line: str) -> list[tuple[re.Match[str], str]]:
    """Each runtime-socket match on `line` with its full path token (prefix + socket core).

    The token starts at the beginning of the contiguous path-character run, but never before the
    end of the previous match, so the backward scans total at most the line length.
    """
    out: list[tuple[re.Match[str], str]] = []
    floor = 0
    for m in _RUNTIME_SOCKET.finditer(line):
        start = m.start()
        while start > floor and (line[start - 1].isalnum() or line[start - 1] in _TOKEN_EXTRA):
            start -= 1
        out.append((m, line[start:m.end()]))
        floor = m.end()
    return out


def _under_volumes_key(lines: list[str], idx: int) -> bool:
    """True when the short-form list entry at `lines[idx]` belongs to a `volumes:` key.

    A `tmpfs:` (or `devices:`, `ports:`, ...) entry such as `- /run:mode=1777` has the same shape
    as a bind mount but exposes nothing from the host, so only `volumes:` entries count.
    """
    indent = len(lines[idx]) - len(lines[idx].lstrip())
    for j in range(idx - 1, -1, -1):
        prev = lines[j]
        body = prev.strip()
        if not body or body.startswith("#"):
            continue
        pind = len(prev) - len(prev.lstrip())
        if pind > indent or (pind == indent and body.startswith("-")):
            continue  # a sibling entry or the nested content of one
        return bool(_VOLUMES_KEY.match(prev))
    return False


class DockerSocketAccessGuard(Guard):
    id = "docker-socket-access"
    title = "Code references the Docker socket (container-escape vector)"
    area = "Containers"

    # docker_escape.py: docker.from_env() -> fires docker-socket-access.
    # Must NOT contain: allow-docker-socket pragma.
    # docker_escape.py: docker.from_env() -> fires socket-reference.
    canary_plant = CanaryPlant(
        files={
            "docker_escape.py": (
                "client = docker.from_env()\n"
            ),
            "docker-compose.api-socket.yml": (
                "services:\n"
                "  canary:\n"
                "    image: alpine:3\n"
                "    use_api_socket: true\n"
                "    volumes:\n"
                "      - /run:/hostrun\n"
            ),
        },
        expects=frozenset({
            "docker-socket-access/socket-reference",
            "docker-socket-access/api-socket",
            "docker-socket-access/runtime-dir-mount",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        # Universal: the source/compose files this scans (and the Docker-socket signal)
        # can appear in any project regardless of the detected stack — a `"python"` gate
        # would silently drop the YAML/JS/shell socket references on a compose-only or
        # Node-only repo.
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, _SUFFIXES):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan(root, f))
        return out

    def _scan(self, root: Path, f: Path) -> list[Finding]:
        out: list[Finding] = []
        text = read(f)
        if pragma_present(_PRAGMA, text, dialect=comment_dialect_for(f)):
            return out
        lines = text.splitlines()
        for lineno, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            code = line.partition(" #")[0]
            rule = "docker-socket-access/socket-reference"
            m = (
                _DOCKER_SOCK_PATH.search(line)
                or _DOCKER_FROM_ENV.search(line)
                or _DOCKER_CLIENT_CTOR.search(line)
            )
            matched = m.group(0) if m else ""
            # Original forms keep their original message head (the fingerprint hashes it, so
            # users' accepted exceptions keep matching); only newly detected sockets get the
            # runtime-neutral wording.
            subject = "the Docker daemon's control socket"
            if not m:
                for rm, token in _runtime_socket_tokens(line):
                    if not _ROOTLESS_PATH.search(token):
                        m, matched = rm, token
                        subject = "a container-runtime control socket (or the directory holding it)"
                        break
            if not m and _API_SOCKET.match(code):
                rule, matched = "docker-socket-access/api-socket", "use_api_socket: true"
            elif not m:
                short = _SHORT_VOLUME.match(code)
                if short and not _under_volumes_key(lines, lineno - 1):
                    short = None
                vol = short or _LONG_SOURCE.match(code)
                if vol and posixpath.normpath("/" + vol.group("src").lstrip("/")) in _SOCKET_DIRS:
                    rule = "docker-socket-access/runtime-dir-mount"
                    matched = f"bind mount of {vol.group('src')}"
            if not matched:
                continue
            out.append(
                Finding(
                    check_id=self.id,
                    severity="high",
                    title=self.title,
                    location=f"{rel(root, f)}:{lineno}",
                    message=(
                        f"This line references `{matched}` — {subject}. "
                        "Access to it from inside a container is "
                        "equivalent to root on the host: it can be used to spawn a new, "
                        "arbitrarily-privileged container with the host filesystem "
                        "bind-mounted in, a well-documented container-escape technique."
                    ),
                    remediation=(
                        "Remove the Docker socket dependency if it isn't genuinely "
                        "needed. If a build pipeline or CI runner requires it, isolate "
                        "that job specifically and never bind-mount the socket into an "
                        "application/serving container. Suppress an audited case with "
                        "`# security: allow-docker-socket` anywhere in the file."
                    ),
                    rule=rule,
                    standards=list(_STANDARDS),
                )
            )
        return out
