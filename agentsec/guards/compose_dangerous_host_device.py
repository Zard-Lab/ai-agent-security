"""Guard: docker-compose passes a dangerous host device into a container (checklist §6c).

    services:
      app:
        devices:
          - /dev/sda:/dev/xvda          # raw read/write access to the host disk
        device_cgroup_rules:
          - 'b 8:* rwm'                 # every SCSI/SATA block device on the host

A service's `devices:` list maps a host device node into the container. Mapping a block
device (`/dev/sd*`, `/dev/nvme*`, `/dev/vd*`, `/dev/xvd*`, `/dev/mmcblk*`, `/dev/md*`,
`/dev/dm-*`, `/dev/mapper/*`, `/dev/disk/*`, `/dev/loop*`), the whole `/dev` directory,
`/dev/zfs`, `/dev/kmsg`, or `/dev/mem`/`/dev/kmem` gives the container raw read/write
access to host storage or kernel memory: mount the disk inside the container and read or
rewrite any host file, bypassing every filesystem permission. `device_cgroup_rules:` is the
same grant made through the device cgroup: a `b` (block) rule, an `a` (all) rule, or the
all-character-devices rule `c *:*` with `r`/`w` permission lets the container open those
devices without listing them. CWE-269, OWASP:A05.

This is the `devices:` / `device_cgroup_rules:` sibling of `compose-sensitive-host-mount`,
which inspects `volumes:` only. Mined from compose-lint's dangerous-devices rule
(`_DANGEROUS_DEVICE_PATTERNS` and the cgroup-grant check), re-derived dependency-free.

Fires HIGH per dangerous entry. A grant whose permissions contain neither `r` nor `w`
(`m` only, i.e. mknod without access) is silent, as are ordinary hardware passthrough
devices: `/dev/dri` (GPU), `/dev/snd`, `/dev/net/tun`, `/dev/null`, `/dev/fuse`,
`/dev/ttyUSB0`. The host path is normalised first, so `//dev/./sda` is still caught.
Both the short (`host:container[:perms]`) and long (`source:`/`permissions:`) entry forms
are read.

Suppress an audited case with `# security: allow-dangerous-host-device` anywhere in the
compose file. The pragma is file-scoped: it silences every service in that file, not only one.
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
    is_dev_compose_file,
    iter_compose_services,
    iter_files_named,
    pragma_present,
    read,
    rel,
)

_PRAGMA = "# security: allow-dangerous-host-device"

_STANDARDS = ["OWASP:A05", "CWE-269", "CIS:Docker"]

# Host paths that are raw storage or kernel memory. Matched against the normalised path.
_DANGEROUS_DEVICE = re.compile(
    r"^/dev(?:$|/(?:"
    r"(?:sd|vd|xvd)[a-z]+\d*$|nvme\d+(?:n\d+(?:p\d+)?)?$|mmcblk\d+(?:p\d+)?$|md\d+$|dm-\d+$|loop\d+$|"
    r"mapper(?:/|$)|disk(?:/|$)|zfs$|kmsg$|mem$|kmem$"
    r"))"
)

_PERMS = re.compile(r"^[rwm]+$", re.IGNORECASE)
# `device_cgroup_rules` entry: "<type> <major>:<minor> <perms>"
_CGROUP_RULE = re.compile(
    r"^(?P<type>[abc])\s+(?P<maj>\*|\d+):(?P<min>\*|\d+)\s+(?P<perms>[rwm]+)$", re.IGNORECASE
)

_KEY = re.compile(r"^(?P<indent>\s*)(?P<key>devices|device_cgroup_rules)\s*:\s*(?P<rest>.*)$")
_SOURCE_KEY = re.compile(r"^(?:-\s*)?source\s*:\s*(?P<val>.+)$")
_PERMS_KEY = re.compile(r"^(?:-\s*)?permissions\s*:\s*(?P<val>.+)$")
_LONG_FIRST = re.compile(r"^(?:source|target|permissions)\s*:")


def _unquote(s: str) -> str:
    s = s.partition(" #")[0].strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1]
    return s.strip()


def _norm(path: str) -> str:
    # normpath keeps a leading `//` (POSIX), so collapse leading slashes first.
    return posixpath.normpath("/" + path.lstrip("/")) if path.startswith("/") else path


def _has_access(perms: str) -> bool:
    return any(c in perms.lower() for c in "rw")


def _device_hit(entry_lines: list[str]) -> str | None:
    """The offending host device for one `devices:` entry (short or long form), else None."""
    first = _unquote(entry_lines[0].lstrip()[1:].strip()) if entry_lines[0].lstrip().startswith("-") else ""
    host: str | None = None
    perms = "rwm"
    if first and not _LONG_FIRST.match(first):
        parts = first.split(":")
        host = parts[0]
        if len(parts) >= 3 and _PERMS.match(parts[2]):
            perms = parts[2]
    else:
        for raw in entry_lines:
            s = raw.strip()
            ms = _SOURCE_KEY.match(s)
            if ms:
                host = _unquote(ms.group("val"))
            mp = _PERMS_KEY.match(s)
            if mp:
                perms = _unquote(mp.group("val"))
    if host is None or not host.startswith("/"):
        return None
    if not _has_access(perms):
        return None
    normalized = _norm(host)
    return host if _DANGEROUS_DEVICE.match(normalized) else None


def _cgroup_hit(value: str) -> str | None:
    m = _CGROUP_RULE.match(_unquote(value))
    if not m or not _has_access(m.group("perms")):
        return None
    kind = m.group("type").lower()
    if kind in ("a", "b") or (kind == "c" and m.group("maj") == "*" and m.group("min") == "*"):
        return _unquote(value)
    return None


def _flow_items(rest: str) -> list[str]:
    inner = rest.partition(" #")[0].strip()
    if not (inner.startswith("[") and inner.endswith("]")):
        return []
    return [p.strip() for p in re.split(r",(?=(?:[^'\"]|'[^']*'|\"[^\"]*\")*$)", inner[1:-1]) if p.strip()]


class ComposeDangerousHostDeviceGuard(Guard):
    id = "compose-dangerous-host-device"
    title = "Docker-compose passes a dangerous host device (block device, /dev) into a container"
    area = "Containers"

    # docker-compose.host-device.yml: devices: [/dev/sda:/dev/xvda] -> fires
    # compose-dangerous-host-device/dangerous-device (HIGH).
    # Must NOT contain: allow-dangerous-host-device pragma.
    canary_plant = CanaryPlant(
        files={
            "docker-compose.host-device.yml": (
                "services:\n"
                "  canary:\n"
                "    image: alpine:3\n"
                "    devices:\n"
                "      - /dev/sda:/dev/xvda\n"
            ),
        },
        expects=frozenset({"compose-dangerous-host-device/dangerous-device"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "docker" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in iter_files_named(root, "docker-compose*.yml", "docker-compose*.yaml"):
            if is_dev_compose_file(f.name):
                continue
            text = read(f)
            if pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            out.extend(self._scan(text, rel(root, f)))
        return out

    def _scan(self, text: str, location: str) -> list[Finding]:
        out: list[Finding] = []
        for service_name, _start, body in iter_compose_services(text):
            for line_no, key, value in _hits(body):
                out.append(Finding(
                    check_id=self.id,
                    severity="high",
                    title=self.title,
                    location=f"{location}:{line_no}",
                    message=(
                        f"Service '{service_name}' grants `{value}` via `{key}:`. A raw block "
                        "device, the whole /dev tree, /dev/mem or a broad device-cgroup rule "
                        "gives the container read/write access to host storage or kernel "
                        "memory, bypassing filesystem permissions."
                    ),
                    remediation=(
                        "Remove the device grant, or map only the specific hardware node the "
                        "service needs (for example `/dev/dri` for a GPU) with the narrowest "
                        "permissions. Suppress an audited exception with "
                        f"`{_PRAGMA}` anywhere in the compose file."
                    ),
                    rule="compose-dangerous-host-device/dangerous-device",
                    standards=list(_STANDARDS),
                ))
        return out


def _hits(body: list[tuple[int, str]]) -> list[tuple[int, str, str]]:
    """(line, key, offending value) for each dangerous entry in one service block."""
    hits: list[tuple[int, str, str]] = []
    i, n = 0, len(body)
    while i < n:
        line_no, raw = body[i]
        i += 1
        if raw.strip().startswith("#"):
            continue
        m = _KEY.match(raw)
        if not m:
            continue
        key, key_indent = m.group("key"), len(m.group("indent"))
        rest = m.group("rest").partition(" #")[0].strip()
        if rest:
            for item in _flow_items(rest):
                val = _unquote(item)
                hit = _cgroup_hit(val) if key == "device_cgroup_rules" else _device_hit(["- " + val])
                if hit:
                    hits.append((line_no, key, hit))
            continue
        entries: list[tuple[int, list[str]]] = []
        while i < n:
            ln, r = body[i]
            s = r.strip()
            if not s or s.startswith("#"):
                i += 1
                continue
            indent = len(r) - len(r.lstrip())
            if s.startswith("-") and indent >= key_indent:
                entries.append((ln, [r]))
            elif indent > key_indent and entries:
                entries[-1][1].append(r)
            else:
                break
            i += 1
        for ln, lines in entries:
            cgroup_value = lines[0].lstrip()[1:].strip()
            hit = _device_hit(lines) if key == "devices" else _cgroup_hit(cgroup_value)
            if hit:
                hits.append((ln, key, hit))
    return hits
