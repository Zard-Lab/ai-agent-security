"""Guard: Langflow deployed with `LANGFLOW_AUTO_LOGIN=true` (checklist §12).

    # docker-compose.yml
    services:
      langflow:
        image: langflowai/langflow
        ports: ["7860:7860"]
        environment:
          - LANGFLOW_AUTO_LOGIN=true     # <- fires: no authentication on the visual editor

Langflow's official packages and Docker images default `LANGFLOW_AUTO_LOGIN` to off. With it set to
`true` the visual editor signs every visitor in automatically as the configured superuser, so anyone
who can reach the port can read and edit flows (and the credentials they hold) and run components,
which execute code. With `LANGFLOW_SKIP_AUTH_AUTO_LOGIN=true` as well, unauthenticated management API
requests also run as the superuser. Source: Langflow documentation, "API keys and authentication"
(the `LANGFLOW_AUTO_LOGIN` and `LANGFLOW_SKIP_AUTH_AUTO_LOGIN` sections). CWE-306 (Missing
Authentication for Critical Function), OWASP:A07.

Only an EXPLICIT `true` fires. An absent variable is the safe default and stays silent, and so does
`false`, a commented line, and a value that is a variable reference (`${VAR:-true}`).
`LANGFLOW_SKIP_AUTH_AUTO_LOGIN=true` on its own does nothing without auto-login, so it is not a
finding by itself; it only raises the message when auto-login is also on.

Surfaces: docker-compose `environment:` (mapping and list form), Dockerfile `ENV`, `.env*` files,
Kubernetes env (`- name:` / `value:`) and Helm values. Rules:

- `auto-login-enabled`: HIGH when the compose service publishes a port on every interface (a
  `ports:` entry with no loopback host address), otherwise MEDIUM.
- `auto-login-enabled-in-template` (LOW, a review signal): the same setting in a `*.example` /
  `*.sample` / `*.template` file. Such a template is copied verbatim into real deployments, which is
  how the setting spreads, but the file itself runs nothing.

Local-development compose files (`*.dev.yml`) and test/example paths are out of scope. Suppress an
audited case (an isolated demo) with `# security: allow-langflow-auto-login` anywhere in the file.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    Guard,
    comment_dialect_for,
    is_dev_compose_file,
    is_nonproduct_path,
    iter_compose_files,
    iter_compose_services,
    iter_dockerfiles,
    iter_files,
    iter_files_named,
    join_dockerfile_continuations,
    pragma_present,
    read,
    rel,
    strip_hash_comments,
)

_PRAGMA = "# security: allow-langflow-auto-login"

# `NAME=true` / `NAME: true` / `NAME: "true"` (compose list and mapping, `.env`, helm values, Dockerfile
# `ENV NAME=true`) and the Dockerfile space form `ENV NAME true`; then the Kubernetes `name:`/`value:` pair.
# Literal patterns (one per variable), so the regex-safety linter can resolve every site.
_AUTO = (
    re.compile(
        r"(?<![\w$])(?P<key>LANGFLOW_AUTO_LOGIN)[^\S\n]*(?:[:=][^\S\n]*|(?<=\w)[^\S\n]+(?=true\b))"
        r"""["']?true["']?[^\S\n]*(?:,|\}|$)""",
        re.IGNORECASE | re.MULTILINE,
    ),
    re.compile(
        r"""^[^\S\n]*(?:-[^\S\n]*)?name[^\S\n]*:[^\S\n]*["']?LANGFLOW_AUTO_LOGIN["']?[^\S\n]*\n"""
        r"""[^\S\n]*value[^\S\n]*:[^\S\n]*["']?true["']?[^\S\n]*$""",
        re.IGNORECASE | re.MULTILINE,
    ),
)
_SKIP = (
    re.compile(
        r"(?<![\w$])(?P<key>LANGFLOW_SKIP_AUTH_AUTO_LOGIN)[^\S\n]*(?:[:=][^\S\n]*|(?<=\w)[^\S\n]+(?=true\b))"
        r"""["']?true["']?[^\S\n]*(?:,|\}|$)""",
        re.IGNORECASE | re.MULTILINE,
    ),
    re.compile(
        r"""^[^\S\n]*(?:-[^\S\n]*)?name[^\S\n]*:[^\S\n]*["']?LANGFLOW_SKIP_AUTH_AUTO_LOGIN["']?[^\S\n]*\n"""
        r"""[^\S\n]*value[^\S\n]*:[^\S\n]*["']?true["']?[^\S\n]*$""",
        re.IGNORECASE | re.MULTILINE,
    ),
)

_TEMPLATE_NAME = re.compile(r"\.(?:example|sample|template|dist)(?:\.|$)", re.IGNORECASE)
_LOOPBACK = re.compile(r"^(?:127\.\d+\.\d+\.\d+|::1|\[::1\]|localhost)$", re.IGNORECASE)
_PORTS_KEY = re.compile(r"^(?P<indent>[^\S\n]*)ports[^\S\n]*:[^\S\n]*(?:\[(?P<flow>.*)\])?[^\S\n]*$")
_SHORT_ENTRY = re.compile(r"^[^\S\n]*-[^\S\n]*['\"]?(?P<v>[0-9A-Za-z.:\[\]_/-]+)['\"]?[^\S\n]*$")

_STANDARDS = ["OWASP:A07", "CWE-306"]
_RULE = "langflow-auto-login-enabled/auto-login-enabled"
_RULE_TEMPLATE = "langflow-auto-login-enabled/auto-login-enabled-in-template"


def _first(patterns: tuple[re.Pattern[str], ...], text: str) -> re.Match[str] | None:
    hits = [m for p in patterns if (m := p.search(text)) is not None]
    return min(hits, key=lambda m: m.start()) if hits else None


def _publishes_to_all_interfaces(body: list[tuple[int, str]]) -> bool:
    """True if a `ports:` entry of this compose service binds a non-loopback (or no) host address.
    Short syntax (`7860:7860`, `0.0.0.0:7860:7860`, `127.0.0.1:7860:7860`) and the long syntax
    `host_ip:` key are read; flow lists (`ports: ["7860:7860"]`) too."""
    entries: list[str] = []
    long_items: list[dict[str, str]] = []
    in_ports, indent = False, -1
    for _n, line in body:
        if not line.strip():
            continue
        cur = len(line) - len(line.lstrip())
        key = _PORTS_KEY.match(line)
        if key is not None:
            flow = key.group("flow")
            if flow is not None:
                entries.extend(p.strip().strip("'\"") for p in flow.split(",") if p.strip())
                in_ports = False
            else:
                in_ports, indent = True, len(key.group("indent"))
            continue
        if not in_ports:
            continue
        if cur <= indent and not line.lstrip().startswith("-"):
            in_ports = False
            continue
        short = _SHORT_ENTRY.match(line)
        if short is not None:
            entries.append(short.group("v"))
            continue
        item = re.match(r"^[^\S\n]*(?:-[^\S\n]+)?(target|published|host_ip)[^\S\n]*:[^\S\n]*['\"]?([^'\"\s]+)", line)
        if item is not None:
            if line.lstrip().startswith("-") and item.group(1) == "target":
                long_items.append({})
            if not long_items:
                long_items.append({})
            long_items[-1][item.group(1)] = item.group(2)
    for entry in entries:
        parts = entry.split(":")
        host = parts[0] if len(parts) == 3 else ("" if len(parts) < 3 else ":".join(parts[:-2]))
        if not host or not _LOOPBACK.match(host):
            return True
    return any(not _LOOPBACK.match(it.get("host_ip", "")) for it in long_items if it)


class LangflowAutoLoginEnabledGuard(Guard):
    id = "langflow-auto-login-enabled"
    title = "Langflow deployed with auto-login enabled (no authentication)"
    area = "Login & access"
    surfacing_rule_prefixes = (_RULE_TEMPLATE,)

    # docker-compose.langflow.yml: a Langflow service publishing 7860 with LANGFLOW_AUTO_LOGIN=true
    # -> fires langflow-auto-login-enabled/auto-login-enabled. Must NOT contain the
    # allow-langflow-auto-login pragma.
    canary_plant = CanaryPlant(
        files={
            "docker-compose.langflow.yml": (
                "services:\n"
                "  langflow:\n"
                "    image: langflowai/langflow:latest\n"
                "    ports:\n"
                '      - "7860:7860"\n'
                "    environment:\n"
                "      - LANGFLOW_AUTO_LOGIN=true\n"
            ),
        },
        expects=frozenset({_RULE}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        all_compose = set(iter_compose_files(root))
        compose = {f for f in all_compose if not is_dev_compose_file(f.name)}
        yaml_files = [f for f in iter_files(root, (".yaml", ".yml")) if f not in all_compose]
        other = [*iter_dockerfiles(root), *iter_files_named(root, ".env", ".env.*", respect_gitignore=False)]
        for f in [*sorted(compose), *yaml_files, *other]:
            location = rel(root, f)
            if is_nonproduct_path(location, profile.archive_segments):
                continue
            raw = read(f)
            if "LANGFLOW_" not in raw.upper():
                continue
            if pragma_present(_PRAGMA, raw, dialect=comment_dialect_for(f)):
                continue
            text = strip_hash_comments(raw)
            if f.name.lower().startswith("dockerfile") or f.suffix.lower() == ".dockerfile":
                text = join_dockerfile_continuations(text)
            template = _TEMPLATE_NAME.search(f.name) is not None
            if f in compose:
                out.extend(self._scan_compose(text, location, template))
            else:
                out.extend(self._scan_text(text, location, template))
        return out

    def _scan_compose(self, text: str, location: str, template: bool) -> list[Finding]:
        out: list[Finding] = []
        for service, start, body in iter_compose_services(text):
            block = "\n".join(line for _n, line in body)
            hit = _first(_AUTO, block)
            if hit is None:
                continue
            line = start + block.count("\n", 0, hit.start())
            exposed = _publishes_to_all_interfaces(body)
            out.append(self._finding(f"{location}:{line}", f"compose service `{service}`", block,
                                     exposed=exposed, template=template))
        return out

    def _scan_text(self, text: str, location: str, template: bool) -> list[Finding]:
        hit = _first(_AUTO, text)
        if hit is None:
            return []
        line = text.count("\n", 0, hit.start()) + 1
        return [self._finding(f"{location}:{line}", "this file", text, exposed=False, template=template)]

    def _finding(self, location: str, scope: str, scoped_text: str, *, exposed: bool,
                 template: bool) -> Finding:
        skip = _first(_SKIP, scoped_text) is not None
        severity: Severity = "low" if template else ("high" if exposed else "medium")
        message = (
            f"In {scope}, `LANGFLOW_AUTO_LOGIN` is explicitly `true`. Langflow's packages and "
            "images default it to off; enabled, the visual editor signs every visitor in as the "
            "superuser with no authentication, so anyone who can reach the port can read and edit "
            "flows and run components."
        )
        if exposed:
            message += " The service publishes a port on every host interface."
        if skip:
            message += (
                " `LANGFLOW_SKIP_AUTH_AUTO_LOGIN=true` is set too, so unauthenticated management "
                "API requests also run as the superuser."
            )
        if template:
            message += (
                " This is a template file: nothing runs from it, but it is copied into real "
                "deployments."
            )
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=location,
            message=message,
            remediation=(
                "Remove the variable or set `LANGFLOW_AUTO_LOGIN=false`, set a strong "
                "`LANGFLOW_SUPERUSER_PASSWORD` and a non-default `LANGFLOW_SECRET_KEY`, and keep "
                "Langflow behind a reverse proxy with authentication. Suppress an audited isolated "
                "demo with `# security: allow-langflow-auto-login` anywhere in the file."
            ),
            rule=_RULE_TEMPLATE if template else _RULE,
            standards=list(_STANDARDS),
        )
