"""Guard: an agent runner shares a declared network with a datastore, a secret holder or another
runner (#1195 RT005, credit ITMC Ltd).

    services:
      app:
        build: .                 # its Dockerfile carries Archon's OCI source label
        networks: [archon-network]
      postgres:
        image: postgres:17-alpine
        networks: [archon-network]   # the runner reaches the database directly

An agent runner is a service that executes code it did not ship: an agent's tool calls, a
repository's build or test commands, PR-supplied scripts. Whatever shares a network with it is one
connection away from that code. A prompt injection or a malicious PR can then read or wipe a
database, call a neighbour's unauthenticated internal API, or reach another runner's workspace,
without escaping the container. CWE-668 (Exposure of Resource to Wrong Sphere), OWASP-LLM:LLM06.

Fires once per runner per shared network, naming the neighbours on it that matter:
  * another runner (proven or probable): the multi-tenant case;
  * a datastore (`compose_service_datastore`, read from `image:`);
  * a service that holds secrets: a secret-named variable in `environment:` with a value (literal,
    interpolated or from the shell; the RT002 name rule, so `MAX_TOKENS` is not a secret), or an
    `env_file:`.
A neighbour that is none of these (a reverse proxy without secrets, a static frontend) is not named,
and a network with no such neighbour gives no finding: a runner beside an ordinary app is common.

Only a DECLARED network counts: one listed in the runner's or the neighbour's own `networks:`. Two
services that only share Compose's implicit `default` network are `compose-no-network-segmentation`'s
case (it fires when no service declares a network), so one topology never carries both rule ids.

A shared network NAMESPACE counts too, and needs no network reasoning: `network_mode: service:<x>`
puts a service inside x's namespace, so the two share one localhost, and the runner reaches even a
port bound to 127.0.0.1 (which the official postgres image trusts without a password). Services whose
`network_mode:` chains (`service:<x>`, or `container:<x>` matched to the service whose
`container_name:` is x) end at the same service share one namespace; the runner may be the one that
joins, the one joined, or a sibling of the neighbour. One `shared-namespace` finding per proven
runner names the neighbours that matter in it.

A finding names at most five neighbours, one of each kind in turn (a proven runner first, as it sets
the severity; then a datastore, a secret holder, a probable runner), then counts the
rest ("and 995 more"): naming every one would make the report grow with the square of the
service count, 86 MB of finding text for 1,000 labelled services on one namespace.

Severity: HIGH when a proven runner shares the network with another proven runner, else MEDIUM; HIGH
for every `shared-namespace` finding (a shared localhost is stronger than a shared network). A
probable runner (`compose_service_probably_runs_untrusted_code`, provider-key signal off as in RT002)
gets MEDIUM beside a proven runner and LOW otherwise, as a review signal. When any service in the file
uses a YAML alias under `networks:` or a `<<:` merge key, each runner gets one LOW `unread-alias`
review finding, and when any service names a network through interpolation (`${NET:-backend}`), one
LOW `unread-network-name` finding: who shares which network was not fully read.

Dev compose files (`is_dev_compose_file`) are skipped, as by every compose guard.
Suppress an audited file with `# security: allow-runner-shared-network-datastore` anywhere in it.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    Guard,
    compose_service_aliases_under,
    compose_service_datastore,
    compose_service_env,
    compose_service_env_files,
    compose_service_keys,
    compose_service_networks,
    compose_service_probably_runs_untrusted_code,
    compose_service_runs_untrusted_code,
    is_dev_compose_file,
    iter_compose_files,
    iter_compose_services,
    pragma_present,
    read,
    rel,
    strip_hash_comments,
)
from .runner_secret_in_env import _holds_secret

_ID = "runner-shared-network-datastore"
_PRAGMA = f"# security: allow-{_ID}"
_STANDARDS = ["OWASP-LLM:LLM06", "CWE-668"]

_RULE_SHARED = f"{_ID}/shared-network"
_RULE_PROBABLE_SHARED = f"{_ID}/probable-shared-network"
_RULE_ALIAS = f"{_ID}/unread-alias"
_RULE_INTERPOLATED = f"{_ID}/unread-network-name"
_RULE_NAMESPACE = f"{_ID}/shared-namespace"

# The service-level keys through which an alias can change which networks a service joins.
_NETWORK_REACHING_KEYS = frozenset({"networks", "<<"})

# How many neighbours one finding names before it counts the rest (report size stays linear).
_NAMED_NEIGHBOURS = 5

_NETWORK_MODE_KEY = re.compile(r"""^["']?network_mode["']?\s*:(?P<value>.*)$""")
# `service:<compose service>` or `container:<container name>`: a mode that joins another namespace.
_JOINED_NAMESPACE = re.compile(r"^(?P<kind>service|container):(?P<target>[A-Za-z0-9][A-Za-z0-9_.-]*)$")


@dataclass(frozen=True)
class _Service:
    name: str
    networks: dict[str, int]  # network name -> the line that joins it
    declares_networks: bool  # has its own `networks:` key (so every network it joins is declared)
    runner: str | None  # the marker's reason
    probable: bool
    why_sensitive: str | None  # why a runner beside it matters, or None
    kind: int  # what it is, in naming order: see `_name_neighbours` (4 when it does not matter)
    service_line: int
    interpolated_networks: bool  # a `${...}` network name, which `compose_service_networks` cannot read
    joins: tuple[int, str, str] | None  # (line, kind, target) of `network_mode: service:x|container:x`
    container_name: str | None


def _joined_namespace(body: list[tuple[int, str]]) -> tuple[int, str, str] | None:
    """The service's own `network_mode: service:<x>` / `container:<x>` as (line, kind, target)."""
    child_indent: int | None = None
    for lineno, raw in body[1:]:
        line = strip_hash_comments(raw).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if child_indent is None:
            child_indent = indent
        if indent != child_indent:
            continue
        if m := _NETWORK_MODE_KEY.match(line.strip()):
            value = m.group("value").strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1].strip()
            if j := _JOINED_NAMESPACE.match(value):
                return lineno, j.group("kind"), j.group("target")
            return None
    return None


# The kinds of neighbour, in the order `_name_neighbours` takes them.
_KIND_RUNNER, _KIND_DATASTORE, _KIND_SECRET, _KIND_PROBABLE, _KIND_NONE = range(5)


def _name_neighbours(neighbours: list[_Service], describe: Callable[[_Service], str]) -> str:
    """The neighbours as `'a' why; 'b' why`, at most `_NAMED_NEIGHBOURS` of them, then
    `; and N more`. They are taken one of each kind in turn (a proven runner, a datastore, a secret
    holder, a probable runner; file order within a kind), so the neighbour that raised the severity
    (a proven runner) always comes first, and a crowd of runners never hides the database."""
    by_kind: dict[int, list[_Service]] = {}
    for s in neighbours:
        by_kind.setdefault(s.kind, []).append(s)
    queues = [by_kind[k] for k in sorted(by_kind)]
    ordered = [q[i] for i in range(max(map(len, queues), default=0)) for q in queues if i < len(q)]
    named = "; ".join(describe(s) for s in ordered[:_NAMED_NEIGHBOURS])
    rest = len(ordered) - _NAMED_NEIGHBOURS
    return f"{named}; and {rest} more" if rest > 0 else named


def _secret_reason(body: list[tuple[int, str]]) -> str | None:
    for var in compose_service_env(body):
        if _holds_secret(var.name) and (var.value is None or var.value.strip()):
            return f"holds the secret {var.name}"
    files = compose_service_env_files(body)
    if files:
        return f"loads env_file {files[0][1]}"
    return None


def _read_service(name: str, body: list[tuple[int, str]], compose_file: Path, root: Path) -> _Service:
    runner = compose_service_runs_untrusted_code(body, compose_file=compose_file, root=root)
    probable = False
    if runner is None:
        runner = compose_service_probably_runs_untrusted_code(
            body, provider_key_counts=False, compose_file=compose_file, root=root
        )
        probable = runner is not None
    why: str | None
    if runner is not None:
        why = f"is {'a probable' if probable else 'an'} agent runner ({runner})"
        kind = _KIND_PROBABLE if probable else _KIND_RUNNER
    elif why := compose_service_datastore(body):
        kind = _KIND_DATASTORE
    else:
        why = _secret_reason(body)
        kind = _KIND_SECRET if why else _KIND_NONE
    networks: dict[str, int] = {}
    for lineno, net in compose_service_networks(body):
        networks.setdefault(net, lineno)
    keys = compose_service_keys(body)
    container_name = keys.get("container_name", [""])[0].strip().strip("\"'") or None
    return _Service(
        name=name,
        networks=networks,
        declares_networks="networks" in keys,
        runner=runner,
        probable=probable,
        why_sensitive=why,
        kind=kind,
        service_line=body[0][0],
        interpolated_networks="$" in " ".join(keys.get("networks", [])),
        joins=_joined_namespace(body),
        container_name=container_name,
    )


def _namespace_owners(services: list[_Service]) -> dict[str, str]:
    """Each service's name -> the key of the network namespace it lives in: the end of its
    `network_mode:` chain (`service:<name>`, or `container:<x>` resolved through `container_name:`).
    A target not in the file keys its own (external) namespace; a cycle stops where it closes."""
    by_name = {s.name: s for s in services}
    by_container = {s.container_name: s for s in services if s.container_name}
    owners: dict[str, str] = {}
    for start in services:
        current, seen = start, {start.name}
        key = f"service:{start.name}"
        while current.joins is not None:
            _line, kind, target = current.joins
            nxt = by_name.get(target) if kind == "service" else by_container.get(target)
            if nxt is None:
                key = f"{kind}:{target}"
                break
            key = f"service:{nxt.name}"
            if nxt.name in seen:
                break
            seen.add(nxt.name)
            current = nxt
        owners[start.name] = key
    return owners


class RunnerSharedNetworkDatastoreGuard(Guard):
    id = _ID
    title = "An agent runner shares a network with a datastore, a secret holder or another runner"
    area = "Containers"
    surfacing_rule_prefixes = (f"{_ID}/probable-", _RULE_ALIAS, _RULE_INTERPOLATED)

    # FIRE-strings: the runner label + a postgres image, both on a declared network.
    canary_plant = CanaryPlant(
        files={
            "docker-compose.runner-network.yml": (
                "services:\n"
                "  agent:\n"
                "    image: alpine:3\n"
                "    labels:\n"
                '      agentsec.runner: "true"\n'
                "    networks:\n"
                "      - backend\n"
                "  db:\n"
                "    image: postgres:16\n"
                "    networks:\n"
                "      - backend\n"
            ),
        },
        expects=frozenset({_RULE_SHARED}),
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
            parsed = iter_compose_services(text)
            services = [_read_service(name, body, f, root) for name, _start, body in parsed]
            aliases = [
                (name, lineno, alias)
                for name, _start, body in parsed
                for lineno, alias in compose_service_aliases_under(body, _NETWORK_REACHING_KEYS)
            ]
            interpolated = next((s for s in services if s.interpolated_networks), None)
            owners = _namespace_owners(services)
            for runner in services:
                if runner.runner is None:
                    continue
                out.extend(self._shared(runner, services, location))
                if not runner.probable and (hit := self._namespace(runner, services, owners, location)):
                    out.append(hit)
                if aliases:
                    out.append(self._alias_finding(runner, aliases[0], location))
                if interpolated is not None:
                    out.append(self._interpolated_finding(runner, interpolated, location))
        return out

    def _shared(self, runner: _Service, services: list[_Service], location: str) -> list[Finding]:
        out: list[Finding] = []
        for net, lineno in runner.networks.items():
            neighbours = [
                s for s in services
                if s is not runner
                and s.why_sensitive is not None
                and net in s.networks
                and (runner.declares_networks or s.declares_networks)
            ]
            if not neighbours:
                continue
            beside_runner = any(s.runner is not None and not s.probable for s in neighbours)
            if runner.probable:
                severity: Severity = "medium" if beside_runner else "low"
            else:
                severity = "high" if beside_runner else "medium"
            named = _name_neighbours(neighbours, lambda s: f"'{s.name}' {s.why_sensitive}")
            runs = "looks like it runs" if runner.probable else "runs"
            confirm = (
                " This is a review signal: the service only looks like an agent runner. If it is one,"
                ' add the label `agentsec.runner: "true"` to confirm it; if not, suppress with'
                f" `{_PRAGMA}`."
                if runner.probable
                else ""
            )
            out.append(self._finding(
                severity, _RULE_PROBABLE_SHARED if runner.probable else _RULE_SHARED,
                f"{location}:{lineno}",
                f"Service '{runner.name}' {runs} code it did not ship. Runner evidence: {runner.runner}. "
                f"It shares the network '{net}' with: {named}. Code the runner executes, including "
                "agent tool calls and repository or PR-supplied scripts, can connect to them "
                f"directly.{confirm}",
            ))
        return out

    def _namespace(
        self, runner: _Service, services: list[_Service], owners: dict[str, str], location: str
    ) -> Finding | None:
        owner = owners[runner.name]
        mates = [
            s for s in services
            if s is not runner and s.why_sensitive is not None and owners[s.name] == owner
        ]
        if not mates:
            return None

        def how(s: _Service) -> str:
            return f" (network_mode: {s.joins[1]}:{s.joins[2]})" if s.joins is not None else ""

        named = _name_neighbours(mates, lambda s: f"'{s.name}' {s.why_sensitive}{how(s)}")
        line = runner.joins[0] if runner.joins is not None else runner.service_line
        return self._finding(
            "high", _RULE_NAMESPACE, f"{location}:{line}",
            f"Service '{runner.name}' runs code it did not ship. Runner evidence: {runner.runner}. "
            f"It shares a network namespace{how(runner)} with: {named}. They share one localhost, so "
            "code the runner executes, including agent tool calls and repository or PR-supplied "
            "scripts, reaches every port they listen on, even one bound to 127.0.0.1, which "
            "datastore images often trust without a password.",
            remediation=(
                "Take the runner out of the shared namespace: drop the `network_mode: service:<x>` "
                "that joins it (on either side) and put the runner on its own network, giving it only "
                "the services it must call, through an API that authenticates it with a short-lived, "
                f"narrowly scoped credential. Suppress an audited file with `{_PRAGMA}`."
            ),
        )

    def _alias_finding(self, runner: _Service, alias: tuple[str, int, str], location: str) -> Finding:
        service, lineno, name = alias
        runs = "looks like it runs" if runner.probable else "runs"
        return self._finding(
            "low", _RULE_ALIAS, f"{location}:{lineno}",
            f"Service '{runner.name}' {runs} code it did not ship. Runner evidence: {runner.runner}. "
            f"Service '{service}' takes its networks from a YAML alias, {name}. Aliases are not "
            "resolved, so which services share a network with the runner was not fully checked. "
            "Review the anchored block by hand.",
        )

    def _interpolated_finding(self, runner: _Service, service: _Service, location: str) -> Finding:
        runs = "looks like it runs" if runner.probable else "runs"
        return self._finding(
            "low", _RULE_INTERPOLATED, f"{location}:{service.service_line}",
            f"Service '{runner.name}' {runs} code it did not ship. Runner evidence: {runner.runner}. "
            f"Service '{service.name}' names a network through interpolation (`${{...}}`), which is "
            "only known at run time, so which services share a network with the runner was not "
            "fully checked. Review the resolved compose file (`docker compose config`) by hand.",
        )

    def _finding(
        self, severity: Severity, rule: str, location: str, message: str, remediation: str | None = None
    ) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=location,
            message=message,
            remediation=remediation or (
                "Put the runner on its own network. Give it only the services it must call, through "
                "an API that authenticates it with a short-lived, narrowly scoped credential; keep "
                "datastores and secret-holding services on an `internal: true` network the runner "
                "does not join, and give each runner its own network. Suppress an audited file with "
                f"`{_PRAGMA}`."
            ),
            rule=rule,
            standards=list(_STANDARDS),
        )
