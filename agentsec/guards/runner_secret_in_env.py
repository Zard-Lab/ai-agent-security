"""Guard: a secret reaches an agent runner's environment (#1195 RT002, credit ITMC Ltd).

    services:
      app:
        build: .               # its Dockerfile is FROM an agent-runner image
        env_file: .env         # every variable in .env reaches code the runner executes
        environment:
          GITHUB_TOKEN: ${GITHUB_TOKEN}

An agent runner is a service that executes code it did not ship: an agent's tool calls, a
repository's build or test commands, PR-supplied scripts. Any secret in its environment is
readable by all of that code (`env`, `/proc/self/environ`), so a prompt injection or a
malicious PR exfiltrates it without escaping the container. A runner is what
`compose_service_runs_untrusted_code` says it is (a label, a known runner image, a headless
agent command, or a Dockerfile built from a runner image), and its reason is quoted in every
finding.

Fires when such a service receives a secret-named variable (`is_secret_env_name`) whose value
is NOT written in the file: a Compose interpolation (`${VAR}`, `$VAR`, `${VAR:-}`, `${VAR:?msg}`)
or a bare name the shell fills in (`- GITHUB_TOKEN`, `GITHUB_TOKEN:`). A literal value
(`hunter2`, `${VAR:-hunter2}`) is `compose-credential-env-literal`'s, which fires on it for
every service; this guard stays silent there so one value never carries two rule ids. A
service's `env_file:` fires on the reference itself, naming the file: the file is never
read, so every variable in it is assumed to reach the runner.

Severity: HIGH on a proven runner. A service that only `compose_service_probably_runs_untrusted_code`
(built locally, runs its image's own command, and mounts the docker socket or a git credential)
gets the same two checks at MEDIUM, as a review signal. That helper's third signal, an LLM-provider
key in `environment:`, is switched off here: the key would be both the evidence and the finding, and
it reads every locally built LLM app as a runner (13 medium findings on the flagship before). A proven
or probable runner whose service block uses a YAML alias (`environment: *env`, `<<: *common`) gets one LOW
review finding saying the aliased part was not read, rather than a clean result (only for an alias
under `environment:`, `env_file:` or a `<<:` merge key, the ones that can carry variables).

Names that only size, time or locate a credential are not secrets here (`MAX_TOKENS`,
`TOKEN_TTL_MINUTES`, `PASSWORD_MIN_LENGTH`, `API_KEY_HEADER`, `CREDENTIALS_PATH`): the literal
guard tells those apart by their value, and an interpolated value cannot be read.

Dev compose files (`is_dev_compose_file`) are skipped, as by every compose guard.
Suppress an audited file with `# security: allow-runner-secret-in-env` anywhere in it.
"""
from __future__ import annotations

from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    Guard,
    compose_service_aliases_under,
    compose_service_env,
    compose_service_env_files,
    compose_service_probably_runs_untrusted_code,
    compose_service_runs_untrusted_code,
    is_compose_interpolation_only,
    is_dev_compose_file,
    is_secret_env_name,
    iter_compose_files,
    iter_compose_services,
    pragma_present,
    read,
    rel,
)

_ID = "runner-secret-in-env"
_PRAGMA = f"# security: allow-{_ID}"
_STANDARDS = ["OWASP-LLM:LLM06", "CWE-522"]

_RULE_ENV = f"{_ID}/interpolated-secret"
_RULE_ENV_FILE = f"{_ID}/env-file"
_RULE_PROBABLE_ENV = f"{_ID}/probable-interpolated-secret"
_RULE_PROBABLE_ENV_FILE = f"{_ID}/probable-env-file"
_RULE_ALIAS = f"{_ID}/unread-alias"

# A secret-shaped name that sizes, times or points at a credential instead of holding one. The
# literal guard exempts the quantity family by VALUE (`TOKEN_TTL_MINUTES: 30`); an interpolated value
# cannot be read, so the name alone decides here. Matched as whole `_`-separated WORDS, never as
# substrings: `TTL` inside `SETTLE_API_KEY` or `MS` inside `AWS_MSK_SECRET` is not a quantity.
_NOT_A_SECRET_WORDS = frozenset({
    "TTL", "TIMEOUT", "TIMEOUTS", "EXPIRE", "EXPIRES", "EXPIRED", "EXPIRY", "EXPIRATION", "TOKENS",
    "SECONDS", "MINUTES", "HOURS", "DAYS", "MS", "LIMIT", "LIMITS", "SIZE", "SIZES", "LENGTH", "COUNT",
    "COUNTS",
})
_NOT_A_SECRET_WORD_PAIRS = frozenset({("MAX", "AGE")})
_NOT_A_SECRET_LAST_WORDS = frozenset({"HEADER", "PATH", "DIR", "URL", "URI", "ENDPOINT", "NAME", "TYPE"})


def _holds_secret(name: str) -> bool:
    key = name.upper()
    if not is_secret_env_name(key):
        return False
    words = key.split("_")
    if words[-1] in _NOT_A_SECRET_LAST_WORDS:
        return False
    if any(w in _NOT_A_SECRET_WORDS for w in words):
        return False
    return not any(pair in _NOT_A_SECRET_WORD_PAIRS for pair in zip(words, words[1:], strict=False))


def _from_outside_the_file(value: str | None) -> bool:
    """The value is supplied at run time, not written in the compose file."""
    if value is None:
        return True  # `- KEY` / `KEY:`: Compose copies it from the shell
    return bool(value.strip()) and is_compose_interpolation_only(value.strip())


# The service-level keys through which an alias can put variables into the environment. An alias on
# any other key (`logging: *default-logging`, `deploy: *limits`) cannot, so it does not make the
# environment unreadable.
_ENV_REACHING_KEYS = frozenset({"environment", "env_file", "<<"})


class RunnerSecretInEnvGuard(Guard):
    id = _ID
    title = "A secret reaches an agent runner's environment"
    area = "Containers"
    surfacing_rule_prefixes = (f"{_ID}/probable-", _RULE_ALIAS)

    # FIRE-strings: the runner label + a `${...}` secret-named variable.
    canary_plant = CanaryPlant(
        files={
            "docker-compose.runner.yml": (
                "services:\n"
                "  agent:\n"
                "    image: alpine:3\n"
                "    labels:\n"
                '      agentsec.runner: "true"\n'
                "    environment:\n"
                "      GITHUB_TOKEN: ${GITHUB_TOKEN}\n"
            ),
        },
        expects=frozenset({_RULE_ENV}),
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
            for name, _start, body in iter_compose_services(text):
                reason = compose_service_runs_untrusted_code(body, compose_file=f, root=root)
                is_probable = False
                if reason is None:
                    # The provider key would be both the evidence and the finding: drop that signal.
                    reason = compose_service_probably_runs_untrusted_code(
                        body, provider_key_counts=False, compose_file=f, root=root
                    )
                    is_probable = True
                if reason is None:
                    continue
                out.extend(self._service(name, body, reason, location, probable=is_probable))
                aliases = compose_service_aliases_under(body, _ENV_REACHING_KEYS)
                if aliases:
                    out.append(self._alias_finding(name, reason, aliases, location))
        return out

    def _service(
        self, name: str, body: list[tuple[int, str]], reason: str, location: str, *, probable: bool
    ) -> list[Finding]:
        severity: Severity = "medium" if probable else "high"
        env_rule = _RULE_PROBABLE_ENV if probable else _RULE_ENV
        file_rule = _RULE_PROBABLE_ENV_FILE if probable else _RULE_ENV_FILE
        confirm = (
            " This is a review signal: the service only looks like an agent runner. If it is one,"
            ' add the label `agentsec.runner: "true"` to confirm it; if not, suppress with'
            f" `{_PRAGMA}`."
            if probable
            else ""
        )
        out: list[Finding] = []
        for var in compose_service_env(body):
            if not _holds_secret(var.name) or not _from_outside_the_file(var.value):
                continue
            source = "the shell" if var.value is None else f"`{var.value}`"
            out.append(self._finding(
                severity, env_rule, f"{location}:{var.lineno}",
                f"Service '{name}' runs code it did not ship. Runner evidence: {reason}. It receives the "
                f"secret '{var.name}' from {source}. Every process the runner executes, including "
                "agent tool calls and repository or PR-supplied code, can read it from its "
                f"environment.{confirm}",
            ))
        for lineno, path in compose_service_env_files(body):
            if path.startswith("*"):
                continue  # `env_file: *files` is an alias, not a path: `unread-alias` reports it
            out.append(self._finding(
                severity, file_rule, f"{location}:{lineno}",
                f"Service '{name}' runs code it did not ship. Runner evidence: {reason}. It loads "
                f"`env_file: {path}`. "
                "Every variable in that file reaches the code the runner executes (the file's "
                f"contents are not read, so this assumes it holds secrets).{confirm}",
            ))
        return out

    def _alias_finding(
        self, name: str, reason: str, aliases: list[tuple[int, str]], location: str
    ) -> Finding:
        lineno, alias = aliases[0]
        return self._finding(
            "low", _RULE_ALIAS, f"{location}:{lineno}",
            f"Service '{name}' runs code it did not ship. Runner evidence: {reason}. Part of its "
            f"definition comes from a YAML alias, {alias}. Aliases are not resolved, so any secret that reaches its "
            "environment through it was not checked. Review the anchored block by hand.",
        )

    def _finding(self, severity: Severity, rule: str, location: str, message: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=location,
            message=message,
            remediation=(
                "Keep long-lived credentials out of the runner. Give it a short-lived token scoped "
                "to the one repository or action it needs, or move the call that needs the secret "
                "into a separate service the runner asks over the network, so the secret never "
                "enters the runner's environment. Compose `secrets:` does not help here: the file "
                "it mounts is readable by the same code. Suppress an audited file with "
                f"`{_PRAGMA}`."
            ),
            rule=rule,
            standards=list(_STANDARDS),
        )
