"""Guard: an agent runner bind-mounts a credential file from the host (#1195 RT003, credit ITMC Ltd).

    services:
      app:
        build: .                            # its Dockerfile is FROM an agent-runner image
        volumes:
          - ~/.ssh:/home/agent/.ssh:ro      # every process the runner executes can read the keys
          - ./gcp-sa.json:/secrets/sa.json

An agent runner is a service that executes code it did not ship: an agent's tool calls, a
repository's build or test commands, PR-supplied scripts. A credential bind-mounted into it is a
file that all of that code can read (`cat`, an upload, a tool call), so a prompt injection or a
malicious PR exfiltrates it without escaping the container. A runner is what
`compose_service_runs_untrusted_code` says it is, and its reason is quoted in every finding.

Fires when such a service bind-mounts a credential-shaped HOST path (the source side; a named
volume is not a host path and is never read here):
  * a credential directory: `.ssh`, `.aws`, `.kube`, `.gnupg`, `.docker`, `.azure`, `.config/gh`,
    `.config/gcloud`, `.config/github-copilot`, a `secrets`/`credentials` directory, or a whole home
    directory (`~`, `$HOME`, `/home/<user>`, `/Users/<user>`) or its `.config`;
  * an agent CLI login store directly under a home directory: `~/.claude`, the `~/.claude.json` file,
    `~/.codex`, `~/.gemini`, `~/.copilot` (the Copilot CLI), and OpenCode's
    `~/.local/share/opencode` (a project's own `./.claude` holds settings and skills, so it is not one).
    Mounting it `:ro` is how a container is handed a subscription login, so it fires like any `:ro`
    credential;
  * a credential file: an SSH private key (`id_*`, `*_rsa`, `*_ed25519` ...), a private key or
    keystore (`*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.p8`, `*.ppk`), an env file (`.env`,
    `.env.<stage>`, `<name>.env`), service-account or credentials JSON, a kubeconfig, or a
    registry/VCS token file (git's credential store, netrc, `.npmrc`, `.pypirc`, `.pgpass`);
    any file whose name says `secret`, `credential` or `token`.
A certificate or public half (`ca.pem`, `fullchain.pem`, `id_rsa.pub`) and a template (`.env.example`)
are not credentials. Two exemptions silence a GENERIC name only (one that is a credential by its
words alone): a source or doc file (`./src/token.py`, `secrets/README.md`), and a project-relative mount
ending at a bare `secrets`/`credentials` package under a source dir (`./src/secrets`). A specific shape
(env file, key, SSH key, token file, kubeconfig, `.ssh`) fires wherever it sits, and a host path
(`~/src/app/secrets`) never counts as a source tree.

Also fires (`compose-secret`, MEDIUM) when a PROVEN runner lists a Compose secret in its own
`secrets:` (`- gh_token` or `- source: gh_token`): Compose writes it into the container as a file under
`/run/secrets/`, readable by the same code. Every source counts (a host `file:`, an `environment:`
variable, `external:`, or a definition not in this file): the secret is a secret by declaration and
readable inside the container whichever way it got there. Compose mounts it read-only, hence MEDIUM.
`build:`'s own `secrets:` are build-time only and are not read.

Not read, so silent: `configs:`, `extends:`, and a `${VAR}` source with no default (the host path is
unknown until run time).

Severity: HIGH on a proven runner, MEDIUM when the mount is `:ro` (read-only stops tampering, not
reading). A service that only `compose_service_probably_runs_untrusted_code` (built locally, runs its
image's own command, and mounts the docker socket or a git credential) gets the same check one step
lower (MEDIUM, `:ro` LOW) as a review signal. When the git-credential mount is the evidence, it is
also reported: the finding then rests on "a locally built service mounts a credential", which is why
it is capped and surfaced. The probable tier does not read `secrets:`, and its LLM-provider-key
signal is off, as for RT002: it reads every locally built LLM app as a runner, and such an app
mounting a cloud service-account key is the ordinary Vertex/Bedrock setup, not a runner.

Stays silent on a mount `compose-sensitive-host-mount` or `compose-writable-host-root-mount` already
reports (`/home/<user>/.ssh`, `/root/...`): those fire for every service, and one mount never carries
two rule ids. Their findings are recomputed here without their pragma, so a mount the user audited
with either guard's pragma does not re-surface under this id. A runner whose `volumes:`, `secrets:`
(or a `<<:` merge key) uses a YAML alias gets one LOW review finding saying the aliased part was not
read.

Dev compose files (`is_dev_compose_file`) are skipped, as by every compose guard.
Suppress an audited file with `# security: allow-runner-credential-file-mount` anywhere in it.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    ComposeMount,
    ComposeSecretRef,
    Guard,
    compose_secret_definitions,
    compose_service_aliases_under,
    compose_service_mounts,
    compose_service_probably_runs_untrusted_code,
    compose_service_runs_untrusted_code,
    compose_service_secrets,
    is_dev_compose_file,
    iter_compose_files,
    iter_compose_services,
    pragma_present,
    read,
    rel,
)
from .compose_sensitive_host_mount import ComposeSensitiveHostMountGuard
from .compose_writable_host_root_mount import ComposeWritableHostRootMountGuard

_ID = "runner-credential-file-mount"
_PRAGMA = f"# security: allow-{_ID}"
_STANDARDS = ["OWASP-LLM:LLM06", "CWE-522"]

_RULE_MOUNT = f"{_ID}/credential-mount"
_RULE_PROBABLE_MOUNT = f"{_ID}/probable-credential-mount"
_RULE_ALIAS = f"{_ID}/unread-alias"
_RULE_SECRET = f"{_ID}/compose-secret"

# The service-level keys through which an alias can add a mount, and (read on proven runners only) a
# Compose secret.
_MOUNT_REACHING_KEYS = frozenset({"volumes", "<<"})
_SECRET_REACHING_KEYS = _MOUNT_REACHING_KEYS | {"secrets"}

# A home directory as a compose source spells it: `~`, `$HOME`, `${HOME}`, `${HOME:?msg}`.
_HOME_TOKEN = re.compile(r"^(?:~|\$HOME|\$\{HOME(?::?\?[^}]*)?\}|\$\{USERPROFILE\})$", re.IGNORECASE)
# A leading `${VAR:-default}`: the path Compose mounts when VAR is unset (`${SSH_DIR:-~/.ssh}`).
_VAR_DEFAULT = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:?-(?P<default>[^}]*)\}(?P<rest>.*)$")

_CREDENTIAL_DIRS = {
    ".ssh": "the SSH key directory",
    ".aws": "the AWS CLI credentials directory",
    ".kube": "the Kubernetes config directory",
    ".gnupg": "the GnuPG keyring",
    ".docker": "the Docker config directory (registry logins)",
    ".azure": "the Azure CLI credentials directory",
    "secrets": "a secrets directory",
    "secret": "a secrets directory",  # nosec B105 (a path-name vocabulary label, not a credential)
    "credentials": "a credentials directory",
    "creds": "a credentials directory",
}
_CONFIG_CREDENTIAL_DIRS = {
    "gh": "the GitHub CLI config (its OAuth token)",
    "gcloud": "the gcloud credentials directory",
    "github-copilot": "the GitHub Copilot login store (its OAuth token)",
}
# An agent CLI's login store, read only as the FIRST component under a home directory (`~/.claude`,
# `$HOME/.codex/auth.json`, `/home/<user>/.gemini`): a project's own `.claude/` or `.gemini/` holds
# settings, skills and commands, not a login, so the name alone anywhere else is not a credential.
# `.claude.json` is a file (Claude Code keeps its account state there beside the `.claude/` dir).
# Mounting one, even `:ro`, is how a container is handed a subscription login, and every process
# the runner executes can then read the token.
_HOME_AGENT_LOGIN_STORES = {
    ".claude": "the Claude Code login store",
    ".claude.json": "the Claude Code account file (its login state and MCP server config)",
    ".codex": "the Codex CLI login store",
    ".gemini": "the Gemini CLI login store",
    ".copilot": "the GitHub Copilot CLI login store",
}
# The same, for a store that sits deeper under the home directory: the path must START with one of
# these (anything inside the store counts, `auth.json` included). OpenCode keeps its provider logins
# in `~/.local/share/opencode/auth.json`.
_HOME_AGENT_LOGIN_PATHS: dict[tuple[str, ...], str] = {
    (".local", "share", "opencode"): "the OpenCode login store",
}

# Spelled with `[.]`/`[-]` so this module's own source does not read as a credential-path reference.
_TOKEN_FILES = re.compile(r"^(?:[.]git[-]credentials|[._]netrc|[.]npmrc|[.]pypirc|[.]pgpass|[.]dockercfg)$")
_SSH_KEY = re.compile(r"^(?:id_[a-z0-9_-]+|[a-z0-9_-]+_(?:rsa|dsa|ecdsa|ed25519))$")
_KEY_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".p8", ".ppk")
_KUBECONFIG = re.compile(r"^(?:kubeconfig(?:[._-].*)?|.+[.]kubeconfig)$")

# Words (split on `.`, `_`, `-`) that make a file name a template or a public half, never a secret.
_TEMPLATE_WORDS = frozenset({"example", "examples", "sample", "samples", "template", "tmpl", "dist"})
_PUBLIC_WORDS = frozenset({"pub", "public"})
# A `.pem` / `.jks` that only holds certificates. A key word overrides it (`cert-key.pem`).
_CERT_WORDS = frozenset({
    "ca", "cert", "certs", "certificate", "certificates", "cacert", "cacerts", "chain", "fullchain",
    "bundle", "crt", "trust", "truststore", "root",
})
_KEY_WORDS = frozenset({"key", "priv", "private", "privkey"})
_SECRET_WORDS = frozenset({"secret", "secrets", "credential", "credentials", "creds", "token"})
_JSON_KEY_WORDS = frozenset({"key", "keyfile", "sa", "serviceaccount"})
# THE INVARIANT both exemptions below keep: they only ever silence a GENERIC name, one that is a
# credential only by its words (`secrets/`, `credentials/`, a name ending `token`). A specific shape
# (an env file, a key or keystore, an SSH key, a token file, a kubeconfig, `.ssh`/`.aws`/...) fires
# whatever its extension or the directory it sits in. `test_the_exemptions_never_silence_a_specific_shape`
# pins it.
#
# A source or doc file is code, whatever its words say (`./src/token.py`, `secrets/README.md`). Shell
# and HTML are not here: a `.sh` often exports keys (`aws-credentials.sh`).
_SOURCE_SUFFIXES = (
    ".py", ".pyi", ".go", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".rs", ".java", ".kt", ".rb",
    ".php", ".cs", ".c", ".h", ".cpp", ".swift", ".scala", ".md", ".rst",
)
# A mount that ENDS at a bare generic name inside one of these, on a path relative to the compose
# file (the project), is a source package (Python's `secrets` module, a `credentials` package), not a
# store of secrets. Never applied to an absolute or home path: there `src` is where the host keeps
# checkouts (`~/src/app/secrets`), not the project's source tree.
_SOURCE_TREE_DIRS = frozenset({
    "src", "lib", "pkg", "internal", "cmd", "packages", "node_modules", "site-packages", "test", "tests",
    "docs",
})
# The credential names that are also ordinary package names.
_GENERIC_CREDENTIAL_DIRS = frozenset({"secrets", "secret", "credentials", "creds"})


def _words(name: str) -> list[str]:
    return [w for w in re.split(r"[._-]+", name.lower()) if w]


def _resolve(source: str) -> str:
    s = source.strip()
    if m := _VAR_DEFAULT.match(s):
        s = m.group("default").strip() + m.group("rest")
    return s


def _home_depth(parts: list[str], absolute: bool) -> int:
    """How many leading components name a home directory (0 when the path is not under one)."""
    if parts and _HOME_TOKEN.match(parts[0]):
        return 1
    if absolute and len(parts) >= 2 and parts[0] in ("home", "Users"):
        return 2
    if absolute and parts[:1] == ["root"]:
        return 1
    return 0


def _credential_file(name: str, *, generic_exempt: bool) -> str | None:
    low = name.lower()
    words = _words(low)
    if any(w in _TEMPLATE_WORDS for w in words) or any(w in _PUBLIC_WORDS for w in words):
        return None
    if _TOKEN_FILES.match(low):
        return "a registry or VCS token file"
    if _SSH_KEY.match(low):
        return "an SSH private key"
    if _KUBECONFIG.match(low):
        return "a kubeconfig"
    if low == ".env" or ".env." in low or (low.endswith(".env") and len(low) > 4):
        return "an env file"
    if low.endswith(_KEY_SUFFIXES):
        stem_set = set(words[:-1])
        if low.endswith((".pem", ".jks")) and stem_set & _CERT_WORDS and not stem_set & _KEY_WORDS:
            return None
        return "a private key or keystore"
    if low.endswith(".json") and (
        set(words[:-1]) & _JSON_KEY_WORDS
        or "service-account" in low or "service_account" in low or "client_secret" in low
    ):
        return "a service-account or API key file"
    # The name must END in the secret word (`github_token`, `db-credentials.json`) or in `key` after
    # one (`secret_key.txt`): `secret-santa/` or `token-service/` is a project, not a credential.
    stem = low.rsplit(".", 1)[0] if "." in low.lstrip(".") else low
    stem_words = _words(stem)
    if stem_words and not generic_exempt and (
        stem_words[-1] in _SECRET_WORDS
        or (stem_words[-1] in ("key", "keys") and set(stem_words[:-1]) & _SECRET_WORDS)
    ):
        return "a credentials file"
    return None


def _under_source_tree(parents: list[str]) -> bool:
    return any(p.lower() in _SOURCE_TREE_DIRS for p in parents)


def _credential_shape(source: str) -> str | None:
    """What credential a bind-mount HOST path exposes, or `None` when it does not look like one."""
    path = _resolve(source)
    parts = [c for c in re.split(r"[\\/]+", path) if c not in ("", ".")]
    if not parts:
        return None
    depth = _home_depth(parts, path.startswith("/"))
    rest = parts[depth:]
    if depth and not rest:
        return "a whole home directory (its SSH keys, cloud CLI and git credentials)"
    if depth and rest == [".config"]:
        return "a home .config directory (the GitHub CLI, Copilot and gcloud credentials)"
    if depth and rest[0].lower() in _HOME_AGENT_LOGIN_STORES:
        return _HOME_AGENT_LOGIN_STORES[rest[0].lower()]
    if depth:
        lowered = tuple(p.lower() for p in rest)
        for store, label in _HOME_AGENT_LOGIN_PATHS.items():
            if lowered[: len(store)] == store:
                return label
    last = parts[-1].lower()
    source_file = last.endswith(_SOURCE_SUFFIXES)
    relative = not path.startswith(("/", "~", "$", "\\")) and not re.match(r"^[A-Za-z]:", path)
    package = relative and last in _GENERIC_CREDENTIAL_DIRS and _under_source_tree(parts[:-1])
    for i, part in enumerate(parts):
        low = part.lower()
        if low in _CREDENTIAL_DIRS:
            if low in _GENERIC_CREDENTIAL_DIRS and (source_file or (package and i == len(parts) - 1)):
                continue  # code inside a `secrets/` dir, or the `src/secrets` package itself
            return _CREDENTIAL_DIRS[low]
        if low == ".config" and i + 1 < len(parts) and parts[i + 1].lower() in _CONFIG_CREDENTIAL_DIRS:
            return _CONFIG_CREDENTIAL_DIRS[parts[i + 1].lower()]
    return _credential_file(parts[-1], generic_exempt=source_file or package)


def _sibling_lines(text: str) -> set[int]:
    """The lines `compose-sensitive-host-mount` / `compose-writable-host-root-mount` report, pragma or not."""
    lines: set[int] = set()
    for guard in (ComposeSensitiveHostMountGuard(), ComposeWritableHostRootMountGuard()):
        for f in guard._scan(text, ""):
            line = f.location.rpartition(":")[2]
            if line.isdigit():  # an unreadable anchor defers nothing: a duplicate, never a silent miss
                lines.add(int(line))
    return lines


class RunnerCredentialFileMountGuard(Guard):
    id = _ID
    title = "An agent runner bind-mounts a credential from the host"
    area = "Containers"
    surfacing_rule_prefixes = (f"{_ID}/probable-", _RULE_ALIAS)

    # FIRE-strings: the runner label + a bind-mounted `.pem` private key. Guard-granular: the
    # `compose-secret` rule is proven by its unit tests, not planted (a changed plant re-pins the golden).
    canary_plant = CanaryPlant(
        files={
            "docker-compose.runner-mount.yml": (
                "services:\n"
                "  agent:\n"
                "    image: alpine:3\n"
                "    labels:\n"
                '      agentsec.runner: "true"\n'
                "    volumes:\n"
                "      - ./deploy/signing.pem:/run/signing.pem\n"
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
            sibling_lines: set[int] | None = None
            definitions: dict[str, tuple[str, str]] | None = None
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
                for mount in compose_service_mounts(body):
                    if mount.lineno in sibling_lines or mount.kind != "bind":
                        continue
                    what = _credential_shape(mount.source)
                    if what is not None:
                        out.append(self._mount_finding(name, reason, mount, what, location, is_probable))
                # A Compose secret is a secret by declaration, whatever its name or source: proven
                # runners only (the probable tier reads `volumes:` alone, see the design doc).
                secrets = [] if is_probable else compose_service_secrets(body)
                if secrets and definitions is None:
                    definitions = compose_secret_definitions(text)
                for ref in secrets:
                    source = (definitions or {}).get(ref.source)
                    out.append(self._secret_finding(name, reason, ref, source, location))
                reaching = _MOUNT_REACHING_KEYS if is_probable else _SECRET_REACHING_KEYS
                aliases = compose_service_aliases_under(body, reaching)
                if aliases:
                    out.append(self._alias_finding(name, reason, aliases, location, is_probable))
        return out

    def _mount_finding(
        self, name: str, reason: str, mount: ComposeMount, what: str, location: str, probable: bool
    ) -> Finding:
        if probable:
            severity: Severity = "low" if mount.read_only else "medium"
        else:
            severity = "medium" if mount.read_only else "high"
        access = (
            "Read-only stops it being changed, not read."
            if mount.read_only
            else "The mount is writable, so that code can also replace it."
        )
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
            f"Service '{name}' {runs} code it did not ship. Runner evidence: {reason}. It bind-mounts "
            f"{what} from the host (`{mount.source}` at `{mount.target}`). Every process the runner "
            f"executes, including agent tool calls and repository or PR-supplied code, can read it. "
            f"{access}{confirm}",
        )

    def _secret_finding(
        self, name: str, reason: str, ref: ComposeSecretRef, source: tuple[str, str] | None, location: str
    ) -> Finding:
        if source is None:
            origin = "not defined in this file's top-level `secrets:`"
        elif source[0] == "file":
            origin = f"the host file `{source[1]}`"
        elif source[0] == "environment":
            origin = f"the variable `{source[1]}` of the shell that runs Compose"
        elif source[0] == "external":
            origin = "an external secret, created outside this file"
        else:
            origin = "its definition names no `file:`, `environment:` or `external:`"
        target = ref.target if ref.target.startswith("/") else f"/run/secrets/{ref.target or ref.source}"
        return self._finding(
            "medium", _RULE_SECRET, f"{location}:{ref.lineno}",
            f"Service '{name}' runs code it did not ship. Runner evidence: {reason}. It is given the "
            f"Compose secret `{ref.source}` ({origin}), which Compose writes into the container as the "
            f"file `{target}`. Every process the runner executes, including agent tool calls and "
            "repository or PR-supplied code, can read it. Compose mounts a secret read-only, which stops "
            "it being changed, not read.",
        )

    def _alias_finding(
        self, name: str, reason: str, aliases: list[tuple[int, str]], location: str, probable: bool
    ) -> Finding:
        lineno, alias = aliases[0]
        runs = "looks like it runs" if probable else "runs"
        return self._finding(
            "low", _RULE_ALIAS, f"{location}:{lineno}",
            f"Service '{name}' {runs} code it did not ship. Runner evidence: {reason}. Part of its "
            f"definition comes from a YAML alias, {alias}. Aliases are not resolved, so a credential "
            "mounted through it was not checked. Review the anchored block by hand.",
        )

    def _finding(self, severity: Severity, rule: str, location: str, message: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=location,
            message=message,
            remediation=(
                "Do not mount long-lived credentials into the runner. Give it a short-lived token "
                "scoped to the one repository or action it needs, or move the call that needs the "
                "credential into a separate service the runner asks over the network. Mounting it "
                "read-only, or through Compose `secrets:`, still lets the runner's code read it. "
                f"Suppress an audited file with `{_PRAGMA}`."
            ),
            rule=rule,
            standards=list(_STANDARDS),
        )
