"""Guard: Dockerfile instruction embeds a plaintext credential outside a build-arg/env
literal (dockerfile-credential-in-instruction).

Mined from `cr0hn/dockerfile-security`'s declarative rule catalog (`credentials.yaml`
cred-011, `core.yaml` core-010), cross-checked against agentsec's real guard source before
building: `build-secret`/`client-side-secret-literal`/`hardcoded-llm-
provider-key` all match a secret-shaped LITERAL VALUE wherever it appears, but none scans
specifically for a credential passed as a command-line flag to `docker login`, or embedded in
a `HEALTHCHECK` probe command — two surfaces this guard adds, confirmed uncovered by grep.

Fires on:

  * **`registry-auth-exposure`** (HIGH) — `docker login` with a `-p`/`--password` flag taking
    a value, a `.dockerconfigjson` reference, or a `*_PASSWORD=`-shaped assignment OUTSIDE an
    `ARG`/`ENV` instruction (e.g. a `RUN DOCKER_PASSWORD=... ./deploy.sh` inline shell prefix).
    `--password-stdin` is the safe form (reads from stdin, never touches argv or build
    history) and does not fire. A password passed as a CLI flag is captured in the image's
    build history (`docker history`) and typically in build logs, regardless of whether the
    value itself is a literal or an interpolated variable — the shell substitutes it into
    argv either way. An `ARG`/`ENV` assignment itself is deliberately excluded here —
    `build-secret/secret-build-arg` already fires on any secret-shaped `ARG`/`ENV` name
    (`PASSWORD` included), and duplicating that coverage under a different rule id would let
    this rule fire straight through a user's existing `build-secret` suppression for the same
    line. Only that assignment is excluded on an `ARG`/`ENV` line: `build-secret` keys on the
    NAME, so an `ENV X=/root/.dockerconfigjson` reference still fires here. A commented-out
    line, including a comment inside a continued `RUN`, does not fire.
  * **`healthcheck-credential`** (HIGH) — a `HEALTHCHECK` instruction's probe command embeds a
    password/token/bearer/API-key value (e.g. `curl http://localhost/health?token=...`, an
    `Authorization: Bearer ...` header, `curl -u user:pass`, or a `http://user:pass@host`
    URL). The credential is readable in the image's layer
    history and in `docker inspect` output for the life of the container.

**Suppress:** add `# security: allow-dockerfile-credential-in-instruction` to the Dockerfile
to silence both rules for that file (e.g. a documented, reviewed local-dev-only health probe).
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    drop_dockerfile_continuation_comments,
    iter_dockerfiles,
    join_dockerfile_continuations,
    pragma_present,
    read,
    rel,
)

_PRAGMA = "security: allow-dockerfile-credential-in-instruction"
# security: allow-credential-file-path (this guard names the credential files it detects, on purpose)

# Mirrors cr0hn/dockerfile-security's cred-011 rule, verified against the real catalog. The
# `--password` branch excludes `--password-stdin` (`(?!-stdin\b)`) — that flag reads the value
# from stdin, so it never reaches argv/build history and is the RECOMMENDED safe form, not a
# finding.
_REGISTRY_AUTH_EXPOSURE = re.compile(
    r"docker\s+login\b.*(?:-p\b|--password(?!-stdin\b)\b)\s*\S+"
    r"|\.dockerconfigjson\b",
    re.IGNORECASE,
)
_DOCKER_PASSWORD_ASSIGNMENT = re.compile(r"DOCKER_PASSWORD\s*=\s*\S+", re.IGNORECASE)

# An `ARG`/`ENV` instruction line — `build-secret/secret-build-arg` already owns any
# secret-shaped ARG/ENV name (PASSWORD included), so `_DOCKER_PASSWORD_ASSIGNMENT` must not
# also fire on one of these, or it fires straight through a user's existing `build-secret`
# suppression for the same line (see module docstring). `_REGISTRY_AUTH_EXPOSURE` still runs
# on these lines: build-secret keys on the name, not on a `.dockerconfigjson` value.
_ARG_OR_ENV_INSTRUCTION = re.compile(r"^\s*(?:ARG|ENV)\s+", re.IGNORECASE)

_HEALTHCHECK_INSTRUCTION = re.compile(r"^[^\S\n]*HEALTHCHECK\s+(.+)$", re.MULTILINE | re.IGNORECASE)
# The first two branches mirror cr0hn/dockerfile-security's core-010 rule, verified against the
# real catalog. The last two go beyond it: a `-u user:pass`/`--user user:pass` pair and a URL
# carrying `user:pass@` userinfo. Both need the colon-separated password half, so a bare
# `-u admin` (curl prompts) stays silent, and `--user-agent probe:1` does too (`--user` must
# be followed by `=` or whitespace). A `-u <scheme>://...` URL (`redis-cli -u redis://host:6379`)
# is not a pair: `(?!//)` rejects the scheme's colon. A URL carrying `user:pass@` still fires
# through the userinfo branch.
_HEALTHCHECK_CREDENTIAL = re.compile(
    r"\b(?:password|bearer|token|apitoken|secret|authentication|authorization)\b"
    r"[=:]\S|\b(?:bearer|basic)\s+[A-Za-z0-9._-]{8,}"
    r"|(?:^|\s)(?:-u|--user)(?:\s+|=)[\"']?[^\s\"':]+:(?!//)[^\s\"']"
    r"|://[^\s/@:]+:[^\s/@]+@",
    re.IGNORECASE,
)

_STANDARDS = ["OWASP:A02", "CWE-798"]

# Credential-shaped file and directory names, adapted from Dockle's `credential.go` list (which
# reads them out of a BUILT image) for a Dockerfile read from source. A private key, a dotfile that
# holds a token or password, a cloud or SSH credential directory, a keystore. `.pem`/`.key` are not
# here: as often a public certificate or a key the image is meant to serve as a credential the
# build leaked.
_CREDENTIAL_NAMES = frozenset({
    ".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".git-credentials", ".pypirc",
    ".htpasswd", "credentials.json", "credentials.yml", "secret_token.rb", "master.key", ".ssh",
    ".aws", ".docker", ".kube", ".gnupg",
})
_CREDENTIAL_SUFFIXES = (".ovpn", ".jks", ".keystore", ".p12", ".pfx", ".psafe3", ".kdbx")
# `.env.<x>` counts (`.env.production`), except the conventional templates checked in on purpose.
_ENV_TEMPLATE_SUFFIXES = frozenset({"example", "sample", "template", "dist", "defaults", "tpl", "in"})
_COPY_OR_ADD = re.compile(r"^\s*(?:COPY|ADD)\s+(.*)$", re.IGNORECASE)


def _is_credential_name(path: str) -> str | None:
    """The credential-shaped basename in `path` (a Dockerfile COPY/ADD source), or None. A glob
    source that matches `.env` (`.env*`) is read as copying `.env`."""
    base = path.strip().strip("\"'").rstrip("/").rsplit("/", 1)[-1].lower()
    if base in _CREDENTIAL_NAMES or base.endswith(_CREDENTIAL_SUFFIXES):
        return base
    if base.startswith(".env.") and base.rsplit(".", 1)[-1] not in _ENV_TEMPLATE_SUFFIXES:
        return base
    if any(c in base for c in "*?[") and fnmatch.fnmatchcase(".env", base):
        return ".env"
    return None


def _kept_out_of_git(
    root: Path, df_dir: Path, src: str, name: str, gitignore: list[str], dockerignore: list[str] | None = None
) -> bool:
    """True if the copied source is a file the repo does NOT publish: absent from the scanned tree
    (a local file the build picks up from a developer's disk), or present but gitignored. A
    credential-named file the repo commits on purpose (a `.env.docker` of defaults, a test fixture)
    is already public in git; this rule is about the copy that leaks what git keeps out. A source
    from another build stage (`--from`) or an absolute path is never in the tree, so it counts."""
    rel_src = src.strip().strip("\"'").rstrip("/")
    if dockerignore and _dockerignore_excludes_path(dockerignore, rel_src):
        return False  # the context leaves it out, so the build fails on the COPY rather than leak it
    if rel_src.startswith("/"):
        return True
    if any(c in rel_src for c in "*?["):
        # expand the glob: a committed, non-ignored match is already public; no match, or an ignored
        # one, is a file the build picks up from a developer's disk
        try:
            # only the credential-shaped matches: a committed `.env.example` beside the glob's real
            # target says nothing about whether `.env` is public
            matches = [
                p for p in (*df_dir.glob(rel_src), *root.glob(rel_src)) if p.is_file() and _is_credential_name(p.name)
            ]
        except (ValueError, OSError):
            matches = []
        if not matches:
            return True
        return any(_dockerignore_excludes(gitignore, p.name) for p in matches)
    candidate = df_dir / rel_src
    if not candidate.exists() and (root / rel_src).exists():
        candidate = root / rel_src
    if not candidate.exists():
        return True
    return _dockerignore_excludes(gitignore, name)


def _copy_sources(line: str) -> list[str]:
    """The source operands of a COPY/ADD line (flags and the destination dropped). Reads the JSON
    form (`COPY ["a", "b", "/dst/"]`) and the shell form; a heredoc body is not a source."""
    m = _COPY_OR_ADD.match(line)
    if not m:
        return []
    rest = m.group(1).strip()
    if rest.startswith("["):
        args = [a.strip().strip("\"'") for a in rest.strip("[] ").split(",") if a.strip()]
    else:
        args = [a for a in rest.split() if not a.startswith("--")]
    if any(a.startswith("<<") for a in args):
        return []
    return args[:-1] if len(args) >= 2 else []


def _ignore_lines(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        t = line.strip()
        if t and not t.startswith("#"):
            out.append(t)
    return out


def _dockerignore_excludes(lines: list[str], name: str) -> bool:
    """True if `.dockerignore` `lines` exclude a top-level file `name` (or one in a subdirectory),
    following Docker's last-match-wins rule for `!` re-includes. Patterns are read the simple way:
    a leading `/` or `**/` dropped, a trailing `/` dropped, then `fnmatch` against the name."""
    excluded = False
    for raw in lines:
        neg = raw.startswith("!")
        pat = raw[1:] if neg else raw
        pat = pat.rstrip("/")
        while pat.startswith(("/", "**/")):
            pat = pat[1:] if pat.startswith("/") else pat[3:]
        if pat in ("*", "**") or fnmatch.fnmatchcase(name, pat):
            excluded = not neg
    return excluded


def _segments_match(pat: list[str], parts: list[str]) -> bool:
    """Docker's path match, one `/` segment at a time: `*`, `?` and `[...]` stay inside a segment,
    `**` spans any number of them, and a pattern that matches a directory covers what is under it."""
    if not pat:
        return True
    if pat[0] == "**":
        return any(_segments_match(pat[1:], parts[k:]) for k in range(len(parts) + 1))
    return bool(parts) and fnmatch.fnmatchcase(parts[0], pat[0]) and _segments_match(pat[1:], parts[1:])


def _dockerignore_excludes_path(lines: list[str], rel: str) -> bool:
    """True if `.dockerignore` `lines` exclude the context path `rel` (a COPY source as written).
    Unlike `_dockerignore_excludes` (a name, for the context rule's top-level names and for
    `.gitignore`, whose slash-free patterns match at any depth), a pattern is anchored at the
    context root: `.env` and `*.jks` leave `config/.env` and `certs/a.jks` in, `**/.env` does not.
    Last match wins, so a `!` line re-includes."""
    while rel.startswith("./"):
        rel = rel[2:]
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    excluded = False
    for raw in lines:
        neg = raw.startswith("!")
        pat = (raw[1:] if neg else raw).strip().strip("/")
        while pat.startswith("./"):
            pat = pat[2:]
        segs = [p for p in pat.split("/") if p not in ("", ".")]
        if segs and _segments_match(segs, parts):
            excluded = not neg
    return excluded


def _gitignored_credentials(gitignore: str) -> list[str]:
    """Credential-shaped names the repo's `.gitignore` keeps out of git, meaning a developer has one
    on disk: `.env`, `.env.local`, `id_rsa`, `*.jks`. A glob entry (`.env*`, `*.p12`) counts for the
    representative name it covers."""
    found: list[str] = []
    probes = sorted(_CREDENTIAL_NAMES - {".ssh", ".aws", ".docker", ".kube", ".gnupg"}) + [
        ".env.local", ".env.production", *(f"keystore{s}" for s in _CREDENTIAL_SUFFIXES),
    ]
    lines = _ignore_lines(gitignore)
    for probe in probes:
        if _dockerignore_excludes(lines, probe) and probe not in found:
            found.append(probe)
    return found


_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(?P<base>\S+)(?:\s+AS\s+(?P<alias>\S+))?", re.IGNORECASE)
_FROM_STAGE_FLAG = re.compile(r"\s--from[=\s]", re.IGNORECASE)
_FROM_STAGE_REF = re.compile(r"\s--from[=\s]\s*(\S+)", re.IGNORECASE)


def _final_stage_lines(text: str) -> set[int]:
    """Line numbers (1-based) of the stages whose layers a built image carries: the last stage, a
    dead-end stage (a possible `--target`), and each earlier stage those are built `FROM` by name.
    A builder stage that a later stage only `COPY --from`s is not in the image."""
    stages: list[tuple[str, str, int]] = []  # (alias, base, first line)
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        m = _FROM.match(line)
        if m:
            stages.append(((m.group("alias") or "").lower(), m.group("base").lower(), i))
    if not stages:
        return set(range(1, len(lines) + 1))
    bounds = [(a, b, start, (stages[k + 1][2] - 1) if k + 1 < len(stages) else len(lines))
              for k, (a, b, start) in enumerate(stages)]
    # what each stage copies from: `COPY --from=<alias or index>`
    copied_from: list[set[str]] = [set() for _ in bounds]
    for k, (_a, _b, start, end) in enumerate(bounds):
        for line in lines[start - 1:end]:
            m = _FROM_STAGE_REF.search(line)
            if m:
                copied_from[k].add(m.group(1).strip("\"'").lower())

    def used_later(k: int) -> bool:
        names = {bounds[k][0], str(k)} - {""}
        return any(bounds[j][1] in names or copied_from[j] & names for j in range(k + 1, len(bounds)))

    # Images that can be built: the last stage, and a dead-end stage no later stage builds on or
    # copies from (a `test` or `dev` stage, there only to be a `--target`).
    targets = [len(bounds) - 1] + [k for k in range(len(bounds) - 1) if not used_later(k)]
    keep: set[int] = set()
    seen: set[int] = set()
    for k in targets:
        while k >= 0 and k not in seen:
            seen.add(k)
            _alias, base, start, end = bounds[k]
            keep.update(range(start, end + 1))
            k = next((j for j in range(k - 1, -1, -1) if bounds[j][0] and bounds[j][0] == base), -1)
    return keep


def _has_broad_context_copy(text: str) -> int:
    """Line number of the first whole-build-context `COPY . <dest>` / `ADD . <dest>` in a stage
    the final image carries, else 0. A `COPY --from=<stage> .` copies that stage's root, not the
    build context, so it does not count."""
    final = _final_stage_lines(text)
    for i, line in enumerate(text.splitlines(), start=1):
        if i not in final or line.lstrip().startswith("#") or _FROM_STAGE_FLAG.search(line):
            continue
        srcs = _copy_sources(line)
        if "." in srcs or "./" in srcs:
            return i
    return 0


def _context_dockerignore(root: Path, df: Path) -> list[str]:
    """The ignore file a build of `df` reads: `<Dockerfile>.dockerignore` (BuildKit prefers it),
    then a `.dockerignore` beside the Dockerfile, then one at the repo root."""
    for candidate in (df.parent / f"{df.name}.dockerignore", df.parent / ".dockerignore",
                      root / ".dockerignore"):
        if candidate.is_file():
            return _ignore_lines(read(candidate))
    return []


def _gitignore_lines(root: Path, df_dir: Path) -> list[str]:
    """The root `.gitignore` plus one beside the Dockerfile (a monorepo service's own)."""
    out: list[str] = []
    for gi in dict.fromkeys((root / ".gitignore", df_dir / ".gitignore")):
        if gi.is_file():
            out.extend(_ignore_lines(read(gi)))
    return out


class DockerfileCredentialInInstructionGuard(Guard):
    id = "dockerfile-credential-in-instruction"
    title = "Dockerfile instruction embeds a plaintext credential"
    area = "Secrets"

    # Canary plant: own file.
    canary_plant = CanaryPlant(
        files={
            "Dockerfile.credential-in-instruction": (
                "FROM debian:bookworm-slim\n"
                "RUN docker login -u canaryuser -p canaryPASSWORD123456\n"
                'HEALTHCHECK --interval=5m CMD curl -f '
                '"http://localhost/health?token=canaryTOKEN123456" || exit 1\n'
                "COPY id_rsa /root/.ssh/id_rsa\n"
            ),
        },
        expects=frozenset({
            "dockerfile-credential-in-instruction/registry-auth-exposure",
            "dockerfile-credential-in-instruction/healthcheck-credential",
            "dockerfile-credential-in-instruction/credential-file-copied",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "docker" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_dockerfiles(root):
            raw = read(f)
            # The pragma reads the file as written; the rules match the text Docker builds, so a
            # comment inside a continued RUN is not folded in as live (CLAUDE.md rule 4).
            if not raw.strip() or pragma_present(
                _PRAGMA, join_dockerfile_continuations(raw), dialect="hash"
            ):
                continue
            text = join_dockerfile_continuations(drop_dockerfile_continuation_comments(raw))
            rel_path = rel(root, f)
            for i, line in enumerate(text.splitlines(), start=1):
                if line.lstrip().startswith("#"):
                    continue  # a commented-out instruction is not a real finding
                if _REGISTRY_AUTH_EXPOSURE.search(line) or (
                    # an ARG/ENV `DOCKER_PASSWORD=` is build-secret/secret-build-arg's job
                    not _ARG_OR_ENV_INSTRUCTION.match(line)
                    and _DOCKER_PASSWORD_ASSIGNMENT.search(line)
                ):
                    out.append(self._registry_finding(rel_path, i))
            for m in _HEALTHCHECK_INSTRUCTION.finditer(text):
                if _HEALTHCHECK_CREDENTIAL.search(m.group(1)):
                    line_no = text.count("\n", 0, m.start()) + 1
                    out.append(self._healthcheck_finding(rel_path, line_no))
            gitignore = _gitignore_lines(root, f.parent)
            dockerignore = _context_dockerignore(root, f)
            for i, line in enumerate(text.splitlines(), start=1):
                if line.lstrip().startswith("#"):
                    continue
                # `COPY --from=<stage>` counts too: the file lands in THIS stage's layer.
                from_stage = bool(re.search(r"\s--from[=\s]", line, re.IGNORECASE))
                for src in _copy_sources(line):
                    if "://" in src:
                        continue  # `ADD https://...` fetches a remote file, not one from the repo
                    name = _is_credential_name(src)
                    if name and (
                        from_stage or _kept_out_of_git(root, f.parent, src, name, gitignore, dockerignore)
                    ):
                        out.append(self._copied_finding(rel_path, i, name))
                        break
            out.extend(self._context_findings(root, f, rel_path, text))
        return out

    def _context_findings(self, root: Path, df: Path, rel_path: str, text: str) -> list[Finding]:
        """A whole-context `COPY .` in a repo whose `.gitignore` keeps a credential file out of
        git (so one sits on a developer's disk), with no `.dockerignore` beside the Dockerfile or at
        the root that keeps it out of the image."""
        line_no = _has_broad_context_copy(text)
        if not line_no:
            return []
        names = _gitignored_credentials("\n".join(_gitignore_lines(root, df.parent)))
        if not names:
            return []
        ignores = _context_dockerignore(root, df)
        leaked = [n for n in names if not _dockerignore_excludes(ignores, n)]
        if not leaked:
            return []
        return [Finding(
            check_id=self.id,
            severity="medium",
            title="Dockerfile copies the whole build context, where a local credential file is not excluded",
            location=f"{rel_path}:{line_no}",
            message=(
                f"`COPY .` sends the whole build context into the image, and the repo's `.gitignore` "
                f"keeps {', '.join(f'`{n}`' for n in leaked[:3])} out of git, which means developers "
                "keep one on disk. No `.dockerignore` beside this Dockerfile or at the repo root "
                "excludes it, so an image built from a working copy carries it in a layer, readable by "
                "anyone who can pull the image."
            ),
            remediation=(
                "Add the same entries to `.dockerignore` (for example `.env`, `.env.*` and `!.env.example`), "
                "or copy only the paths the image needs instead of `COPY . .`."
            ),
            rule="dockerfile-credential-in-instruction/credential-file-in-build-context",
            standards=list(_STANDARDS),
        )]

    def _copied_finding(self, rel_path: str, line_no: int, name: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title="Dockerfile copies a credential file into the image",
            location=f"{rel_path}:{line_no}",
            message=(
                f"This `COPY`/`ADD` puts `{name}` into an image layer. Every layer stays in the image "
                "even if a later step deletes the file, so anyone who can pull the image can read it."
            ),
            remediation=(
                "Pass the secret at build time with a BuildKit secret mount "
                "(`RUN --mount=type=secret,id=...`) or at run time as an environment variable or a "
                "mounted file, and never copy it into the image."
            ),
            rule="dockerfile-credential-in-instruction/credential-file-copied",
            standards=list(_STANDARDS),
        )

    def _registry_finding(self, rel_path: str, line_no: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{rel_path}:{line_no}",
            message=(
                "This line passes a registry password as a CLI flag (`docker login ... "
                "-p ...`/`--password ...`), a `.dockerconfigjson` reference, or a "
                "`DOCKER_PASSWORD=` assignment outside an ARG/ENV instruction. A password "
                "exposed this way lands in the image's build history and typically in build "
                "logs, whether the value is a literal or an interpolated variable — the "
                "shell substitutes it into argv either way."
            ),
            remediation=(
                "Use BuildKit's `--mount=type=secret` for registry credentials instead of a "
                "CLI flag, or authenticate outside the Dockerfile entirely (a CI step with "
                "its own credential helper). Suppress an audited case with "
                "`# security: allow-dockerfile-credential-in-instruction`."
            ),
            rule="dockerfile-credential-in-instruction/registry-auth-exposure",
            standards=list(_STANDARDS),
        )

    def _healthcheck_finding(self, rel_path: str, line_no: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{rel_path}:{line_no}",
            message=(
                "This `HEALTHCHECK` probe command embeds what looks like a plaintext "
                "credential (a token/password/bearer value in a URL or header). It is "
                "readable in the image's layer history and in `docker inspect` output for "
                "the life of the container."
            ),
            remediation=(
                "Use an unauthenticated internal health endpoint, or read the credential "
                "from a mounted secret file at container runtime instead of embedding it in "
                "the instruction. Suppress an audited case with "
                "`# security: allow-dockerfile-credential-in-instruction`."
            ),
            rule="dockerfile-credential-in-instruction/healthcheck-credential",
            standards=list(_STANDARDS),
        )
