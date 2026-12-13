"""Base class + helpers for the deterministic-scanner runners."""
from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404 (subprocess orchestrates external scanners; no shell)
import tempfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentsec.checkmeta import UNCLASSIFIED_STAGE, UNDECLARED_AREA, Tier
from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.walk import DEFAULT_EXCLUDE_DIRS


def as_list(x: Any) -> list[Any]:
    """Coerce a value from untrusted scanner JSON to a list ([] for anything else).

    `data.get(key, [])` defaults only when the key is *absent* — an explicit JSON
    `null` (Go scanners marshal empty slices as null) returns None, and a truthy
    non-list crashes the iteration. `parse()` must never raise on shape (#420).
    """
    return x if isinstance(x, list) else []


# --- scanner-level vendored-tree exclude (#860) ------------------------------
#
# `hadolint`/`pip_audit` ENUMERATE their own files and drop anything under a
# `DEFAULT_EXCLUDE_DIRS` segment before handing the list to the binary. `bandit`/`semgrep`/`trivy`
# instead hand a DIRECTORY (often the repo root) to the binary and let IT recurse, so that
# file-level filter never runs — the scanner walks straight into a gitignored `.venv/site-packages`
# and reports third-party code under the user's repo path (#860). These helpers push the SAME
# `DEFAULT_EXCLUDE_DIRS` policy down to the binary as a scanner-level exclude.
#
# The glob form is load-bearing and the THREE scanners each want a DIFFERENT one — every form
# verified against the real binary (bandit 1.9.x / semgrep 1.177 / trivy 0.73), not assumed from
# the flag being present (review-doctrine Rule 2/Rule 3). Do NOT "unify" them: each was proven, and
# another scanner's form silently fails to match a (top-level or nested) vendored dir. The measured
# divergence:
#   bandit  `-x '*/name/*'`      fnmatches the FULL path; a bare name never matches
#   semgrep `--exclude name`     matches path SEGMENTS; `*/name/*` misses a top-level dir
#   trivy   `--skip-dirs '**/name/**'`  doublestar; a bare name misses a NESTED dir (e.g. editor/.venv)


def bandit_exclude_arg() -> str:
    """A `-x` value that keeps bandit's recursive scan out of vendored/generated trees (#860).

    bandit's `-x` fnmatches the FULL path, so a bare `.venv` does NOT match — the exclude must
    be `*/.venv/*` (segment-anchored, matches at any depth AND under an absolute target path;
    verified against bandit 1.9.x). This is the OPPOSITE of semgrep's convention below."""
    return ",".join(f"*/{d}/*" for d in sorted(DEFAULT_EXCLUDE_DIRS))


def semgrep_exclude_args() -> list[str]:
    """`--exclude` args that keep semgrep out of vendored/generated trees (#860).

    semgrep already skips these via its BUILT-IN `.semgrepignore` defaults — but a repo that
    ships its own `.semgrepignore` REPLACES those defaults, silently re-exposing `.venv` (verified
    against semgrep 1.177). Passing the excludes explicitly restores the `DEFAULT_EXCLUDE_DIRS`
    floor the guards enforce. semgrep matches path SEGMENTS, so the form is the BARE dir name —
    bandit's `*/.venv/*` glob fails to match a top-level `.venv` here (verified).

    Trade-off (PR #870 review, Medium): these excludes are an unconditional FLOOR applied on top of
    `.semgrepignore`, so a repo that deliberately UN-ignores one of these names (e.g. `!build/` to
    scan a real hand-written `build/`) is overridden here with no disclosure. Accepted, and
    consistent with `DEFAULT_EXCLUDE_DIRS` being "independent of any `.gitignore`" (see walk.py) —
    the same floor the guards already enforce on that exact directory."""
    args: list[str] = []
    for d in sorted(DEFAULT_EXCLUDE_DIRS):
        args += ["--exclude", d]
    return args


def trivy_skip_dirs_args() -> list[str]:
    """`--skip-dirs` args that keep `trivy fs` out of vendored/generated trees (#860).

    `trivy fs` runs `secret` + `misconfig` over the whole recursive walk (not just the `vuln`
    package inventory), so it anchors secret/misconfig findings INSIDE a gitignored `.venv` exactly
    like bandit did — measured against trivy 0.73. trivy's `--skip-dirs` uses doublestar globs, and
    a bare `.venv` misses a NESTED `editor/.venv` (the field-report shape) — only `**/.venv/**`
    drops it (verified). This also removes `site-packages` from the `vuln` scanner's reach, but in
    practice nothing is lost: trivy inventories `vuln` from lock/requirements files, and those live in
    the user's tree (still scanned, and covered by `pip_audit`) — an installed `.venv` with no lock
    file of its own yields no `vuln` findings either way (measured against trivy 0.73: user-tree
    lock-file CVEs preserved, only the vendored secret/misconfig mis-attribution dropped)."""
    args: list[str] = []
    for d in sorted(DEFAULT_EXCLUDE_DIRS):
        args += ["--skip-dirs", f"**/{d}/**"]
    return args


@dataclass
class RunnerResult:
    runner_id: str
    available: bool
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None


def which(binary: str) -> str | None:
    """Locate `binary` on PATH, falling back to the agentsec-managed bin dir.

    System PATH wins (least surprising). The managed-dir fallback lets tools
    installed by `agentsec setup` be found with no PATH editing by the user.
    """
    found = shutil.which(binary)
    if found:
        return found
    from agentsec.tooling import managed_bin_dir  # local import: avoid an import cycle

    cand = managed_bin_dir() / binary
    return str(cand) if cand.exists() else None


def child_env() -> dict[str, str]:
    """`os.environ` with the agentsec-managed bin dir *appended* to PATH.

    Runners invoke scanners by bare name (e.g. ``bandit``), so the subprocess
    resolves them via PATH. Appending the managed dir lets `agentsec setup`-
    installed tools run with no user PATH edits, while keeping system installs
    first (consistent with `which()`, which also prefers the system copy).
    """
    from agentsec.tooling import managed_bin_dir

    env = dict(os.environ)
    mbd = str(managed_bin_dir())
    path = env.get("PATH", "")
    if mbd not in path.split(os.pathsep):
        env["PATH"] = f"{path}{os.pathsep}{mbd}" if path else mbd
    return env


# What a scanner subprocess may see of the operator's environment (RFC operating-security Decision #1,
# #1214). Everything else (tokens, cloud keys, `npm_config_*`, `SEMGREP_*`, `NODE_OPTIONS`, ...) is
# withheld: a scanner, or anything it loads or interpolates from the scanned repo, used to read the
# whole `os.environ`, so a repo `.npmrc` line `_authToken=${SECRET}` sent the operator's secret to a
# registry the repo chose. Names compare upper-cased on Windows, whose environment is case-insensitive.
_SCANNER_ENV_BASE = frozenset({
    # platform plumbing (measured floor: PATH everywhere, HOME for trivy's cache)
    "PATH", "HOME", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "LC_CTYPE",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR",
    # proxy / TLS, which the Tier-1 scanners need behind a corporate proxy
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
    # Windows subprocess plumbing (Node and Python children fail obscurely without these)
    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "APPDATA", "LOCALAPPDATA",
    "USERPROFILE", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
})


def scanner_env(grants: Iterable[str] = (), grant_prefixes: Iterable[str] = ()) -> dict[str, str]:
    """`child_env()` filtered to `_SCANNER_ENV_BASE` plus a runner's explicit `grants` (exact names)
    and `grant_prefixes`, with `DO_NOT_TRACK=1` set for any tool that follows that convention."""
    def norm(name: str) -> str:
        return name.upper() if os.name == "nt" else name

    allowed = {norm(n) for n in (*_SCANNER_ENV_BASE, *grants)}
    prefixes = tuple(norm(p) for p in grant_prefixes)
    env = {k: v for k, v in child_env().items() if norm(k) in allowed or norm(k).startswith(prefixes)}
    env["DO_NOT_TRACK"] = "1"
    return env


# Every npm/pnpm/npx call a runner makes names the public registry on the command line (#1214 part B).
# A scanned repo's `.npmrc` (`registry=`, read from the cwd, which is the repo) otherwise picks where the
# dependency tree goes and which advisory, signature and package data come back. Measured on npm
# 11.19.0 against a loopback registry: a repo `registry=` line received `npm audit`'s advisory POST and
# `npx`'s package fetch; with this flag it received nothing (a CLI flag outranks project config). It
# overrides the `registry` key ONLY: the repo's scoped `@x:registry=`, `https-proxy`, `strict-ssl` and
# `cafile` still apply (measured with `npm config get`, #1224 review), so node-audit's verdict on a hostile
# repo stays that repo's claim. Operator secrets are kept out by the env allowlist above and by
# `npm_config_isolation()` below.
NPM_REGISTRY_ARG = "--registry=https://registry.npmjs.org/"


@contextmanager
def npm_config_isolation() -> Iterator[dict[str, str]]:
    """Yield an `env_extra` overlay that hides the operator's own npm/pnpm config files from the child.

    The repo `.npmrc` keys the registry pin leaves in force (`https-proxy`, `strict-ssl=false`) still
    route the request, and npm/pnpm attach whatever `_authToken` the OPERATOR's config holds for the
    pinned registry. Measured through a TLS-intercepting proxy (npm 11.19.0, pnpm 9.15.9 and 10, #1224
    review): a literal token in `~/.npmrc`, in npm's global npmrc, or in pnpm's own rc
    (`$XDG_CONFIG_HOME/pnpm/rc`) reached the repo's proxy as `Authorization: Bearer`; with this overlay
    none did. Every user-level path points into an empty agentsec-owned directory: `HOME` /
    `USERPROFILE` (npm's `~/.npmrc`), `XDG_CONFIG_HOME` (pnpm's rc on every platform, ahead of the
    macOS and Windows defaults), and explicit `npm_config_userconfig` / `npm_config_globalconfig`. The
    last two are separate files because npm refuses to load one file as both. The price: the operator's
    own npm config (a mirror, a cafile, a proxy written in the file) does not apply to these calls,
    while the proxy and CA variables `scanner_env()` passes still do. And everything else that resolves
    from `HOME` moves too: on Linux, a corepack-provided pnpm (corepack 0.36.0) downloads itself into
    the empty home on every run, and exits 1 where the registry is unreachable, unless `XDG_CACHE_HOME`
    (passed) points at its cache. On Windows corepack uses `LOCALAPPDATA` (passed); `COREPACK_HOME` is
    not passed. Volta and asdf shims are expected to fail the same way (not measured). Either
    way the scanner errors rather than reading clean.

    Cleanup errors are ignored: on Windows a lingering grandchild (npx's node after a timeout) can hold
    a file here open, and a raising `__exit__` would discard the finished scan for two empty files.
    """
    with tempfile.TemporaryDirectory(prefix="agentsec-npm-", ignore_cleanup_errors=True) as d:
        home = Path(d)
        user, global_ = home / "user.npmrc", home / "global.npmrc"
        for f in (user, global_):
            f.write_text("", encoding="utf-8")
        (home / ".config").mkdir()
        yield {
            "HOME": d,
            "USERPROFILE": d,
            "XDG_CONFIG_HOME": str(home / ".config"),
            "npm_config_userconfig": str(user),
            "npm_config_globalconfig": str(global_),
            "npm_config_update_notifier": "false",
        }


# Cap on captured/ingested scanner output. A hostile scanned repo can make a scanner
# emit effectively unbounded stdout (memory DoS, same class as #419). Truncation
# corrupts JSON by design: parse() then degrades to the "could not parse scanner
# output" info finding, which is the disclosure. (Peak memory during capture is still
# proportional to actual output; the cap bounds what is retained and processed.) #420
CAPTURE_CAP = 50_000_000


def exec_capture(
    args: list[str], cwd: Path, timeout: int = 300, env_extra: dict[str, str] | None = None,
    *, env_grants: Iterable[str] = (), env_grant_prefixes: Iterable[str] = (), inherit_env: bool = False,
) -> tuple[int, str, str]:
    """Run a command, capturing stdout/stderr. Never raises (returns rc=-1 on error).

    Decodes as UTF-8 with `errors="replace"` — the platform default (cp1252 on
    Windows) raised `UnicodeDecodeError` straight through the except tuple below
    and corrupted locations/fingerprints when it did decode (#420).

    `env_extra` overlays onto the child environment — used to disable a scanner's own network
    egress (version-check / telemetry pings) via env vars, which an older scanner
    version silently ignores (unlike an unknown CLI flag, which would make it exit
    non-zero and drop all output). Mirrors the tool-adoption doctrine's "external
    scanners get no egress" (the adoption-time analogue of G5).

    The child environment is `scanner_env()` (the allowlist, #1214) unless `inherit_env=True`, which
    only a caller running the user's own toolchain on their own project should pass. `env_grants` /
    `env_grant_prefixes` widen the allowlist for one call. `env_extra` is overlaid AFTER the filter,
    never before, so it cannot be stripped and the filter cannot be undone by it.
    """
    env = child_env() if inherit_env else scanner_env(env_grants, env_grant_prefixes)
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(  # noqa: S603  # nosec B603 (fixed argv, no shell)
            args, cwd=cwd, capture_output=True, timeout=timeout,
            check=False, env=env, encoding="utf-8", errors="replace",
        )
        return p.returncode, p.stdout[:CAPTURE_CAP], p.stderr[:CAPTURE_CAP]
    except (subprocess.SubprocessError, OSError) as e:
        return -1, "", str(e)


def scanner_reported_errors(check_id: str, data: Any, key: str = "errors") -> list[Finding]:
    """Turn a scanner's own self-reported per-file errors into one disclosed `info` finding.

    bandit, semgrep and friends emit an `errors[]` array alongside `results[]` for files
    they could not parse or rules they could not load. Dropping it meant a scan that
    silently skipped half the tree read as a full one (#432 review) — a partial result
    presented as complete. Total (never raises on shape): anything unexpected yields []."""
    if not isinstance(data, dict):
        return []
    errors = as_list(data.get(key))
    if not errors:
        return []
    details = "; ".join(str(e)[:200] for e in errors[:10])
    if len(errors) > 10:
        details += f"; (+{len(errors) - 10} more)"
    return [
        Finding(
            check_id=check_id,
            severity="info",
            title=f"{check_id}: scanner reported {len(errors)} error(s) — coverage is incomplete",
            message=(
                "The scanner ran but could not process part of its input, so these results "
                f"do not cover the whole tree: {details}"
            ),
            remediation=(
                "Re-run the scanner directly on the affected paths to see the full error. "
                "Treat this run as partial coverage, not a clean result."
            ),
            rule=f"{check_id}/scanner-errors",
        )
    ]


class ScannerExecError(RuntimeError):
    """The scanner binary failed to launch or timed out (rc == -1 from exec_capture)."""


def exec_capture_or_raise(
    args: list[str],
    cwd: Path,
    timeout: int = 300,
    env_extra: dict[str, str] | None = None,
    allow_empty_on_error: bool = False,
    *, env_grants: Iterable[str] = (), env_grant_prefixes: Iterable[str] = (),
) -> tuple[int, str, str]:
    """`exec_capture`, but a scanner that did not produce a report raises instead of
    returning a result the caller will read as "ran, clean".

    Two failure shapes raise:

    - **rc == -1** — the binary never launched, or timed out.
    - **rc != 0 with no output** — the binary launched and failed: bad config, OOM kill,
      permission error, unreadable target. This is the commoner case in practice, and
      covering only rc == -1 left it reporting clean for 9 of 10 runners (#432 review,
      verified with real subprocesses for bandit, trivy, eslint and gitleaks). A scanner's
      own non-zero exit meaning "I found something" always comes WITH a report on stdout, so
      keying on empty output separates the two without a per-scanner exit-code table.

    `allow_empty_on_error=True` opts a call out of the second rule, for a scanner with a
    documented "non-zero and silent is normal" path.
    """
    rc, out, err = exec_capture(args, cwd, timeout=timeout, env_extra=env_extra,
                                env_grants=env_grants, env_grant_prefixes=env_grant_prefixes)
    if rc == -1:
        raise ScannerExecError(err or "scanner failed to launch")
    if rc != 0 and not out.strip() and not allow_empty_on_error:
        raise ScannerExecError(
            err.strip() or f"scanner exited {rc} without producing a report"
        )
    return rc, out, err


class Runner:
    """An external-scanner wrapper. Subclasses set id/binary and implement
    `applies`, `invoke` (returns raw scanner output), and `parse`."""

    id: str = ""
    binary: str = ""
    install_hint: str = ""
    # Reporting metadata the check declares about itself, read through `registry.check_meta()`.
    # Central id-keyed maps in `findings.py`/`registry.py` used to answer these at a distance from
    # the check that knows the answer; #617 proved the declaration belongs here (BB4).
    # Deliberately DUPLICATED from `Guard` rather than hoisted into a shared base: `Guard` and
    # `Runner` share no ancestor today, and a new inheritance edge into two hot base classes is a
    # steep price for four lines. `checkmeta.CheckMeta` is the structural protocol that lets
    # callers treat a guard and a runner uniformly without one.
    area: str = UNDECLARED_AREA          # a value from `checkmeta.AREA_ORDER`; required
    tier: Tier = "stack"                 # "baseline" = universal hygiene, independent of stack
    surfacing: bool = False              # flags an architecture for review, does not prove a bug
    surfacing_rule_prefixes: tuple[str, ...] = ()   # per-RULE surfacing, when the whole check is not
    schema_state: bool = False           # reads `.sql` as schema state, so a dump can supersede it
    attack_stage: str = UNCLASSIFIED_STAGE   # a value from `checkmeta.ATTACK_STAGE_ORDER`; ordering only
    # Network-egress tier this runner needs to run (the G5 policy, RFC #135). 0 = no egress
    # (local scanners: bandit/semgrep/eslint/gitleaks/hadolint) — never tier-gated. ≥1 = phones
    # out, so the audit loop skips it (disclosed) when the active --network tier is lower.
    # `egress_dest`/`egress_sends` feed the disclosure (the `agentsec network` manifest/report).
    tier_required: int = 0
    egress_dest: str = ""
    egress_sends: str = ""
    # `deterministic` runners produce reproducible output from the repo bytes + pinned
    # rules (guards, bandit, semgrep, gitleaks, hadolint, eslint). `deterministic = False`
    # marks **live-advisory** scanners that query an external DB whose contents drift over
    # time (node-audit→registry, pip-audit→OSV, trivy→CVE DB, react-doctor→Socket): great
    # for depth, but their findings can't be baselined and make a CI gate non-reproducible.
    # `audit(deterministic=True)` (and any `--write-baseline` run) excludes the False ones.
    deterministic: bool = True
    # True for a runner that EXECUTES code the scanned repo supplies (its own eslint and JS config,
    # react-doctor's repo config and plugins). A scanned repo is data, often written by someone
    # less trusted than the operator, so the audit loop skips such a runner, disclosed, unless the
    # operator opts in (`--allow-repo-code` / `AGENTSEC_ALLOW_REPO_CODE`), never the repo (#1212).
    # Every runner declares this on its own class (`test_every_runner_declares_executes_repo_code`).
    # The default is the closed one: a runner that forgets is gated like eslint, not run ungated (#1231).
    executes_repo_code: bool = True

    # Per-item failures recorded by a multi-target `invoke()` (several requirements files,
    # several Dockerfiles, `npm audit signatures` alongside the CVE scan). Reset by `run()`
    # before each invoke; drained after it. A partial failure USED to be discarded unless
    # every item failed, so one timed-out requirements file next to one that returned a CVE
    # produced `available=True, findings=1, error=None` — half the dependency surface
    # unscanned and indistinguishable from a full scan (#432 review).
    _partial_failures: list[str] = []

    def note_partial_failure(self, detail: str) -> None:
        """Record that part of a multi-target scan failed while the rest succeeded."""
        self._partial_failures.append(detail)

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        raise NotImplementedError

    def binary_name(self, profile: StackProfile) -> str:  # noqa: ARG002
        """The binary to look up — overridable for tools chosen per stack (npm/pnpm)."""
        return self.binary

    def invoke(self, root: Path, profile: StackProfile) -> str:  # noqa: ARG002
        """Run the scanner and return its raw (JSON) output."""
        raise NotImplementedError

    def parse(self, raw: str) -> list[Finding]:  # noqa: ARG002
        """Parse raw scanner output into Findings. Must never raise on shape."""
        raise NotImplementedError

    def coverage_note(self, profile: StackProfile) -> str | None:  # noqa: ARG002
        """Disclose that this runner is about to run with a **reduced** rule/check set.

        Honest-coverage contract (issue #434): a runner that still runs, but with fewer
        rules than its full configuration, is otherwise indistinguishable in the report
        from a full-coverage run — it is not `unavailable`, not `offline_skipped`, not
        `errored`, and appears plainly under *Checks run*. Any runner whose rule set
        varies with the active configuration (today: semgrep, whose OSS registry packs
        are tier-1) MUST return a one-line reason here so `audit()` can record it in
        `AuditResult.tools_reduced` and every emitter (markdown footer + SARIF
        `toolExecutionNotifications`) can disclose it.

        Return `None` (the default) when the runner is at full strength."""
        return None

    def run(self, root: Path, profile: StackProfile) -> RunnerResult:
        if which(self.binary_name(profile)) is None:
            return RunnerResult(self.id, available=False)
        self._partial_failures = []
        try:
            raw = self.invoke(root, profile)
        except Exception as e:  # noqa: BLE001 - a scanner crash must not abort the audit
            return RunnerResult(self.id, available=True, error=f"{type(e).__name__}: {e}")
        partial = list(self._partial_failures)
        try:
            findings = self.parse(raw)
        except Exception as e:  # noqa: BLE001 - a parse error becomes one info finding, not a crash
            return RunnerResult(
                self.id,
                available=True,
                findings=[
                    Finding(
                        check_id=self.id,
                        severity="info",
                        title=f"{self.id}: could not parse scanner output",
                        message=f"{type(e).__name__}: {e}",
                    )
                ],
                error=str(e),
            )
        if not partial:
            return RunnerResult(self.id, available=True, findings=findings)
        # A partial scan is NOT a clean scan. Both channels are set: an `info` finding so the
        # gap is visible in every output format (markdown AND SARIF), and `error` so the
        # runner lands in the report's `tools_errored` list rather than under "Checks run".
        detail = "; ".join(partial)
        findings.append(
            Finding(
                check_id=self.id,
                severity="info",
                title=f"{self.id}: scan was incomplete — some targets could not be scanned",
                message=(
                    f"{len(partial)} target(s) failed while others succeeded, so these results "
                    f"cover only part of the surface: {detail}"
                ),
                remediation=(
                    "Re-run the scanner on the failing target(s) directly to see its error. "
                    "Treat this run as partial coverage, not a clean result."
                ),
                rule=f"{self.id}/partial-scan",
            )
        )
        return RunnerResult(self.id, available=True, findings=findings, error=f"partial scan: {detail}")
