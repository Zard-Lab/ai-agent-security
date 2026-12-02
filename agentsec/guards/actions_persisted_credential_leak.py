"""Guard: GitHub Actions `actions/checkout` persists a repo-write credential on disk, which an
`actions/upload-artifact` step can then ship off the runner (actions-persisted-credential-leak).

Mined from zizmor's (zizmorcore/zizmor) `artipacked` audit, cross-checked against agentsec's own
guard source before building: no existing guard scans `.github/workflows/` for
`persist-credentials` at all — `actions-sha-pin.py`/`actions-script-injection.py` cover different
workflow-YAML surfaces (pin freshness, cache-trust-boundary/run-interpolation), and this exact gap
was already named, independently, in a 2026-09-19 doc review (filed upstream as a real open issue)
without ever becoming a guard.

**The threat (CWE-522).** `actions/checkout` defaults to `persist-credentials: true`. With that
default, the job's `GITHUB_TOKEN` (or a configured PAT) is written to disk — `.git/config` on
checkout < v6, `$RUNNER_TEMP` on v6+ — for the rest of the job's steps. Any step that can read the
filesystem and ship data off the runner can exfiltrate it: most directly, an
`actions/upload-artifact` step whose `path:` covers the checkout (the whole value is `.`, `./`,
`..`, `../` or `${{ github.workspace }}`) ships the credential as a downloadable artifact. On a
public repo, build artifacts from a fork-triggered `pull_request` run are downloadable by anyone
who can open a PR; even on a private repo, any collaborator with read access to the Actions tab
gets the token. A workflow-write-scoped `GITHUB_TOKEN` extracted this way can push commits, open
PRs, or (if the workflow has broader permissions) do considerably more.

Fires on:

  * **`unscoped-persisted-credential`** (MEDIUM) — an `actions/checkout` step with no explicit
    `persist-credentials: false`. A hygiene finding on its own: the credential persists even if
    nothing in this job currently uploads it, and a later edit to the workflow (a new step, a
    debug `actions/upload-artifact` someone adds temporarily) inherits the exposure silently.
  * **`persisted-credential-artifact-leak`** (HIGH) — the same, PLUS a LATER step in the same job
    is `actions/upload-artifact` with a `path:` that covers the checkout. The credential is not
    just persisted but actively shipped off the runner as a downloadable artifact.

Only `persist-credentials: false` silences the MEDIUM rule — this guard does not try to reason
about checkout version (v6+ writes the credential to `$RUNNER_TEMP` instead of `.git/config`,
which narrows but does not close the artifact-upload path, since `$RUNNER_TEMP` is itself
sometimes swept into "upload everything" artifact steps) or about whether the uploaded path
"probably" excludes the credential file — the real zizmor audit does both, at the cost of a live
GitHub API call to resolve a checkout ref to a release tag; agentsec's guards are offline-static,
so this one stays on the conservative (fail-safe, slightly more findings) side of that trade.

One more deliberate trade: `actions/upload-artifact` v4.4+ defaults `include-hidden-files` to
false, so a `path: .` upload on a recent version does not actually ship the hidden `.git/config`.
This guard does not model the action version or that input, so it still reports HIGH for `path: .`
(an older pinned version, or `include-hidden-files: true`, makes it real, and the next edit can
flip it silently). Treat HIGH on a v4.4+ upload without that input as a hardening finding.

Reading rules: comments are ignored (a `# persist-credentials: false` note never silences),
quoted `uses:`/`persist-credentials: 'false'` values are understood, a `path:` block scalar is
scanned line by line, job and step indentation of any width is accepted, and the path counts as
dangerous only when the whole value is `.`/`./`/`..`/`../` or `${{ github.workspace }}` (so
`${{ github.workspace }}/dist` and a `name:` that merely mentions the workspace stay silent).

**Suppress:** add `# security: allow-actions-persisted-credential-leak` anywhere in the file to
silence both rules for that file (e.g. a documented, reviewed internal-only repo where the
persisted credential and any artifact uploads are already known and accepted).
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_present, read, rel, strip_hash_comments

_PRAGMA = "security: allow-actions-persisted-credential-leak"

_STANDARDS = ["OWASP:A02", "CWE-522"]

_KEY_LINE = re.compile(r"^([ ]*)(-[ ]+)?([\w-]+):[ \t]*(.*)$")
_BLOCK_SCALAR = re.compile(r"^[|>][+-]?[0-9]?$")
_WORKSPACE_EXPR = re.compile(r"^\$\{\{[ \t]*github\.workspace[ \t]*\}\}/?$")
# The uploaded path covers the checkout: the literal workspace root/parent, or the bare
# `github.workspace` expression (where actions/checkout always writes). A narrowed path such as
# `${{ github.workspace }}/dist` does not. Mirrors zizmor's `dangerous_artifact_patterns`.
_DANGEROUS_LITERALS = frozenset({".", "./", "..", "../"})


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1].strip()
    return value


def _dangerous_path(value: str) -> bool:
    v = _unquote(value)
    return v in _DANGEROUS_LITERALS or _WORKSPACE_EXPR.match(v) is not None


class _Step:
    """One `- ` step of a job: its first line number, `uses:` value, whether
    `persist-credentials` is explicitly false, and whether its `path:` covers the checkout."""

    __slots__ = ("dangerous_path", "line", "persist_false", "uses")

    def __init__(self, line: int) -> None:
        self.line = line
        self.uses = ""
        self.persist_false = False
        self.dangerous_path = False


def _parse_workflow(text: str) -> list[tuple[str, int, list[_Step]]]:
    """(job_name, job_line, steps) for every job under `jobs:`, any indent width. Comments are
    stripped first, so a `# persist-credentials: false` tail neither silences nor invents a
    finding; keys are matched per line, so the `github.workspace` text in an unrelated field
    (`name:`) is never mistaken for a path."""
    lines = strip_hash_comments(text).splitlines()
    out: list[tuple[str, int, list[_Step]]] = []
    jobs_indent = -1
    job_indent = -1
    steps_indent = -1  # indent of the `steps:` key of the current job
    dash_indent = -1  # indent of the step dashes of the current job
    job: tuple[str, int, list[_Step]] | None = None
    step: _Step | None = None
    block_parent = -1  # indent of the `path:` key whose block scalar is being read
    for n, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        ind = len(raw) - len(raw.lstrip(" "))
        if block_parent >= 0:
            if ind > block_parent:
                if step is not None and _dangerous_path(raw):
                    step.dangerous_path = True
                continue
            block_parent = -1
        m = _KEY_LINE.match(raw)
        if m is None:
            if raw.lstrip().startswith("- ") and job is not None and steps_indent >= 0 and ind >= steps_indent:
                if dash_indent < 0:
                    dash_indent = ind
                if ind == dash_indent:
                    step = _Step(n)
                    job[2].append(step)
            continue
        key_indent = len(m.group(1))
        dash = m.group(2) is not None
        key, value = m.group(3), m.group(4)
        eff_indent = key_indent + (len(m.group(2)) if dash else 0)
        if jobs_indent < 0:
            if key == "jobs" and key_indent == 0 and not dash:
                jobs_indent = 0
            continue
        if key_indent <= jobs_indent and not dash:  # left the `jobs:` mapping
            jobs_indent = -1
            job = None
            step = None
            continue
        if job_indent < 0 and key_indent > jobs_indent and not dash:
            job_indent = key_indent
        if key_indent == job_indent and not dash:
            job = (key, n, [])
            out.append(job)
            steps_indent = -1
            dash_indent = -1
            step = None
            continue
        if job is None:
            continue
        if not dash and key != "steps" and 0 <= steps_indent >= key_indent:
            steps_indent = -1  # a sibling key of `steps:` closes the step list
            step = None
        if key == "steps" and not dash and key_indent > job_indent:
            steps_indent = key_indent
            dash_indent = -1
            step = None
            continue
        if dash and steps_indent >= 0 and key_indent >= steps_indent:
            if dash_indent < 0:
                dash_indent = key_indent
            if key_indent == dash_indent:
                step = _Step(n)
                job[2].append(step)
        if step is None:
            continue
        if key == "uses":
            step.uses = _unquote(value)
        elif key == "persist-credentials" and _unquote(value).lower() == "false":
            step.persist_false = True
        elif key == "path" and eff_indent > dash_indent:
            if _BLOCK_SCALAR.match(value):
                block_parent = eff_indent
            elif _dangerous_path(value):
                step.dangerous_path = True
    return out


class ActionsPersistedCredentialLeakGuard(Guard):
    id = "actions-persisted-credential-leak"
    title = "GitHub Actions checkout persists a credential that an artifact upload can leak"
    area = "Build pipeline"

    # Canary plant: own file, two jobs — the two rules are mutually exclusive per checkout step
    # (a leaking upload after it means HIGH, not MEDIUM-and-HIGH), so one job alone can only
    # prove one rule; `hygiene-only` proves the MEDIUM rule, `leak` proves the HIGH rule. Every
    # `uses:` is pinned to a (fake but 40-hex) commit SHA -- this guard's own regexes match the
    # `actions/checkout@`/`actions/upload-artifact@` prefix regardless of ref, but an unpinned
    # `@v4` here would ALSO trip actions-sha-pin's bundled-per-file finding, and since that guard
    # bundles every unpinned ref in one file into ONE finding anchored at the FIRST line, a
    # pragma test placing one comment at that single anchor cannot suppress the other two
    # unrelated violations in this file -- a real cross-guard interaction this canary must not
    # manufacture (test_pragma_anchoring.py::test_a_pragma_comment_at_the_finding_anchor_still_suppresses[actions-sha-pin]).
    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-persisted-credential-leak.yml": (
                "on:\n  pull_request:\n"
                "jobs:\n"
                "  hygiene-only:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n"
                "      - run: echo canary\n"
                "  leak:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/checkout@eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n"
                "      - uses: actions/upload-artifact@ffffffffffffffffffffffffffffffffffffffff\n"
                "        with:\n"
                "          name: workspace\n"
                "          path: .\n"
            ),
        },
        expects=frozenset({
            "actions-persisted-credential-leak/unscoped-persisted-credential",
            "actions-persisted-credential-leak/persisted-credential-artifact-leak",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True  # workflow files can exist in any stack (mirrors actions-sha-pin)

    def _workflow_files(self, root: Path) -> list[Path]:
        wf = root / ".github" / "workflows"
        if not wf.is_dir():
            return []
        # GitHub only executes workflow files placed DIRECTLY in `.github/workflows/` — not any
        # subdirectory (mirrors actions_script_injection.py's own scoping, same reasoning).
        return sorted(p for p in wf.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in self._workflow_files(root):
            text = read(f)
            if not text.strip() or pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            rel_path = rel(root, f)
            for job_name, _job_line, steps in _parse_workflow(text):
                # leak_after[i]: some step AFTER step i uploads a path covering the checkout. One
                # reverse pass, so a job costs O(steps); scanning `steps[i + 1:]` from every
                # checkout was quadratic (PR #1185 review, round 3).
                leak_after = [False] * len(steps)
                seen = False
                for k in range(len(steps) - 1, -1, -1):
                    leak_after[k] = seen
                    u = steps[k]
                    seen = seen or (u.uses.startswith("actions/upload-artifact@") and u.dangerous_path)
                for i, st in enumerate(steps):
                    if not st.uses.startswith("actions/checkout@") or st.persist_false:
                        continue
                    if leak_after[i]:
                        out.append(self._leak_finding(rel_path, st.line, job_name))
                    else:
                        out.append(self._hygiene_finding(rel_path, st.line, job_name))
        return out

    def _hygiene_finding(self, rel_path: str, line_no: int, job_name: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{rel_path}:{line_no}",
            message=(
                f"Job `{job_name}`'s `actions/checkout` step has no `persist-credentials: "
                "false`, so the job's GITHUB_TOKEN (or configured PAT) is written to disk for "
                "the rest of the job's steps. A later edit to this workflow (a new debug or "
                "diagnostic step) inherits this exposure silently."
            ),
            remediation=(
                "Add `persist-credentials: false` to the checkout step's `with:` block unless a "
                "later step genuinely needs to `git push`/`git` with the job's own token. "
                "Suppress an audited case with "
                "`# security: allow-actions-persisted-credential-leak`."
            ),
            rule="actions-persisted-credential-leak/unscoped-persisted-credential",
            standards=list(_STANDARDS),
        )

    def _leak_finding(self, rel_path: str, line_no: int, job_name: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{rel_path}:{line_no}",
            message=(
                f"Job `{job_name}`'s `actions/checkout` step persists the job's GITHUB_TOKEN "
                "(no `persist-credentials: false`), and a later `actions/upload-artifact` step "
                "in the same job uploads a path that covers the checkout. The persisted "
                "credential ships as a downloadable build artifact — on a public repo, "
                "downloadable by anyone who can trigger the workflow (e.g. by opening a PR)."
            ),
            remediation=(
                "Add `persist-credentials: false` to the checkout step, or narrow the "
                "`upload-artifact` path to exclude the checkout root (never `.`/`./` or the bare "
                "`${{ github.workspace }}`). Suppress an audited case with "
                "`# security: allow-actions-persisted-credential-leak`."
            ),
            rule="actions-persisted-credential-leak/persisted-credential-artifact-leak",
            standards=list(_STANDARDS),
        )
