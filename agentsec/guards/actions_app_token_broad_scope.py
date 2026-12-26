"""Guard: `actions/create-github-app-token` mints a broader token than the job needs (#1195 RT008,
credit ITMC Ltd).

    on: issue_comment
    jobs:
      agent:
        steps:
          - uses: actions/create-github-app-token@v2
            id: app
            with:
              client-id: ${{ vars.APP_CLIENT_ID }}
              private-key: ${{ secrets.APP_PRIVATE_KEY }}
              owner: ${{ github.repository_owner }}    # every repo the app is installed on (rule A)
                                                       # no permission-* input: every permission (rule B)
          - uses: anthropics/claude-code-action@v1
            with:
              github_token: ${{ steps.app.outputs.token }}

A GitHub App installation token is a credential the rest of the job holds. Per the action's README
(read 2026-12-21, v3.5.0):
  * `owner:` set with no `repositories:` scopes the token to ALL repositories in that owner's
    installation; with neither, it is scoped to the current repository only;
  * with no `permission-<name>` input the token inherits ALL of the installation's permissions.
A job that feeds untrusted text to a coding agent, or runs on a trigger an outsider controls, can be
steered into using whatever the token can reach. One prompt injection then writes to every
repository the app is installed on, not just this one.

Rules:
  * `owner-without-repositories`: a token step with a non-empty `owner:` and no non-empty
    `repositories:`, anchored on the `owner:` line. HIGH when the job is exposed (it runs a headless
    coding agent, or the workflow is on an untrusted trigger, both as below); MEDIUM elsewhere, where
    it is still one compromised step away from every repository but nothing untrusted drives the job
    (a release workflow on `push`). `enterprise:` (mutually exclusive with `owner:`) is not read.
  * `no-permission-scope` (MEDIUM): a token step with no `permission-*` input, in a job that runs a
    headless coding agent (`HEADLESS_AGENT_RES` on a step's `uses:` or `run:`) or in a workflow whose
    `on:` reaches an untrusted trigger: `pull_request_target` or `issue_comment` (the set
    `actions-default-permissions-risky-event` uses, imported from it) plus `workflow_run`, which runs
    with the base repository's secrets after a fork's workflow and is RT008's one addition. Elsewhere
    an unscoped token is hygiene, not reported. Anchored on the step's `uses:` line.
A step can carry both rules: they are different defects with different fixes.

`tibdex/github-app-token` (deprecated, its repository archived; still common) mints the same
installation token from different inputs (its action.yml at v1 and v2, read 2026-12-25): no `owner`,
no `permission-<name>`; instead `repositories` (v2 only, a JSON array; absent, the token covers
EVERY repository the installation can access) and `permissions` (a JSON object; absent, every
permission). v1 has no `repositories` input at all (`repository`/`installation_id` only pick the
installation), so a v1 token is never repository-scoped. The same two rules apply, anchored on the
step's `uses:` line: `owner-without-repositories` when no non-empty `repositories:` scopes it (or
the ref is `v1`, `v1.x`), at the same HIGH/MEDIUM tiers, since the token reaches the whole
installation exactly as an `owner:` token does; `no-permission-scope` when an exposed job's step has
no non-empty `permissions:`. Each action's inputs are read only on its own steps: `owner:` and
`permission-*` scope nothing on a tibdex step, and `permissions:` nothing on an `actions/` one.

Reading rules: comments are stripped first; job, step and `with:` indentation of any width, a step
opened by `- key:` or a bare `-`; `on:` quoted or not; `with:` as a block mapping or a one-line flow
mapping; block-scalar values (`repositories: |`, `run: |`)
count as non-empty when a deeper line has text; quoted values are unquoted. A `${{ ... }}` value is
taken as set (it may be empty at run time). Only files directly in `.github/workflows/` are read, as
GitHub runs no others. Not read: composite actions and reusable workflows (`uses: ./...`), the token
used in a later job, `skip-token-revoke: true` (the token then outlives the job).

Suppress a reviewed file with `# security: allow-actions-app-token-broad-scope` anywhere in it.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .actions_default_permissions_risky_event import _RISKY_TRIGGER
from .base import (
    HEADLESS_AGENT_RES,
    CanaryPlant,
    Guard,
    pragma_present,
    read,
    rel,
    strip_hash_comments,
)

_ID = "actions-app-token-broad-scope"
_PRAGMA = f"security: allow-{_ID}"
_STANDARDS = ["OWASP-LLM:LLM06", "CWE-522"]
_RULE_OWNER = f"{_ID}/owner-without-repositories"
_RULE_PERMS = f"{_ID}/no-permission-scope"

_ACTION = re.compile(r"^actions/create-github-app-token(?:@|$)", re.IGNORECASE)
_TIBDEX = re.compile(r"^tibdex/github-app-token(?:@(?P<ref>\S*)|$)", re.IGNORECASE)
_TIBDEX_V1 = re.compile(r"^v1(?:\.|$)", re.IGNORECASE)  # no `repositories` input before v2
_TIBDEX_FIX = (
    "`tibdex/github-app-token` is deprecated (its repository is archived): move to "
    "`actions/create-github-app-token`, which scopes the token to the current repository by "
    "default; to reach others set `owner:` with `repositories:` listing only those the job needs, "
    "and add the `permission-<name>` inputs the job needs (for example `permission-contents: read`)."
)
_KEY_LINE = re.compile(r"^([ ]*)(-[ ]+)?([\w-]+):[ \t]*(.*)$")
_BLOCK_SCALAR = re.compile(r"^[|>][+-]?[0-9]?[+-]?$")
_WORKFLOW_RUN = re.compile(r"\bworkflow_run\b")
# The sibling's `^on:` plus the quoted key YAML dumpers emit to dodge YAML 1.1's `on` = true.
_ON_SECTION = re.compile(r"""(?ms)^(?:on|"on"|'on'):.*?(?=^\S|\Z)""")
_FLOW_PAIR = re.compile(r"^\s*['\"]?([\w-]+)['\"]?\s*:\s*(.*?)\s*$")


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1].strip()
    return v


def _flow_pairs(value: str) -> dict[str, str]:
    """The `key: value` pairs of a one-line flow mapping (`{owner: x, repositories: "a,b"}`)."""
    inner = value.strip()[1:]
    if inner.endswith("}"):
        inner = inner[:-1]
    parts: list[str] = []
    cur: list[str] = []
    quote = ""
    depth = 0
    for ch in inner:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur))
    out: dict[str, str] = {}
    for part in parts:
        if m := _FLOW_PAIR.match(part):
            out.setdefault(m.group(1).lower(), m.group(2))
    return out


class _Step:
    """One `- ` step: `uses:` and its line (the dash line until one is read), `with:` inputs
    (lower-cased key -> (line, value)), and its `run:` text."""

    __slots__ = ("inputs", "run", "uses", "uses_line")

    def __init__(self, line: int) -> None:
        self.uses = ""
        self.uses_line = line
        self.inputs: dict[str, tuple[int, str]] = {}
        self.run = ""


def _parse_jobs(text: str) -> list[tuple[str, list[_Step]]]:
    """(job_name, steps) for every job under `jobs:`. Mirrors the job/step walk of
    `actions_persisted_credential_leak._parse_workflow`, adding `with:` inputs and `run:` bodies.
    A job key after `steps:` (`timeout-minutes`, `env`, `services`) stays attached to the last
    step: no job-level key is a `uses:`, a step `with:` or a `run:`, so it cannot change a rule."""
    lines = strip_hash_comments(text).splitlines()
    out: list[tuple[str, list[_Step]]] = []
    jobs_indent = job_indent = steps_indent = dash_indent = with_indent = -1
    job: tuple[str, list[_Step]] | None = None
    step: _Step | None = None
    block_parent = -1  # indent of the key whose block scalar is being read
    block_key = ""  # "run" or an input key
    for n, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        ind = len(raw) - len(raw.lstrip(" "))
        if block_parent >= 0:
            if ind > block_parent:
                if step is not None:
                    if block_key == "run":
                        step.run += raw.strip() + "\n"
                    else:
                        line, value = step.inputs[block_key]
                        step.inputs[block_key] = (line, (value + " " + raw.strip()).strip())
                continue
            block_parent = -1
        m = _KEY_LINE.match(raw)
        if m is None:
            # `- <scalar>` or a bare `-` with the step's keys on the lines below it.
            bare = raw.strip() == "-" or raw.lstrip().startswith("- ")
            if bare and job is not None and steps_indent >= 0 and ind >= steps_indent:
                if dash_indent < 0:
                    dash_indent = ind
                if ind == dash_indent:
                    step = _Step(n)
                    job[1].append(step)
                    with_indent = -1  # a new step ends the last one's `with:`, at any key indent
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
            job = step = None
            continue
        if job_indent < 0 and key_indent > jobs_indent and not dash:
            job_indent = key_indent
        if key_indent == job_indent and not dash:
            job = (key, [])
            out.append(job)
            steps_indent = dash_indent = with_indent = -1
            step = None
            continue
        if job is None:
            continue
        if key == "steps" and not dash and key_indent > job_indent:
            steps_indent = key_indent
            dash_indent = with_indent = -1
            step = None
            continue
        if dash and steps_indent >= 0 and key_indent >= steps_indent:
            if dash_indent < 0:
                dash_indent = key_indent
            if key_indent == dash_indent:
                step = _Step(n)
                job[1].append(step)
                with_indent = -1  # `-   key:` can sit deeper than the last step's `with:`
        if step is None:
            continue
        if with_indent >= 0 and eff_indent <= with_indent:
            with_indent = -1  # a sibling of `with:` closes the inputs
        if with_indent >= 0:
            if eff_indent > with_indent:
                step.inputs.setdefault(key.lower(), (n, "" if _BLOCK_SCALAR.match(value) else _unquote(value)))
                if _BLOCK_SCALAR.match(value):
                    block_parent, block_key = eff_indent, key.lower()
            continue
        if key == "uses":
            step.uses, step.uses_line = _unquote(value), n
        elif key == "run":
            if _BLOCK_SCALAR.match(value):
                block_parent, block_key = eff_indent, "run"
            else:
                step.run += value + "\n"
        elif key == "with":
            if value.strip().startswith("{"):
                for k, v in _flow_pairs(value).items():
                    step.inputs.setdefault(k, (n, _unquote(v)))
            else:
                with_indent = eff_indent
    return out


def _untrusted_trigger(text: str) -> str | None:
    """The untrusted trigger the workflow's `on:` reaches, or `None`: the sibling guard's set
    (`_RISKY_TRIGGER`, imported so the two cannot drift) plus `workflow_run`."""
    m = _ON_SECTION.search(text)
    section = m.group(0) if m else ""
    if hit := _RISKY_TRIGGER.search(section) or _WORKFLOW_RUN.search(section):
        return hit.group(0)
    return None


def _agent_step(steps: list[_Step]) -> str | None:
    """The first headless coding-agent step in a job (its `uses:` or the matching `run:` text)."""
    for st in steps:
        for text in (st.uses, st.run):
            for rx in HEADLESS_AGENT_RES:
                if text and (hit := rx.search(text)):
                    return hit.group(0).strip()
    return None


class ActionsAppTokenBroadScopeGuard(Guard):
    id = _ID
    title = "A GitHub App token is minted broader than the job needs"
    area = "Build pipeline"

    # Canary plant: two jobs, one per rule. `workflow_run` (not `pull_request_target`) with an
    # explicit `permissions:` keeps actions-default-permissions-risky-event out of this file, and
    # every `uses:` is pinned to a fake 40-hex SHA so actions-sha-pin stays silent too.
    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-app-token-broad-scope.yml": (
                "on:\n  workflow_run:\n    workflows: [ci]\n    types: [completed]\n"
                "permissions:\n  contents: read\n"
                "jobs:\n"
                "  sync:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/create-github-app-token@abababababababababababababababababababab\n"
                "        with:\n"
                "          client-id: ${{ vars.APP_CLIENT_ID }}\n"
                "          private-key: ${{ secrets.APP_PRIVATE_KEY }}\n"
                "          owner: canary-org\n"
                "          permission-contents: read\n"
                "  label:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - uses: actions/create-github-app-token@abababababababababababababababababababab\n"
                "        with:\n"
                "          client-id: ${{ vars.APP_CLIENT_ID }}\n"
                "          private-key: ${{ secrets.APP_PRIVATE_KEY }}\n"
            ),
        },
        expects=frozenset({_RULE_OWNER, _RULE_PERMS}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True  # workflow files can exist in any stack (mirrors actions-sha-pin)

    def _workflow_files(self, root: Path) -> list[Path]:
        wf = root / ".github" / "workflows"
        if not wf.is_dir():
            return []
        # GitHub only runs workflow files placed directly in `.github/workflows/`.
        return sorted(p for p in wf.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in self._workflow_files(root):
            text = read(f)
            if not text.strip() or pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            location = rel(root, f)
            trigger = _untrusted_trigger(strip_hash_comments(text))
            for job_name, steps in _parse_jobs(text):
                agent = _agent_step(steps)
                why = (
                    f"the job runs a headless coding agent (`{agent}`)"
                    if agent
                    else f"the workflow runs on `{trigger}`, which an outsider can trigger"
                    if trigger
                    else None
                )
                for st in steps:
                    if tib := _TIBDEX.match(st.uses):
                        out.extend(self._tibdex_findings(location, st, tib.group("ref") or "", job_name, why))
                        continue
                    if not _ACTION.match(st.uses):
                        continue
                    owner = st.inputs.get("owner")
                    repos = st.inputs.get("repositories")
                    if owner is not None and owner[1] and not (repos is not None and repos[1]):
                        out.append(self._owner_finding(location, owner, job_name, why))
                    if why is not None and not any(k.startswith("permission-") for k in st.inputs):
                        out.append(self._perms_finding(location, st.uses_line, job_name, why))
        return out

    def _tibdex_findings(self, location: str, st: _Step, ref: str, job: str, why: str | None) -> list[Finding]:
        """Both rules on a `tibdex/github-app-token` step, read with tibdex's own input names."""
        out: list[Finding] = []
        where = f"{location}:{st.uses_line}"
        repos = st.inputs.get("repositories")
        if _TIBDEX_V1.match(ref):
            reach = f"`tibdex/github-app-token@{ref}` has no `repositories` input"
        elif not (repos is not None and repos[1]):
            reach = "`tibdex/github-app-token` sets no `repositories:`"
        else:
            reach = ""
        if reach:
            exposure = (
                f" And {why}, so untrusted input can steer it." if why else
                " Nothing untrusted drives this job, so this is the blast radius of one compromised step."
            )
            out.append(self._finding(
                "high" if why else "medium", _RULE_OWNER, where,
                f"Job '{job}' mints a GitHub App token where {reach}, so the token reaches every "
                f"repository the app installation can access, not just this one.{exposure}",
                f"{_TIBDEX_FIX} Until then, on v2, list the repositories in `repositories:` (a JSON array).",
            ))
        perms = st.inputs.get("permissions")
        if why is not None and not (perms is not None and perms[1]):
            out.append(self._finding(
                "medium", _RULE_PERMS, where,
                f"Job '{job}' mints a GitHub App token with `tibdex/github-app-token` and no "
                f"`permissions:` input, so it inherits every permission the app installation has, and "
                f"{why}. Untrusted input in that job can drive the token to whatever the installation "
                "allows (contents, workflows, administration).",
                f"{_TIBDEX_FIX} Until then, pass the permissions the job needs in `permissions:` (a JSON "
                "object, for example `{\"contents\": \"read\"}`).",
            ))
        return out

    def _owner_finding(self, location: str, owner: tuple[int, str], job: str, why: str | None) -> Finding:
        line, value = owner
        exposure = (
            f" And {why}, so untrusted input can steer it." if why else
            " Nothing untrusted drives this job, so this is the blast radius of one compromised step."
        )
        return self._finding(
            "high" if why else "medium", _RULE_OWNER, f"{location}:{line}",
            f"Job '{job}' mints a GitHub App token with `owner: {value}` and no `repositories:`, so the "
            "token reaches every repository that owner's installation can access, not just this one."
            f"{exposure}",
            "List the repositories the job needs in `repositories:` (`${{ github.event.repository.name }}` "
            "for this one), or drop `owner:` to scope the token to the current repository.",
        )

    def _perms_finding(self, location: str, line: int, job: str, why: str) -> Finding:
        return self._finding(
            "medium", _RULE_PERMS, f"{location}:{line}",
            f"Job '{job}' mints a GitHub App token with no `permission-*` input, so it inherits every "
            f"permission the app installation has, and {why}. Untrusted input in that job can drive "
            "the token to whatever the installation allows (contents, workflows, administration).",
            "Add the `permission-<name>` inputs the job needs, for example `permission-contents: read` "
            "and `permission-pull-requests: write`.",
        )

    def _finding(self, severity: Severity, rule: str, location: str, message: str, fix: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=location,
            message=message,
            remediation=f"{fix} Suppress a reviewed file with `# {_PRAGMA}`.",
            rule=rule,
            standards=list(_STANDARDS),
        )
