"""Guard: a self-hosted GitHub Actions runner is used in a job reachable from a
`pull_request`/`pull_request_target` trigger (actions-pr-self-hosted-runner).

Mined from poutine's (boostsecurityio/poutine) `pr_runs_on_self_hosted` rule.

**The threat (CWE-284).** A self-hosted runner used for a public-repo, fork-reachable
`pull_request` workflow lets anyone who can open a PR run arbitrary code on that runner's compute
— no vulnerability needed, just the organization's own Actions runner configuration allowing
self-hosted runners on public repos. From there, privilege escalation on the runner (most allow
`sudo`) or a runner that doesn't reset state between jobs can lead to exfiltration or lateral
movement into the rest of the org's infrastructure (the PyTorch and TensorFlow supply-chain
compromises both root-caused here).

Fires **MEDIUM** (rule `actions-pr-self-hosted-runner/self-hosted-on-pr-trigger`) when a job's
`runs-on:` includes the literal `self-hosted` label (string or array form) AND the workflow is
triggered by `pull_request` or `pull_request_target`. A dynamic `runs-on:` (e.g. a matrix
expression) that doesn't literally say `self-hosted` is not resolved and is not flagged —
fail-safe toward under-reporting rather than guessing at expression values, mirroring poutine's
own documented limitation (it currently looks for explicit self-hosted usage only, not the
organization-level runner configuration that is the deeper root cause). A `runs-on:` that only
appears in a `#` comment is ignored, and the block-list form (`runs-on:` then `- self-hosted`
on following lines) is matched like the scalar and flow forms.

**Suppress:** add `# security: allow-actions-pr-self-hosted-runner` anywhere in the file (e.g. a
private repo where self-hosted PR runners are a reviewed, accepted choice).
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_present, read, rel, strip_hash_comments

_PRAGMA = "security: allow-actions-pr-self-hosted-runner"
_STANDARDS = ["OWASP:A01", "CWE-284"]

_ON_SECTION = re.compile(r"(?ms)^on:.*?(?=^\S|\Z)")
_PULL_REQUEST_REACHABLE = re.compile(r"\bpull_request(?:_target)?\b")

_JOB_START = re.compile(r"^  ([\w-]+):\s*$", re.MULTILINE)
# Three accepted shapes, matched over comment-stripped text: a scalar (`runs-on: self-hosted`), a
# flow list (`runs-on: [self-hosted, linux]`) and a block list (`runs-on:` then `- self-hosted`
# on a following line, possibly after other labels). Each skipped list item has exactly ONE parse
# (`[ \t]*` cannot give back a space to `-`, and `[^\n]*` must run to the newline), so the lazy
# loop is linear in the number of items after ONE `runs-on:` start. The pattern is unanchored, so
# N repeated `runs-on:` starts each walk the dash list that follows: O(N^2) in that shape (#1230).
# An item written `[ \t]*-[ \t]*[^\n]*\n` (round-4 review H1) let the space after `-` go to
# either quantifier: 2^N splits on a hosted-only list of N labels.
# A line-bounded sub-pattern is NOT enough on its own; the per-line ambiguity multiplies.
_RUNS_ON_SELF_HOSTED = re.compile(
    r"runs-on:[ \t]*(?:\[[^\]]*\bself-hosted\b[^\]]*\]|['\"]?self-hosted\b"
    r"|\n(?:[ \t]*-[^\n]*\n)*?[ \t]*-[ \t]*['\"]?self-hosted\b)",
    re.IGNORECASE,
)


def _job_slices(text: str) -> list[tuple[str, str, int]]:
    """(job_name, job_text_slice, job_name_line) for every `jobs:` entry — the same job-slicing
    regex `actions_script_injection.py`/`ci_secret_env_unscoped.py` already use, duplicated
    locally since this module has no existing job-aware infrastructure of its own."""
    matches = list(_JOB_START.finditer(text))
    out: list[tuple[str, str, int]] = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        line = text[: m.start()].count("\n") + 1
        out.append((m.group(1), text[m.start():end], line))
    return out


def _pr_reachable(text: str) -> bool:
    m = _ON_SECTION.search(text)
    return bool(_PULL_REQUEST_REACHABLE.search(m.group(0) if m else ""))


class ActionsPrSelfHostedRunnerGuard(Guard):
    id = "actions-pr-self-hosted-runner"
    title = "Self-hosted runner used in a pull_request-triggered job"
    area = "Build pipeline"

    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-pr-self-hosted-runner.yml": (
                "on:\n  pull_request:\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: self-hosted\n"
                "    steps:\n"
                "      - run: echo canary\n"
            ),
        },
        expects=frozenset({"actions-pr-self-hosted-runner/self-hosted-on-pr-trigger"}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True  # workflow files can exist in any stack (mirrors actions-sha-pin)

    def _workflow_files(self, root: Path) -> list[Path]:
        wf = root / ".github" / "workflows"
        if not wf.is_dir():
            return []
        return sorted(p for p in wf.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        out: list[Finding] = []
        for f in self._workflow_files(root):
            text = read(f)
            if not text.strip() or pragma_present(_PRAGMA, text, dialect="yaml"):
                continue
            if not _pr_reachable(text):
                continue
            rel_path = rel(root, f)
            for job_name, job_slice, job_line in _job_slices(text):
                # Drop the lines that are empty once comments are stripped: a comment or blank line
                # between two `runs-on:` block-list labels must not end the list (round-4 review M2).
                # The finding anchors at `job_line`, so removing lines here shifts no location.
                stripped = (strip_hash_comments(ln) for ln in job_slice.splitlines())
                code = "\n".join(ln for ln in stripped if ln.strip())
                if _RUNS_ON_SELF_HOSTED.search(code):
                    out.append(self._finding(rel_path, job_line, job_name))
        return out

    def _finding(self, rel_path: str, job_line: int, job_name: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{rel_path}:{job_line}",
            message=(
                f"Job `{job_name}` uses a self-hosted runner and is reachable from a "
                "`pull_request`/`pull_request_target` trigger. Anyone who can open a PR can run "
                "arbitrary code on that runner's compute."
            ),
            remediation=(
                "Use a GitHub-hosted runner for any job reachable from a pull_request trigger "
                "on a public repo, or disable self-hosted runners for public repos at the "
                "organization level. If self-hosted PR runners are a reviewed, accepted choice "
                "(e.g. a private repo with hardened, state-reset-between-jobs runners), suppress "
                "with `# security: allow-actions-pr-self-hosted-runner`."
            ),
            rule="actions-pr-self-hosted-runner/self-hosted-on-pr-trigger",
            standards=list(_STANDARDS),
        )
