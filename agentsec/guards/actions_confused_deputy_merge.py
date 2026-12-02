"""Guard: an actor-only identity check gates a privileged merge/approve action on a
`pull_request_target`-triggered job — the "confused deputy" pattern (actions-confused-deputy-merge).

Mined from poutine's (boostsecurityio/poutine) `confused_deputy_auto_merge` rule.

**The threat (CWE-863).** `pull_request_target` runs with the BASE repo's context and secrets,
even for a PR opened from a fork — unlike `pull_request`, which runs sandboxed. A workflow that
gates a privileged action (auto-merging or auto-approving the PR) on `github.actor` alone — e.g.
`if: github.actor == 'dependabot[bot]'` — only proves WHO triggered the run, not that the PR's
own content actually came from that trusted actor. An attacker who can get a bot to trigger the
workflow on a malicious fork PR (a known "Pwn Request" / Dependabot-confusion technique) gets
their changes auto-merged, because the workflow never checked whether the PR is from a fork or
used a trusted metadata-verification action.

Fires **HIGH** (rule `actions-confused-deputy-merge/actor-only-merge-gate`) when a job triggered
by `pull_request_target` has a condition checking `github.actor` (or
`github.event.pull_request.user.login`) against a known bot name
(`dependabot[bot]`, `renovate[bot]`) with no fork check (`head.repo.fork`) and no trusted
verification action (`dependabot/fetch-metadata`, `actions-cool/check-user-permission`,
`fastify/github-action-merge-dependabot`) anywhere in the job, AND the job runs a privileged merge
command (`gh pr merge`, `gh pr review --approve`).

Known limitation: the bot check is matched anywhere in the (comment-stripped) job text, not only
on an `if:` line, and a fork check or trusted action anywhere in the job silences the finding
(under-reports rather than guessing at expression logic). Other bot names are not matched.

**Suppress:** add `# security: allow-actions-confused-deputy-merge` anywhere in the file.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_present, read, rel, strip_hash_comments

_PRAGMA = "security: allow-actions-confused-deputy-merge"
_STANDARDS = ["OWASP:A01", "CWE-863"]

_ON_SECTION = re.compile(r"(?ms)^on:.*?(?=^\S|\Z)")
_PULL_REQUEST_TARGET = re.compile(r"\bpull_request_target\b")

_JOB_START = re.compile(r"^  ([\w-]+):\s*$", re.MULTILINE)

_BOT_ACTOR_CHECK = re.compile(
    r"github\.(?:actor|event\.pull_request\.user\.login)\s*==\s*"
    r"['\"]?(?:dependabot|renovate)\[bot\]['\"]?"
)
_FORK_CHECK = re.compile(r"head\.repo\.fork")
_TRUSTED_VERIFY_ACTION = re.compile(
    r"uses:\s*(?:dependabot/fetch-metadata|actions-cool/check-user-permission|"
    r"fastify/github-action-merge-dependabot)@",
    re.IGNORECASE,
)
_PRIVILEGED_MERGE_ACTION = re.compile(
    r"gh\s+pr\s+merge\b|gh\s+pr\s+review\s+--approve\b", re.IGNORECASE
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


def _pr_target_reachable(text: str) -> bool:
    m = _ON_SECTION.search(text)
    return bool(_PULL_REQUEST_TARGET.search(m.group(0) if m else ""))


class ActionsConfusedDeputyMergeGuard(Guard):
    id = "actions-confused-deputy-merge"
    title = "Actor-only check gates a pull_request_target auto-merge (confused deputy)"
    area = "Build pipeline"

    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-confused-deputy-merge.yml": (
                "on:\n  pull_request_target:\n    types: [opened, synchronize]\n"
                "jobs:\n"
                "  dependabot:\n"
                "    runs-on: ubuntu-latest\n"
                "    if: ${{ github.actor == 'dependabot[bot]' }}\n"
                "    steps:\n"
                "      - name: Auto-merge the PR\n"
                "        run: gh pr merge --auto --squash ${{ github.event.pull_request.html_url }}\n"
                "        env:\n"
                "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"
            ),
        },
        expects=frozenset({"actions-confused-deputy-merge/actor-only-merge-gate"}),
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
            if not _pr_target_reachable(text):
                continue
            rel_path = rel(root, f)
            for job_name, raw_slice, job_line in _job_slices(text):
                # Comments must not count: a `# head.repo.fork` note must not silence the finding
                # and a commented-out bot check or merge command must not create one.
                job_slice = "\n".join(strip_hash_comments(ln) for ln in raw_slice.splitlines())
                if not _BOT_ACTOR_CHECK.search(job_slice):
                    continue
                if _FORK_CHECK.search(job_slice) or _TRUSTED_VERIFY_ACTION.search(job_slice):
                    continue
                if not _PRIVILEGED_MERGE_ACTION.search(job_slice):
                    continue
                out.append(self._finding(rel_path, job_line, job_name))
        return out

    def _finding(self, rel_path: str, job_line: int, job_name: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{rel_path}:{job_line}",
            message=(
                f"Job `{job_name}` is triggered by `pull_request_target` and gates a privileged "
                "merge/approve action on `github.actor` alone, with no fork check and no trusted "
                "verification action. A malicious fork PR that gets the bot to trigger this "
                "workflow can have itself auto-merged (confused deputy / Pwn Request)."
            ),
            remediation=(
                "Verify the PR's actual origin, not just the triggering actor — add a "
                "`!github.event.pull_request.head.repo.fork` check, or use a trusted "
                "verification action (`dependabot/fetch-metadata`, "
                "`actions-cool/check-user-permission`, `fastify/github-action-merge-dependabot`) "
                "before merging. Suppress an audited case with "
                "`# security: allow-actions-confused-deputy-merge`."
            ),
            rule="actions-confused-deputy-merge/actor-only-merge-gate",
            standards=list(_STANDARDS),
        )
