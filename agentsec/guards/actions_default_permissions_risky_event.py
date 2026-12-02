"""Guard: a workflow triggered by `pull_request_target`/`issue_comment` declares no
`permissions:` block anywhere, so every job inherits the repo/org default
(actions-default-permissions-risky-event).

Mined from poutine's (boostsecurityio/poutine) `default_permissions_on_risky_events` rule.

**The threat (CWE-276).** A workflow with no `permissions:` key — neither at the workflow level
nor on any individual job — inherits whatever default `GITHUB_TOKEN` permissions the repo/org has
configured. For organizations created before February 2023, that default used to be read-write
across the whole repo, and new repos under an old org still inherit that legacy default unless it
was explicitly tightened. `pull_request_target` and `issue_comment` are both triggers that can run
with base-repo context and secrets even when driven by a fork PR or an untrusted comment — exactly
the triggers where an over-broad inherited token turns a workflow bug into a real compromise.

Fires **MEDIUM** (rule `actions-default-permissions-risky-event/no-permissions-declared`) when a
workflow's `on:` includes `pull_request_target` or `issue_comment` and the file has no
`permissions:` key anywhere — neither workflow-level nor on any job. This is a conservative,
file-wide check: a `permissions:` block declared ANYWHERE in the file (even on a job that isn't
the risky one) silences it, since reasoning about whether each individual job's inherited-vs-
declared permissions is correctly scoped would need per-job correlation this guard doesn't
attempt — see "Known limitation" below.

**Known limitation:** this guard does not verify that an existing `permissions:` block is itself
minimal (e.g. `permissions: write-all` declared at the workflow level would silence this finding
while still being just as broad as the inherited default) — it only checks that SOME explicit
declaration exists, on the theory that an explicit (even broad) grant was at least a conscious
choice rather than a silent inherited default. A separate check for an overly-broad explicit grant
is out of scope here.

**Suppress:** add `# security: allow-actions-default-permissions-risky-event` anywhere in the file.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_present, read, rel

_PRAGMA = "security: allow-actions-default-permissions-risky-event"
_STANDARDS = ["OWASP:A01", "CWE-276"]

_ON_SECTION = re.compile(r"(?ms)^on:.*?(?=^\S|\Z)")
_RISKY_TRIGGER = re.compile(r"\bpull_request_target\b|\bissue_comment\b")
_PERMISSIONS_KEY = re.compile(r"^[^\S\n]*permissions:[^\S\n]*", re.MULTILINE)


def _risky_trigger_reachable(text: str) -> bool:
    m = _ON_SECTION.search(text)
    return bool(_RISKY_TRIGGER.search(m.group(0) if m else ""))


class ActionsDefaultPermissionsRiskyEventGuard(Guard):
    id = "actions-default-permissions-risky-event"
    title = "Workflow on a risky trigger declares no permissions: block"
    area = "Build pipeline"

    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-default-permissions-risky-event.yml": (
                "on:\n  pull_request_target:\n    branches: [main]\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: echo canary\n"
            ),
        },
        expects=frozenset({"actions-default-permissions-risky-event/no-permissions-declared"}),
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
            if not _risky_trigger_reachable(text):
                continue
            if _PERMISSIONS_KEY.search(text):
                continue
            out.append(self._finding(root, f))
        return out

    def _finding(self, root: Path, f: Path) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{rel(root, f)}:1",
            message=(
                "This workflow is triggered by `pull_request_target`/`issue_comment` but "
                "declares no `permissions:` block anywhere, so every job inherits the repo/org "
                "default GITHUB_TOKEN permissions — read-write by default for repos under an "
                "org created before February 2023."
            ),
            remediation=(
                "Declare explicit, minimal `permissions:` at the workflow level (or on every "
                "job), e.g. `permissions: {contents: read}`, rather than relying on the "
                "inherited default. Suppress an audited case with "
                "`# security: allow-actions-default-permissions-risky-event`."
            ),
            rule="actions-default-permissions-risky-event/no-permissions-declared",
            standards=list(_STANDARDS),
        )
