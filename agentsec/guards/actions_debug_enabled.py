"""Guard: `ACTIONS_RUNNER_DEBUG`/`ACTIONS_STEP_DEBUG` set to `true` in a workflow, increasing
runner log verbosity in a way that can leak sensitive information (actions-debug-enabled).

Mined from poutine's (boostsecurityio/poutine) `debug_enabled` rule, which rates this
its lowest severity (`note`) — debug logging increases the chance that a secret or token gets
printed somewhere in the noise, but it's not itself an exploit primitive. agentsec maps that to
LOW.

Fires **LOW** (rule `actions-debug-enabled/debug-env-true`) when `ACTIONS_RUNNER_DEBUG` or
`ACTIONS_STEP_DEBUG` is set to `true` as a literal YAML mapping value in the workflow file (a
mention inside a `run:` script line, such as `echo ACTIONS_STEP_DEBUG:true`, is not an assignment
and stays silent). Known limitation
(shared with poutine's own documented caveat): these variables can also be set via a repo/org
*secret* or *variable* of the same name, which this guard — a static scan of the workflow file
only — cannot see. A clean result here does not guarantee debug logging is off.

**Suppress:** add `# security: allow-actions-debug-enabled` on the offending line.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_line_set, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-actions-debug-enabled")
_STANDARDS = ["CWE-532"]

# Anchored to a YAML mapping key (line start, optional `- `, or inside a flow mapping after `{`/`,`),
# so `echo ACTIONS_STEP_DEBUG:true` inside a `run:` script line is not an env assignment.
_DEBUG_ENV_TRUE = re.compile(
    r"(?:^|[{,])\s*(?:-\s*)?(?:ACTIONS_RUNNER_DEBUG|ACTIONS_STEP_DEBUG)\s*:\s*['\"]?true['\"]?",
    re.IGNORECASE,
)


class ActionsDebugEnabledGuard(Guard):
    id = "actions-debug-enabled"
    title = "GitHub Actions debug logging enabled in workflow"
    area = "Build pipeline"

    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-debug-enabled.yml": (
                "on:\n  push:\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                "      ACTIONS_STEP_DEBUG: true\n"
                "    steps:\n"
                "      - run: echo canary\n"
            ),
        },
        expects=frozenset({"actions-debug-enabled/debug-env-true"}),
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
            if not text.strip():
                continue
            pragma_lines = pragma_line_set(_PRAGMA, text, dialect="yaml")
            for lineno, raw_line in enumerate(text.splitlines(), start=1):
                if lineno in pragma_lines or not raw_line.strip():
                    continue
                code = strip_hash_comments(raw_line)
                if _DEBUG_ENV_TRUE.search(code):
                    out.append(self._finding(root, f, lineno))
        return out

    def _finding(self, root: Path, f: Path, lineno: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="low",
            title=self.title,
            location=f"{rel(root, f)}:{lineno}",
            message=(
                "This line sets ACTIONS_RUNNER_DEBUG/ACTIONS_STEP_DEBUG to true, increasing "
                "runner log verbosity. Verbose debug logs increase the chance of a secret or "
                "token being printed into the job log."
            ),
            remediation=(
                "Remove the debug env var once the diagnostic session is over. The same names can "
                "also be set as a repo/org secret or variable; this static scan cannot see "
                "those, so check them in the repository and organization settings. Suppress an "
                "audited case with "
                "`# security: allow-actions-debug-enabled`."
            ),
            rule="actions-debug-enabled/debug-env-true",
            standards=list(_STANDARDS),
        )
