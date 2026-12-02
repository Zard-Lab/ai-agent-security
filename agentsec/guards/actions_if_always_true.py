"""Guard: a job/step `if:` condition concatenates multiple `${{ }}` expression blocks, which
GitHub Actions evaluates as a non-empty STRING (always truthy) rather than a boolean
(actions-if-always-true).

Mined from poutine's (boostsecurityio/poutine) `if_always_true` rule.

**The threat (CWE-697).** A single `${{ EXPR }}` block in an `if:` condition is evaluated as a
boolean. But `if: ${{ a }} && ${{ b }}` is NOT a boolean AND of two expressions — GitHub
stringifies EACH `${{ }}` block to `"true"`/`"false"` first, then concatenates them with the
literal text in between (here, the literal string `" && "`), producing a string like
`"true && false"`. A non-empty string is always truthy in an `if:` context, so the condition
ALWAYS evaluates true regardless of what either expression actually says — silently defeating
whatever security gate the condition was meant to enforce (e.g. "only run this privileged step
if the actor is verified AND the event is a push", which then runs unconditionally).

Fires **HIGH** (rule `actions-if-always-true/multiple-expression-blocks`) when a job- or
step-level `if:` line contains two or more separate `${{ ... }}` blocks. The fix is to merge them
into ONE `${{ }}` block with the boolean operator INSIDE it: `if: ${{ a && b }}`.

**Known limitation:** this is a narrow, high-confidence slice of the broader "if condition
contains extra characters" class poutine's own rule describes — it catches the specific,
well-documented multi-block-concatenation anti-pattern via a plain count of `${{ }}` occurrences
on the `if:` line, not a full GitHub Actions expression-grammar parse. Other malformed-expression
shapes (e.g. stray trailing characters after a single properly-closed block) are not covered;
building a general parser was judged not worth the added false-positive/negative surface for this
guard's effort budget.

**Suppress:** add `# security: allow-actions-if-always-true` on the offending line.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_line_set, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-actions-if-always-true")
_STANDARDS = ["CWE-697"]

_IF_LINE = re.compile(r"^(?P<indent>\s*-?\s*)if:\s*(?P<expr>.*)$")
_EXPR_BLOCK = re.compile(r"\$\{\{.*?\}\}")


class ActionsIfAlwaysTrueGuard(Guard):
    id = "actions-if-always-true"
    title = "if: condition concatenates multiple expression blocks (always truthy)"
    area = "Build pipeline"

    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-if-always-true.yml": (
                "on:\n  push:\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - if: ${{ github.actor == 'trusted-bot' }} && ${{ github.event_name == 'push' }}\n"
                "        run: echo canary\n"
            ),
        },
        expects=frozenset({"actions-if-always-true/multiple-expression-blocks"}),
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
                m = _IF_LINE.match(strip_hash_comments(raw_line))
                if not m:
                    continue
                blocks = _EXPR_BLOCK.findall(m.group("expr"))
                if len(blocks) >= 2:
                    out.append(self._finding(root, f, lineno))
        return out

    def _finding(self, root: Path, f: Path, lineno: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{rel(root, f)}:{lineno}",
            message=(
                "This `if:` condition concatenates two or more `${{ }}` expression blocks. "
                "GitHub stringifies each block separately and concatenates them with the "
                "literal text between — the result is a non-empty string, which is always "
                "truthy, so this condition runs unconditionally regardless of what either "
                "expression evaluates to."
            ),
            remediation=(
                "Merge the expressions into ONE `${{ }}` block with the boolean operator "
                "inside it: `if: ${{ a && b }}`, not `if: ${{ a }} && ${{ b }}`. Suppress an "
                "audited case with `# security: allow-actions-if-always-true`."
            ),
            rule="actions-if-always-true/multiple-expression-blocks",
            standards=list(_STANDARDS),
        )
