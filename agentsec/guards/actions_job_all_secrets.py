"""Guard: a GitHub Actions job serializes or dynamically indexes the whole `secrets` context,
exposing every repo/org secret instead of the one it actually needs (actions-job-all-secrets).

Mined from poutine's (boostsecurityio/poutine) `job_all_secrets` rule.

**The threat (CWE-200).** `${{ secrets.MY_SECRET }}` exposes exactly one named secret to a step's
environment. Two patterns instead expose EVERY secret configured on the repo/org:

  * `${{ toJSON(secrets) }}` serializes the entire `secrets` context to a string — anything that
    later logs, echoes, or forwards that string (even accidentally, in a debug step or an error
    message) leaks every secret at once, not just the one the job was meant to use.
  * `secrets[<dynamic-key>]` — indexing `secrets` with a computed key (`secrets[matrix.env]`,
    `secrets[format('GH_PAT_%s', matrix.env)]`) forces the runtime to make every secret
    available to the job, since the actual key isn't known until the expression evaluates. A
    static `secrets.NAME` reference only ever exposes that one named secret.

Fires **MEDIUM**:
  * `actions-job-all-secrets/to-json-secrets` — `toJSON(secrets)` anywhere in the file.
  * `actions-job-all-secrets/dynamic-secret-key` — `secrets[` followed by anything other than a
    literal quoted string (a literal `secrets['MY_SECRET']` is just an alternate static-reference
    syntax, not a dynamic index, and stays silent). Only matched inside a `${{ ... }}`
    expression, so a script-level `my_secrets[k]` in a `run:` body is not flagged.

**Suppress:** add `# security: allow-actions-job-all-secrets` on the offending line.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_line_set, read, rel, strip_hash_comments

_PRAGMA = re.compile(r"#\s*security:\s*allow-actions-job-all-secrets")
_STANDARDS = ["OWASP:A02", "CWE-200"]

_TO_JSON_SECRETS = re.compile(r"toJSON\s*\(\s*secrets\s*\)", re.IGNORECASE)
# `secrets[` followed by anything OTHER than a single literal quoted string (optionally
# followed by whitespace then `]`) is a dynamic/computed key. It is only searched inside
# `${{ ... }}` expression spans, and `secrets` must not be the tail of a longer identifier or a
# property (`my_secrets[k]`, `obj.secrets[i]` in a `run:` script are not the Actions context).
_DYNAMIC_SECRET_KEY = re.compile(
    r"(?<![\w.])secrets\s*\[\s*(?!['\"][^'\"\[\]]*['\"]\s*\])", re.IGNORECASE
)


def _expression_spans(code: str) -> Iterator[str]:
    """The body of every `${{ ... }}` span on one line: from a `${{` to the first `}}` after it.

    A linear scan, not the lazy regex `${{(.*?)}}` it replaces: that pattern retries from every
    `${{` and each failed start scans to the end of the line, so a line of many unclosed `${{` is
    quadratic (round-4 review M1, 62s on a 160 KB line). It yields exactly the spans the regex did.
    Once no `}}` follows a `${{`, no later `${{` can close either, so the scan stops there.
    """
    pos = 0
    while (start := code.find("${{", pos)) != -1:
        end = code.find("}}", start + 3)
        if end == -1:
            return
        yield code[start + 3 : end]
        pos = end + 2


def _dynamic_key_in_expression(code: str) -> bool:
    return any(_DYNAMIC_SECRET_KEY.search(span) for span in _expression_spans(code))


class ActionsJobAllSecretsGuard(Guard):
    id = "actions-job-all-secrets"
    title = "Job serializes or dynamically indexes the whole secrets context"
    area = "Build pipeline"

    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-job-all-secrets.yml": (
                "on:\n  push:\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    env:\n"
                "      ALL_SECRETS: ${{ toJSON(secrets) }}\n"
                "    steps:\n"
                "      - run: echo canary\n"
            ),
        },
        expects=frozenset({"actions-job-all-secrets/to-json-secrets"}),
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
                if _TO_JSON_SECRETS.search(code):
                    out.append(self._finding(root, f, lineno, "to-json-secrets"))
                elif _dynamic_key_in_expression(code):
                    out.append(self._finding(root, f, lineno, "dynamic-secret-key"))
        return out

    def _finding(self, root: Path, f: Path, lineno: int, kind: str) -> Finding:
        if kind == "to-json-secrets":
            message = (
                "This line serializes the ENTIRE `secrets` context with `toJSON(secrets)`, "
                "exposing every repo/org secret to the job instead of the one it needs."
            )
        else:
            message = (
                "This line indexes `secrets` with a computed (non-literal) key, which forces "
                "every secret to be made available to the job since the actual key isn't known "
                "until the expression evaluates."
            )
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{rel(root, f)}:{lineno}",
            message=message,
            remediation=(
                "Reference only the specific named secret(s) the job actually needs, e.g. "
                "`${{ secrets.MY_SECRET }}`. If a dynamic key is genuinely required, scope the "
                "workflow's `permissions:` tightly and review the job's trust boundary. "
                "Suppress an audited case with `# security: allow-actions-job-all-secrets`."
            ),
            rule=f"actions-job-all-secrets/{kind}",
            standards=list(_STANDARDS),
        )
