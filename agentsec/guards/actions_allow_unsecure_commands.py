"""Guard: a GitHub Actions workflow re-enables the deprecated `::set-env` / `::add-path` commands (§1).

    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: true

The `set-env` and `add-path` workflow commands were disabled by GitHub because any text that reaches
a step's stdout can issue them: a log line, a tool's error message or a filename that includes
`::set-env name=NODE_OPTIONS::...` lets whoever controls that text set environment variables (or
prepend to PATH) for the rest of the job, which is code execution with the job's secrets.
Setting `ACTIONS_ALLOW_UNSECURE_COMMANDS` to a truthy value at workflow, job or step level turns
them back on. CWE-94, OWASP:A03.

Mined from checkov's `AllowUnsecureCommandsOnJob` (CKV_GHA_1), also present in KICS. Fires HIGH on
a literal truthy value (`true`, `1`, `yes`, `on`, quoted or not) after `ACTIONS_ALLOW_UNSECURE_COMMANDS`
with `:` or `=` (the `=` form covers `echo "ACTIONS_ALLOW_UNSECURE_COMMANDS=true" >> $GITHUB_ENV`).
`false`, `0`, an empty value, an expression, and a mention in a comment stay silent.

Suppress an audited case with `# security: allow-actions-unsecure-commands` on the line.
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_line_set, read, rel

_PRAGMA = re.compile(r"#\s*security:\s*allow-actions-unsecure-commands")
_UNSECURE = re.compile(
    r"""\bACTIONS_ALLOW_UNSECURE_COMMANDS["']?\s*[:=]\s*["']?(?:true|1|yes|on)["']?(?=\s|$|#|["'])""",
    re.IGNORECASE,
)
_STANDARDS = ["OWASP:A03", "CWE-94"]


class ActionsAllowUnsecureCommandsGuard(Guard):
    id = "actions-allow-unsecure-commands"
    title = "GitHub Actions workflow re-enables the deprecated set-env/add-path commands"
    area = "Build pipeline"
    tier = "baseline"

    # .github/workflows/unsecure-commands.yml: ACTIONS_ALLOW_UNSECURE_COMMANDS: true at workflow level ->
    # actions-allow-unsecure-commands/unsecure-commands-enabled (HIGH).
    # Must NOT contain: allow-actions-unsecure-commands pragma.
    canary_plant = CanaryPlant(
        files={
            ".github/workflows/unsecure-commands.yml": (
                "name: canary\n"
                "on: push\n"
                "env:\n"
                "  ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - run: echo hello\n"
            ),
        },
        expects=frozenset({"actions-allow-unsecure-commands/unsecure-commands-enabled"}),
    )

    def applies(self, profile: StackProfile) -> bool:  # noqa: ARG002
        return True

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:  # noqa: ARG002
        workflows = root / ".github" / "workflows"
        if not workflows.is_dir():
            return []
        out: list[Finding] = []
        for f in sorted(p for p in workflows.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml")):
            text = read(f)
            if "ACTIONS_ALLOW_UNSECURE_COMMANDS" not in text.upper():
                continue
            pragma_lines = pragma_line_set(_PRAGMA, text, dialect="hash")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if line.lstrip().startswith("#") or lineno in pragma_lines:
                    continue
                code = line.partition(" #")[0]
                if not _UNSECURE.search(code):
                    continue
                out.append(Finding(
                    check_id=self.id,
                    severity="high",
                    title=self.title,
                    location=f"{rel(root, f)}:{lineno}",
                    message=(
                        "`ACTIONS_ALLOW_UNSECURE_COMMANDS` is set to a truthy value, which "
                        "re-enables the `::set-env` and `::add-path` workflow commands. Any "
                        "text written to a step's output (a log line, a filename, a tool "
                        "message) can then set environment variables or PATH for the job, "
                        "which leads to code execution with the job's secrets."
                    ),
                    remediation=(
                        "Remove the variable and write to the `$GITHUB_ENV` and `$GITHUB_PATH` "
                        "files instead of printing `::set-env` / `::add-path`. Suppress an "
                        "audited case with `# security: allow-actions-unsecure-commands` on the line."
                    ),
                    rule="actions-allow-unsecure-commands/unsecure-commands-enabled",
                    standards=list(_STANDARDS),
                ))
        return out
