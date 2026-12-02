"""Guard: a GitHub Actions `container:`/`services:` block has a hardcoded registry password
(actions-container-credential-hardcoded).

Mined from zizmor's (zizmorcore/zizmor) `hardcoded_container_credentials` audit, cross-checked
against agentsec's own guard source before building: `build-secret`/
`client-side-secret-literal`/`hardcoded-llm-provider-key` all match a secret-shaped LITERAL
VALUE wherever it appears, but none of them — nor any existing workflow-YAML guard
(`actions-sha-pin.py`, `actions-script-injection.py`, `ci-secret-env-unscoped.py`) — scans a
job's `container:` or `services:` block specifically. This is a different surface from
`dockerfile-credential-in-instruction` (a Dockerfile's `docker login`/`HEALTHCHECK` lines): this
guard reads the GitHub Actions workflow YAML's own job-container schema, which has its own
dedicated `credentials:` field independent of any Dockerfile.

A job (or a `services:` entry within one) can run a container pulled from a private registry:

```yaml
jobs:
  test:
    container:
      image: registry.example.com/app:latest
      credentials:
        username: deploy
        password: hunter2hunter2        # <- hardcoded, committed in cleartext
    services:
      db:
        image: registry.example.com/postgres:16
        credentials:
          username: deploy
          password: ${{ secrets.REGISTRY_PASSWORD }}   # fine -- an expression, not a literal
```

**Fires HIGH** when `container.credentials.password` (job-level) or
`services.<name>.credentials.password` is a literal string rather than a `${{ ... }}`
expression — the password ships in plaintext in the workflow file, visible to anyone with repo
read access and preserved forever in git history, even after rotation.

A `credentials:` block counts only when its enclosing keys are `jobs.<job>.container` or
`jobs.<job>.services.<name>`; an unrelated `credentials:` key elsewhere in the same file (a step's
`env:`, a `with:` input) never fires. A trailing YAML comment on the value is ignored, and a
one-line flow mapping (`credentials: {username: u, password: p}`) is read too. **Known
limitation:** a flow mapping split across several lines is not read (a silent miss).

**Suppress:** add `# security: allow-actions-container-credential-hardcoded` anywhere in the
file to silence this check (e.g. a documented, reviewed throwaway credential for a local-only
registry mirror with no real access).
"""
from __future__ import annotations

import re
from pathlib import Path

from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import CanaryPlant, Guard, pragma_present, read, rel, strip_hash_comments

_PRAGMA = "security: allow-actions-container-credential-hardcoded"

_STANDARDS = ["OWASP:A02", "CWE-798"]

# One YAML mapping line: indent, key, the rest of the line (comments already stripped). The key
# class excludes whitespace and `:` so the pattern has no nested quantifier and runs linearly.
_KEY_LINE = re.compile(r"^([ ]*)(?:-[ ]+)?([\w.-]+):[ \t]*(.*)$")
# A flow-mapping `credentials: {username: u, password: p}` on ONE line.
_FLOW_PASSWORD = re.compile(r"\bpassword[ \t]*:[ \t]*(\"?'?\$\{\{.*?\}\}\"?'?|[^,}]*)")
_IS_EXPRESSION = re.compile(r"^[\"']?\$\{\{.*\}\}[\"']?$")


def _ancestor_chains(lines: list[tuple[int, str, str]]) -> list[list[str]]:
    """For every parsed line, the keys of the less-indented lines enclosing it, outermost first.

    One forward pass over an indentation stack, so the whole file costs O(lines): walking back from
    each line instead was quadratic in a run of sibling keys (PR #1185 review, round 3)."""
    chains: list[list[str]] = []
    stack: list[tuple[int, str]] = []
    for ind, key, _rest in lines:
        while stack and stack[-1][0] >= ind:
            stack.pop()
        chains.append([k for _, k in stack])
        stack.append((ind, key))
    return chains


def _is_container_credentials(chain: list[str]) -> bool:
    """True when the ancestor chain ends in `jobs.<job>.container` or `jobs.<job>.services.<name>`
    -- the only two places the job-container `credentials:` schema lives."""
    if len(chain) >= 3 and chain[-3] == "jobs" and chain[-1] == "container":
        return True
    return len(chain) >= 4 and chain[-4] == "jobs" and chain[-2] == "services"


def _literal_password(value: str) -> bool:
    value = value.strip()
    return bool(value) and not _IS_EXPRESSION.match(value) and value not in {"|", ">", "|-", ">-"}


class ActionsContainerCredentialHardcodedGuard(Guard):
    id = "actions-container-credential-hardcoded"
    title = "GitHub Actions container/services block has a hardcoded registry password"
    area = "Secrets"

    # Canary plant: own file.
    canary_plant = CanaryPlant(
        files={
            ".github/workflows/ci-container-credential.yml": (
                "on:\n  pull_request:\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-latest\n"
                "    container:\n"
                "      image: registry.example.com/app:latest\n"
                "      credentials:\n"
                "        username: canary\n"
                "        password: canaryPASSWORD123456\n"
            ),
        },
        expects=frozenset({"actions-container-credential-hardcoded/hardcoded-registry-password"}),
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
            rel_path = rel(root, f)
            # Comments are removed first so a trailing `# note` neither turns the documented
            # `${{ secrets.X }}` fix into a literal nor hides a real value.
            raw_lines = strip_hash_comments(text).splitlines()
            parsed: list[tuple[int, str, str]] = []
            numbers: list[int] = []
            for n, raw in enumerate(raw_lines, start=1):
                m = _KEY_LINE.match(raw)
                if m is not None:
                    parsed.append((len(m.group(1)), m.group(2), m.group(3)))
                    numbers.append(n)
            chains = _ancestor_chains(parsed)
            for idx, (ind, key, rest) in enumerate(parsed):
                if key != "credentials" or not _is_container_credentials(chains[idx]):
                    continue
                if rest.startswith("{"):  # one-line flow mapping
                    fm = _FLOW_PASSWORD.search(rest)
                    if fm is not None and _literal_password(fm.group(1)):
                        out.append(self._finding(rel_path, numbers[idx]))
                    continue
                for j in range(idx + 1, len(parsed)):
                    c_ind, c_key, c_rest = parsed[j]
                    if c_ind <= ind:
                        break
                    if c_key == "password" and _literal_password(c_rest):
                        out.append(self._finding(rel_path, numbers[j]))
                        break
        return out

    def _finding(self, rel_path: str, line_no: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{rel_path}:{line_no}",
            message=(
                "This `container:`/`services:` block's `credentials.password` is a literal "
                "string, not a `${{ secrets.* }}` expression. The registry password ships in "
                "plaintext in the workflow file, visible to anyone with repo read access and "
                "preserved in git history even after the password is rotated."
            ),
            remediation=(
                "Reference the password via `${{ secrets.<NAME> }}` instead of a literal — "
                "store the real value as a repository or organization secret. Suppress an "
                "audited case (e.g. a throwaway local-only registry mirror) with "
                "`# security: allow-actions-container-credential-hardcoded`."
            ),
            rule="actions-container-credential-hardcoded/hardcoded-registry-password",
            standards=list(_STANDARDS),
        )
