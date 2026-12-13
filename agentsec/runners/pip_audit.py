"""pip-audit: Python dependency CVEs. Parses `.dependencies[].vulns[]`.

Never lets pip near a repo-authored requirements file (#1221). `pip-audit -r FILE` resolves FILE with a
real `pip install --dry-run`, which builds any sdist, local-path or VCS requirement (running its
`setup.py` or build backend) and honours in-file `--index-url` / `-f` lines; pip-audit's own README
says "if you wouldn't `pip install` it, you should not `pip audit` it". Measured on pip-audit 2.10.1:
a `./localpkg` requirement ran its `setup.py` through this runner. Only `--disable-pip --no-deps` stops
that (`--no-deps` alone still runs pip), and that mode errors a whole file on one unpinned line, which
on real repos (every main requirements file of the flagship) would drop all coverage. So each file is
first reduced to its exact `name==version` pins, that copy is audited pip-free, and everything left
out is disclosed through `coverage_note()`.
"""
from __future__ import annotations

import codecs
import json
import re
import tempfile
from pathlib import Path
from typing import Any

from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.walk import DEFAULT_EXCLUDE_DIRS as _EXCLUDE

from .base import Runner, ScannerExecError, as_list, exec_capture_or_raise

# One exact pin: a name, optional `[extras]`, `==`, a version without a wildcard, an optional
# environment marker. Matched with `fullmatch` on one logical line, and no two repeats can share
# characters (`\s*` is followed by a literal `[` or `=`), so it stays linear on hostile input.
_EXACT_PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\]\s*)?==\s*([A-Za-z0-9._+!-]+)\s*(;.*)?")
# pip's comment rule: `#` at the start of a line or after whitespace.
_COMMENT = re.compile(r"(?:^|\s)#")
# A line that IS a comment (pip's `COMMENT_RE.match`): it never continues onto the next line.
_COMMENT_LINE = re.compile(r"\s*#")
# pip's BOM table (`auto_decode`), UTF-32 first so a UTF-32-LE BOM is not read as UTF-16-LE.
_BOMS = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
)
# Per-requirement options after the requirement (`--hash=...`, `--config-settings ...`). Dropped: no
# download happens in pip-free mode, and a hash on some lines only would put pip-audit in
# require-hashes mode and error the file.
_TRAILING_OPTION = re.compile(r"\s--?[A-Za-z]")  # one `\s`, not `\s+`: linear on a run of spaces
# What a dropped line is called in the coverage note: its option word or its project name, never
# the rest of the line (a URL requirement can carry credentials).
_LABEL = re.compile(r"-{0,2}[A-Za-z0-9][A-Za-z0-9._-]*")
_NOTE_LABELS = 3
_NOTE_FILES = 5


def decode_requirements(data: bytes) -> str:
    """Decode a requirements file the way pip does when it opens one: honour a BOM (a PowerShell
    `pip freeze >` writes UTF-16), else UTF-8. Undecodable bytes are replaced, never raised."""
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            return data[len(bom):].decode(encoding, errors="replace")
    return data.decode("utf-8", errors="replace")


def _logical_lines(text: str) -> list[str]:
    """pip's `join_lines`: a line ending in `\\` continues onto the next, except a comment line, which
    never continues and ends any continuation in progress. Joining before comments are stripped let
    a `# ...\\` line swallow the next requirement (#1255 M1)."""
    out: list[str] = []
    pending: list[str] = []
    for line in text.splitlines():
        is_comment = _COMMENT_LINE.match(line) is not None
        if not line.endswith("\\") or is_comment:
            if is_comment:
                line = " " + line  # as pip does, so the comment rule still matches once joined
            if pending:
                out.append("".join([*pending, line]))
                pending = []
            else:
                out.append(line)
        else:
            pending.append(line.strip("\\"))
    if pending:
        out.append("".join(pending))
    return out


def exact_pins(text: str) -> tuple[list[str], list[str]]:
    """Split a requirements file into the exact pins pip-audit can audit without pip, and labels for
    every other logical line (directives, URL/path/VCS requirements, ranges, unpinned names)."""
    kept: list[str] = []
    dropped: list[str] = []
    for raw in _logical_lines(text):
        line = _COMMENT.split(raw, maxsplit=1)[0].strip()
        if not line:
            continue
        if not line.startswith("-"):
            line = _TRAILING_OPTION.split(line, maxsplit=1)[0].rstrip()
            m = _EXACT_PIN.fullmatch(line)
            if m:
                name, extras, version, marker = m.groups()
                kept.append(f"{name}{(extras or '').strip()}=={version}{' ' + marker if marker else ''}")
                continue
        label = _LABEL.match(line)
        dropped.append(label.group(0) if label else "(unnamed)")
    return kept, dropped


class PipAuditRunner(Runner):
    id = "pip-audit"
    area = "Dependencies"
    binary = "pip-audit"
    install_hint = "pipx install pip-audit"
    tier_required = 1  # queries OSV for advisories — egresses your package names
    egress_dest = "OSV / PyPI"
    egress_sends = "your Python package names+versions"
    deterministic = False  # live: queries the OSV/PyPI advisory DB
    # Declared, not inherited (#1231). Measured (#1221): pip-audit with pip enabled runs a repo
    # requirement's build code. This runner never enables pip: it audits an exact-pins copy with
    # `--disable-pip --no-deps`, so a repo `setup.py` did not run under it.
    executes_repo_code = False
    # What the last invoke() could not audit, for coverage_note(). Reset at the start of every invoke.
    _not_audited: tuple[str, ...] = ()
    _audited_any: bool = False

    def applies(self, profile: StackProfile) -> bool:
        return "python" in profile.features

    def _requirements(self, root: Path) -> list[Path]:
        out: list[Path] = []
        for f in sorted(root.rglob("requirements*.txt")):
            if any(part in _EXCLUDE for part in f.parts):
                continue
            if "locked" in f.name:  # the locked file duplicates the direct deps
                continue
            out.append(f)
        return out

    def coverage_note(self, profile: StackProfile) -> str | None:  # noqa: ARG002
        """Always reduced: pip-free mode audits the listed pins only, never their dependencies."""
        if not self._audited_any:
            return None
        note = (
            "audits exact `==` pins only, without pip, because pip can run a repo requirement's "
            "build code (#1221); transitive dependencies are not resolved"
        )
        if self._not_audited:
            shown = list(self._not_audited[:_NOTE_FILES])
            more = len(self._not_audited) - len(shown)
            note += "; not audited: " + "; ".join(shown) + (f"; and {more} more file(s)" if more else "")
        return note

    def invoke(self, root: Path, profile: StackProfile) -> str:
        self._not_audited = ()
        self._audited_any = False
        deps: list[Any] = []
        reqs = self._requirements(root)
        if not reqs:
            return '{"dependencies": []}'
        failures: list[str] = []
        not_audited: list[str] = []
        audited = 0
        with tempfile.TemporaryDirectory(prefix="agentsec-pip-audit-", ignore_cleanup_errors=True) as d:
            for i, req in enumerate(reqs):
                try:
                    text = decode_requirements(req.read_bytes())
                except OSError as e:
                    failures.append(f"{req.name}: {e}")
                    continue
                kept, dropped = exact_pins(text)
                if dropped:
                    labels = ", ".join(dropped[:_NOTE_LABELS])
                    labels += ", ..." if len(dropped) > _NOTE_LABELS else ""
                    not_audited.append(f"{req.name}: {len(dropped)} line(s) ({labels})")
                if not kept:
                    continue
                pinned = Path(d) / f"{i}-{req.name}"
                pinned.write_text("\n".join(kept) + "\n", encoding="utf-8")
                # Per-file catch: one bad requirements file must not erase the findings
                # already gathered from the others (#432 review). A total failure still
                # raises below so run() records the error instead of reporting clean.
                try:
                    _, out, _ = exec_capture_or_raise(
                        ["pip-audit", "-r", str(pinned), "--disable-pip", "--no-deps",
                         "--format", "json", "--progress-spinner", "off"],
                        cwd=Path(d),
                        # a private index is operator configuration pip-audit needs to resolve (#1214)
                        env_grants=("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_CERT", "PIP_TRUSTED_HOST"),
                    )
                except ScannerExecError as e:
                    failures.append(f"{req.name}: {e}")
                    continue
                try:
                    data = json.loads(out)
                except json.JSONDecodeError:
                    data = None
                if not isinstance(data, dict):
                    # Output that is not a JSON object audited nothing: counting the file would make
                    # the run read as a clean scan with its dependencies lost (#1255 L1).
                    failures.append(f"{req.name}: pip-audit output is not a JSON object")
                    continue
                audited += 1
                for dep in as_list(data.get("dependencies")):
                    deps.append(dep)
                    if isinstance(dep, dict) and dep.get("skip_reason"):
                        not_audited.append(f"{req.name}: {dep.get('name') or '?'} ({dep['skip_reason']})")
        self._not_audited = tuple(not_audited)
        self._audited_any = audited > 0
        if failures and not audited:
            raise ScannerExecError("; ".join(failures))
        if not audited and not failures:
            # Files exist but none has a single exact pin: nothing was audited, which must not read
            # as a clean scan (#1221).
            raise ScannerExecError(
                "no requirements file has an exact `==` pin to audit without pip (#1221): "
                + "; ".join(not_audited[:_NOTE_FILES])
            )
        for f in failures:
            # A PARTIAL failure was previously discarded entirely: one requirements file
            # timing out next to one that returned a real CVE gave available=True,
            # findings=1, error=None — half the dependency surface unscanned and
            # indistinguishable from a full scan (#432 review).
            self.note_partial_failure(f)
        return json.dumps({"dependencies": deps})

    def parse(self, raw: str) -> list[Finding]:
        data: Any = json.loads(raw)
        out: list[Finding] = []
        for dep in as_list(data.get("dependencies")) if isinstance(data, dict) else []:
            if not isinstance(dep, dict):
                continue
            pkg = str(dep.get("name") or "?")
            ver = str(dep.get("version") or "")
            for v in as_list(dep.get("vulns")):
                if not isinstance(v, dict):
                    continue
                vid = str(v.get("id") or "?")
                aliases = [a for a in as_list(v.get("aliases")) if isinstance(a, str)]
                cve = next((a for a in aliases if a.startswith("CVE-")), None)
                fixes = ", ".join(str(x) for x in as_list(v.get("fix_versions")))
                if cve:
                    url = f"https://nvd.nist.gov/vuln/detail/{cve}"
                elif vid.startswith("GHSA-"):
                    url = f"https://github.com/advisories/{vid}"
                else:
                    url = ""
                out.append(
                    Finding(
                        check_id=self.id,
                        severity="high",
                        title=f"Vulnerable dependency: {pkg} {ver}",
                        location=pkg,
                        message=f"{cve or vid}: {str(v.get('description') or '')[:160]}",
                        remediation=f"Upgrade to {fixes}" if fixes else "No fixed version yet",
                        url=url,
                        rule=cve or vid,
                        standards=["OWASP:A06", "OWASP-LLM:LLM03"],
                    )
                )
        return out
