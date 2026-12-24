"""The Go MCP tool-handler rules in `agentsec/ai/semgrep-rules/go-mcp.yaml`.

Each fixture line below a `// ruleid: <id>` comment must be reported and each line below an
`// ok: <id>` comment must stay silent. Semgrep skips `tests/` folders by default, so the fixtures
are copied out of the tree before the scan. Semgrep's own `--test` mode fails on Windows paths.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from agentsec.ai import SEMGREP_RULES_DIR
from agentsec.detect import StackProfile
from agentsec.runners.semgrep import SemgrepRunner

from ._semgrep import semgrep_or_skip

FIXTURES = Path(__file__).parent / "fixtures" / "semgrep_go_mcp"
_ANNOT = re.compile(r"//\s*(ruleid|ok):\s*(\S+)")


@pytest.mark.slow
def test_go_mcp_rules_match_fixture_annotations(tmp_path: Path) -> None:
    semgrep = semgrep_or_skip()
    work = tmp_path / "src"
    shutil.copytree(FIXTURES, work)
    r = subprocess.run(  # noqa: S603
        [semgrep, "--json", "--quiet", "--disable-version-check", "--metrics=off",
         "--config", str(SEMGREP_RULES_DIR / "go-mcp.yaml"), str(work)],
        capture_output=True, text=True, check=False, encoding="utf-8",
    )
    data = json.loads(r.stdout)
    assert data["errors"] == [], data["errors"]
    hits: dict[tuple[str, str], set[int]] = {}
    for x in data["results"]:
        hits.setdefault((Path(x["path"]).name, x["check_id"].rsplit(".", 1)[-1]), set()).add(x["start"]["line"])
    checked = 0
    wrong: list[str] = []
    for f in sorted(work.glob("*.go")):
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = _ANNOT.search(line)
            if not m:
                continue
            kind, rid = m.groups()
            fired = (i + 1) in hits.get((f.name, rid), set())
            checked += 1
            if fired != (kind == "ruleid"):
                wrong.append(f"{f.name}:{i + 1} {kind} {rid} fired={fired}")
    assert checked >= 51
    assert not wrong, wrong


def test_semgrep_runner_applies_to_a_go_mcp_server(tmp_path: Path) -> None:
    assert SemgrepRunner().applies(StackProfile(root=tmp_path, features={"mcp-go"}))
    assert not SemgrepRunner().applies(StackProfile(root=tmp_path, features={"go"}))


def test_semgrep_runner_scans_the_root_for_a_go_mcp_server(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import agentsec.runners.semgrep as semgrep_mod

    seen: dict[str, list[str]] = {}

    def fake(cmd, cwd=None, **_kw):  # type: ignore[no-untyped-def]
        seen["cmd"] = list(cmd)
        return 0, '{"results": []}', ""

    monkeypatch.setattr(semgrep_mod, "exec_capture_or_raise", fake)
    SemgrepRunner().invoke(tmp_path, StackProfile(root=tmp_path, features={"mcp-go"}))
    assert seen["cmd"][-1] == str(tmp_path)
    assert str(SEMGREP_RULES_DIR) in seen["cmd"]
    assert seen["cmd"][seen["cmd"].index("vendor") - 1:][:2] == ["--exclude", "vendor"]


def test_semgrep_runner_keeps_a_python_only_repo_on_its_python_dirs(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import agentsec.runners.semgrep as semgrep_mod

    seen: dict[str, list[str]] = {}

    def fake(cmd, cwd=None, **_kw):  # type: ignore[no-untyped-def]
        seen["cmd"] = list(cmd)
        return 0, '{"results": []}', ""

    (tmp_path / "api").mkdir()
    monkeypatch.setattr(semgrep_mod, "exec_capture_or_raise", fake)
    SemgrepRunner().invoke(tmp_path, StackProfile(root=tmp_path, features={"python"}, python_dirs=["api"]))
    assert seen["cmd"][-1] == str(tmp_path / "api")
    assert str(tmp_path) not in seen["cmd"] and "vendor" not in seen["cmd"]


def _result(metadata: object) -> str:
    return json.dumps({"results": [{"check_id": "x.agentsec-r", "path": "a.go", "start": {"line": 3},
                                    "extra": {"severity": "ERROR", "message": "m", "metadata": metadata}}],
                       "errors": []})


@pytest.mark.parametrize(("metadata", "expected"), [
    ({"owasp": ["A01:2021"]}, ["OWASP:A01"]),
    ({"owasp": ["A10:2021 - Server-Side Request Forgery (SSRF)"]}, ["OWASP:A10"]),
    ({"owasp": "A03:2021 - Injection"}, ["OWASP:A03"]),
    # A registry rule lists several editions; only the 2021 number is ours.
    ({"owasp": ["A02:2017 - Broken Authentication", "A07:2021 - X", "A01:2025 - Y"]}, ["OWASP:A07"]),
    ({"owasp": ["A01:2017"]}, ["OWASP:A03"]),
    ({}, ["OWASP:A03"]),
    (None, ["OWASP:A03"]),
    ({"owasp": [None, 3]}, ["OWASP:A03"]),
])
def test_semgrep_standards_come_from_the_rule_metadata(metadata: object, expected: list[str]) -> None:
    (f,) = SemgrepRunner().parse(_result(metadata))
    assert f.standards == expected


def test_each_go_rule_reports_its_own_owasp_category() -> None:
    import yaml

    doc = yaml.safe_load((SEMGREP_RULES_DIR / "go-mcp.yaml").read_text(encoding="utf-8"))
    got = {r["id"].rsplit("-to-", 1)[-1]: SemgrepRunner().parse(_result(r["metadata"]))[0].standards
           for r in doc["rules"]}
    assert got == {"command": ["OWASP:A03"], "file-path": ["OWASP:A01"], "http-request": ["OWASP:A10"]}


def test_a_go_parse_error_is_reported_beside_the_findings() -> None:
    raw = json.loads(_result({"owasp": ["A01:2021"]}))
    raw["errors"] = [{"type": ["PartialParsing", []], "message": "Syntax error at line b.go:7", "path": "b.go"}]
    out = SemgrepRunner().parse(json.dumps(raw))
    assert [f.rule for f in out][:1] == ["agentsec-r"]
    assert [f.severity for f in out[1:]] == ["info"]


def test_the_go_rules_share_sources_and_checks() -> None:
    """`semgrep --validate` rejects YAML anchors, so each rule spells the lists out. Keep them equal."""
    import yaml

    doc = yaml.safe_load((SEMGREP_RULES_DIR / "go-mcp.yaml").read_text(encoding="utf-8"))
    first, *rest = doc["rules"]
    assert len(rest) == 2
    for rule in rest:
        assert rule["pattern-sources"] == first["pattern-sources"], rule["id"]
        assert rule["pattern-sanitizers"][:3] == first["pattern-sanitizers"][:3], rule["id"]


def test_no_go_rule_treats_an_index_expression_as_a_check() -> None:
    """`$ALLOW[...]` as a sanitizer also clears `strings.Split(arg, ",")[0]`, the caller's own input."""
    import yaml

    doc = yaml.safe_load((SEMGREP_RULES_DIR / "go-mcp.yaml").read_text(encoding="utf-8"))
    for rule in doc["rules"]:
        assert {"pattern": "$ALLOW[...]"} not in rule["pattern-sanitizers"], rule["id"]
