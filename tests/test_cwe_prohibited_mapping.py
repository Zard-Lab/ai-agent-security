"""No finding, SARIF tag, checklist item or guard doc may carry a CWE that MITRE marks
`Prohibited` for vulnerability mapping (deprecated entries and obsolete groupings).

The list is data (`tests/fixtures/cwe_prohibited_for_mapping.json`): extend it when a CWE release
prohibits another id, and every surface below is checked against it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from .conftest import SharedAudit

_REPO = Path(__file__).resolve().parent.parent
_PROHIBITED = frozenset(json.loads((Path(__file__).parent / "fixtures" / "cwe_prohibited_for_mapping.json").read_text(encoding="utf-8"))["ids"])
_CWE_ANY = re.compile(r"CWE[-:]\d+")


def _hits(text: str) -> list[str]:
    return sorted({m.replace(":", "-") for m in _CWE_ANY.findall(text)} & _PROHIBITED)


def test_prohibited_list_is_well_formed() -> None:
    assert _PROHIBITED and all(re.fullmatch(r"CWE-\d+", i) for i in _PROHIBITED)


def test_checklist_has_no_prohibited_cwe() -> None:
    data = json.loads((_REPO / "agentsec" / "checklist" / "checklist.json").read_text(encoding="utf-8"))
    assert _hits(json.dumps(data)) == []


def test_guard_sources_and_wiki_have_no_prohibited_cwe() -> None:
    bad = [
        f"{p.relative_to(_REPO)}: {h}"
        for p in [*(_REPO / "agentsec").rglob("*.py"), *(_REPO / "wiki" / "guards").glob("*.md")]
        if (h := _hits(p.read_text(encoding="utf-8")))
    ]
    assert not bad, "prohibited-for-mapping CWE ids found:\n" + "\n".join(bad)


@pytest.mark.slow
def test_no_emitted_finding_or_sarif_carries_prohibited_cwe(canary_audit: SharedAudit) -> None:
    result = canary_audit.load()
    emitted = {s for f in result.findings for s in f.standards}
    assert not (emitted & _PROHIBITED)
