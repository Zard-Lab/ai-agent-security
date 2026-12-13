"""Acceptance fixture: one benign, deliberately misconfigured app, audited end to end.

The fixture (`tests/fixtures/acceptance_attack_stages/`) plants one mistake per attack stage, each
next to its safe twin: an internal debug route on the public app (exposure), a provider key in
client JavaScript (credentials), a JWT decoded with signature checks off (identity), and a
privileged container (blast radius). Misconfiguration text only; every value is fake.

What this pins, through the real detect -> select -> run -> report pipeline and not a unit call:
the audit reports a finding in every one of the four stages, the safe twins stay silent, and the
report lists same-severity findings in the order an attacker meets them.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from agentsec.audit import AuditResult, audit
from agentsec.checkmeta import ATTACK_STAGE_ORDER, UNCLASSIFIED_STAGE
from agentsec.findings import Finding, sort_findings, to_markdown
from agentsec.registry import check_meta

FIX = Path(__file__).resolve().parent / "fixtures" / "acceptance_attack_stages"

# The planted mistake for each stage: (rule, file) it must surface as.
_PLANTS = {
    "exposure": ("debug-route-exposed/debug-or-internal-path-segment", "backend/app/main.py"),
    "credentials": ("client-side-secret-literal/hardcoded-api-key-literal", "frontend/src/api.js"),
    "identity": ("jwt-claims-validated/verify-disabled", "backend/app/main.py"),
    "blast_radius": ("docker-privileged-flags/privileged-or-host-namespace", "docker-compose.yml"),
}


@pytest.fixture(scope="module")
def result() -> AuditResult:
    return audit(FIX, run_scanners=False)


def _stage(f: Finding) -> str:
    meta = check_meta(f.check_id)
    return meta.attack_stage if meta is not None else UNCLASSIFIED_STAGE


def _path(f: Finding) -> str:
    return f.location.replace("\\", "/").split(":")[0]


def test_every_attack_stage_is_reported(result: AuditResult) -> None:
    stages = {_stage(f) for f in result.findings}
    assert set(ATTACK_STAGE_ORDER) - {UNCLASSIFIED_STAGE} <= stages


@pytest.mark.parametrize("stage", sorted(_PLANTS))
def test_each_planted_mistake_surfaces_in_its_stage(result: AuditResult, stage: str) -> None:
    rule, path = _PLANTS[stage]
    hits = [f for f in result.findings if f.rule == rule]
    # Exactly one: the safe twin beside each plant must stay silent.
    assert [(_path(f), _stage(f)) for f in hits] == [(path, stage)]


def test_safe_twins_stay_silent(result: AuditResult) -> None:
    # The pinned-algorithm decode, the loopback-bound api port and the backend-proxied fetch are
    # the benign neighbours; nothing fires on their lines.
    lines = {f.location.replace("\\", "/") for f in result.findings}
    assert not any(loc.startswith("backend/app/main.py:25") for loc in lines)
    assert not any(loc.startswith("frontend/src/api.js:6") for loc in lines)
    port_rules = {f.rule for f in result.findings if "port" in f.rule}
    assert port_rules == set(), "the api service is bound to 127.0.0.1 and must not read as published"


def test_same_severity_findings_follow_the_attackers_order(result: AuditResult) -> None:
    ordered = sort_findings(list(result.findings))
    high_staged = [_stage(f) for f in ordered if f.severity == "high" and _stage(f) != UNCLASSIFIED_STAGE]
    assert high_staged == ["credentials", "identity", "blast_radius"]
    # Undeclared checks of the same severity sort after every declared stage.
    highs = [_stage(f) for f in ordered if f.severity == "high"]
    first_unclassified = highs.index(UNCLASSIFIED_STAGE)
    assert highs[:first_unclassified] == high_staged
    assert all(s == UNCLASSIFIED_STAGE for s in highs[first_unclassified:])


def test_markdown_report_lists_the_plants_in_attack_order(result: AuditResult) -> None:
    # The per-finding list, not the summary table above it (that one is grouped by check).
    md = to_markdown(result.findings).split("### Findings", 1)[1]
    positions = [md.find(f"[{_PLANTS[s][0].split('/')[0]}]") for s in ("credentials", "identity", "blast_radius")]
    assert all(p >= 0 for p in positions), positions
    assert positions == sorted(positions)
