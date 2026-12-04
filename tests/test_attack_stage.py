"""Attack-stage ordering: a check declares where an attacker meets it, and findings of the SAME
severity are presented in that order. Ordering only: severity, the gate, fingerprints and finding
content must not move. Which findings a capped view keeps does move, and is pinned below."""
from __future__ import annotations

import json

from agentsec.checkmeta import ATTACK_STAGE_ORDER, UNCLASSIFIED_STAGE
from agentsec.cli import _gating
from agentsec.findings import Finding, sort_findings, to_markdown, to_sarif
from agentsec.registry import ALL_CHECKS, check_meta

# One declared guard per stage, plus an undeclared one and an id with no class at all.
_EXPOSURE = "debug-route-exposed"
_CREDENTIALS = "client-side-secret-literal"
_IDENTITY = "jwt-alg"
_BLAST = "k8s-privileged-container"


def _f(check_id: str, sev: str = "high", loc: str = "a.py:1") -> Finding:
    return Finding(check_id=check_id, severity=sev, title="t", location=loc)  # type: ignore[arg-type]


def _undeclared_id() -> str:
    return next(c.id for c in ALL_CHECKS if c.attack_stage == UNCLASSIFIED_STAGE)


def test_vocabulary_ends_with_unclassified() -> None:
    assert ATTACK_STAGE_ORDER[-1] == UNCLASSIFIED_STAGE == "unclassified"
    assert len(set(ATTACK_STAGE_ORDER)) == len(ATTACK_STAGE_ORDER)


def test_starter_ids_declare_the_expected_stage() -> None:
    for cid, stage in (
        (_EXPOSURE, "exposure"), (_CREDENTIALS, "credentials"),
        (_IDENTITY, "identity"), (_BLAST, "blast_radius"),
    ):
        meta = check_meta(cid)
        assert meta is not None and meta.attack_stage == stage, cid


def test_same_severity_follows_attacker_order() -> None:
    shuffled = [_f(_BLAST), _f(_IDENTITY), _f(_CREDENTIALS), _f(_EXPOSURE)]
    got = [f.check_id for f in sort_findings(shuffled)]
    assert got == [_EXPOSURE, _CREDENTIALS, _IDENTITY, _BLAST]


def test_severity_always_wins_over_stage() -> None:
    findings = [_f(_EXPOSURE, "medium"), _f(_BLAST, "critical"), _f(_CREDENTIALS, "high")]
    assert [f.severity for f in sort_findings(findings)] == ["critical", "high", "medium"]


def test_unclassified_and_unregistered_sort_last_within_a_severity() -> None:
    plain = _undeclared_id()
    findings = [_f("sarif:some-tool"), _f(plain), _f(_BLAST), _f(_EXPOSURE)]
    got = [f.check_id for f in sort_findings(findings)]
    assert got[:2] == [_EXPOSURE, _BLAST]
    assert set(got[2:]) == {plain, "sarif:some-tool"}


def test_order_within_a_stage_is_the_existing_order() -> None:
    a, b = _f(_IDENTITY, loc="z.py:1"), _f(_IDENTITY, loc="a.py:9")
    other = "jwt-claims-validated"
    assert check_meta(other).attack_stage == "identity"  # type: ignore[union-attr]
    c = _f(other, loc="a.py:1")
    got = sort_findings([a, c, b])
    assert [(f.check_id, f.location) for f in got] == sorted(
        [(f.check_id, f.location) for f in got]
    )
    assert sort_findings(list(reversed(got))) == got  # deterministic regardless of input order


def test_ordering_is_the_only_observable_change() -> None:
    findings = [_f(_BLAST, "high", "k.yaml:3"), _f(_EXPOSURE, "high", "d.py:7"),
                _f(_CREDENTIALS, "medium", "c.js:2"), _f(_undeclared_id(), "low", "x.py:1")]
    ordered = sort_findings(findings)
    # Same findings, none mutated: severity, fingerprints and the gate verdict are order-blind.
    assert sorted(f.fingerprint() for f in ordered) == sorted(f.fingerprint() for f in findings)
    assert {(f.check_id, f.severity) for f in ordered} == {(f.check_id, f.severity) for f in findings}
    assert {f.check_id for f in _gating(ordered)} == {f.check_id for f in _gating(findings)}
    sev_by_rule = {r["ruleId"]: r["level"] for r in to_sarif(ordered)["runs"][0]["results"]}
    sev_by_rule_in = {r["ruleId"]: r["level"] for r in to_sarif(findings)["runs"][0]["results"]}
    assert sev_by_rule == sev_by_rule_in
    # Reports list the same set of findings, only in a different order.
    assert json.dumps(sorted(r["ruleId"] for r in to_sarif(findings)["runs"][0]["results"])) == json.dumps(
        sorted(r["ruleId"] for r in to_sarif(ordered)["runs"][0]["results"])
    )
    md = to_markdown(findings)
    assert md.index("d.py:7") < md.index("k.yaml:3")  # exposure before blast radius, both high


# --- The stage also decides which findings survive a cap (#1240 review M1) ---------------------
# Within one severity the stage replaces the alphabetical (check id) tie-break, so every view that
# keeps only the first N findings can keep a different finding than it did before. The full set,
# the severities and the gate do not move; WHICH finding a capped view shows does. These pins say
# so on purpose: the alphabetical order would keep `client-side-secret-literal` (or the undeclared
# `acp-vulnerabilities`), the attacker order keeps the exposure finding first.


def _titled(check_id: str) -> Finding:
    return Finding(
        check_id=check_id, severity="high", title=f"title-{check_id}",  # type: ignore[arg-type]
        location="app/main.py:1", message=f"msg-{check_id}",
    )


def test_top_one_annotation_keeps_the_earliest_stage_not_the_first_id() -> None:
    from agentsec.findings import to_github_annotations

    # Alphabetically `client-side-secret-literal` < `debug-route-exposed`; by stage, exposure wins.
    assert _CREDENTIALS < _EXPOSURE
    lines = to_github_annotations([_titled(_CREDENTIALS), _titled(_EXPOSURE)], top=1)
    assert len(lines) == 1
    assert f"[{_EXPOSURE}]" in lines[0] and _CREDENTIALS not in lines[0]


def test_markdown_top_one_keeps_the_earliest_stage_not_the_first_id() -> None:
    md = to_markdown([_titled(_CREDENTIALS), _titled(_EXPOSURE)], top=1)
    details = md.split("### Findings", 1)[1]
    assert f"title-{_EXPOSURE}" in details
    assert f"title-{_CREDENTIALS}" not in details


def test_summary_fix_first_top_three_follows_stage_order() -> None:
    from agentsec.findings import to_human_summary

    undeclared = "acp-vulnerabilities"
    meta = check_meta(undeclared)
    assert meta is not None and meta.attack_stage == UNCLASSIFIED_STAGE
    # Alphabetical top 3 would be acp, client-side, debug; the stage order keeps the three named stages.
    ids = [undeclared, _BLAST, _IDENTITY, _CREDENTIALS, _EXPOSURE]
    summary = to_human_summary([_titled(c) for c in ids])
    first = summary.split("## Fix these first", 1)[1].split("\n\n", 1)[0]
    kept = [c for c in ids if f"title-{c}" in first]
    assert sorted(kept) == sorted([_EXPOSURE, _CREDENTIALS, _IDENTITY]), first
