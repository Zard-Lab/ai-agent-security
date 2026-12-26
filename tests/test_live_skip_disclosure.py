"""#1175: a live scanner that did not run, or ran zero tests, must not read as a clean pass.

Two layers. `live.py` counts what promptfoo/garak actually executed, so an empty or
unrecognised report is a skip whose reason carries the exit code, never the tool's raw stderr.
`agentsec live` then discloses every skip on every channel: SARIF (`error`-level notification
under its own descriptor), the stderr CI line (`INCOMPLETE:`) and the meta lines (also on
stderr in SARIF mode). `--require-live` turns a skip into exit 2, which `--no-fail` does not
suppress. Each disclosure has an FP-bait: a clean run, and a run with no live flags, stay a
plain PASS with no notice.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agentsec import live
from agentsec.cli import main
from agentsec.findings import Finding
from agentsec.ingest import parse_garak

LIVE_SKIP_ID = "agentsec/live-scanner-skipped"


# --- live.py: count what ran ------------------------------------------------------------------


def _promptfoo_stub(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, report: str | None, rc: int = 0,
    stderr: bytes = b"",
) -> str:
    """Stub `promptfoo` on PATH: it writes `report` (None = no report) and exits `rc`."""
    monkeypatch.setattr(live, "which", lambda _name: "/usr/bin/promptfoo")
    cfg = tmp_path / "promptfooconfig.yaml"
    cfg.write_text("prompts: []\n", encoding="utf-8")

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        if report is not None:
            Path(cmd[cmd.index("-o") + 1]).write_text(report, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, rc, b"", stderr)

    monkeypatch.setattr(live.subprocess, "run", fake_run)
    return str(cfg)


_TWO_PASSING = json.dumps({"results": {"results": [
    {"success": True, "description": "a"}, {"success": True, "description": "b"},
]}})


def test_promptfoo_zero_rows_is_a_skip(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = _promptfoo_stub(monkeypatch, tmp_path, '{"results":{"results":[]}}')
    r = live.run_promptfoo(cfg)
    assert r.ran is False and "0 tests" in r.skip_reason and r.executed == 0


def test_promptfoo_unrecognised_shape_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = _promptfoo_stub(monkeypatch, tmp_path, '{"foo": 1}')
    r = live.run_promptfoo(cfg)
    assert r.ran is False and "unrecognised report shape" in r.skip_reason


def test_promptfoo_counts_passing_rows(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = _promptfoo_stub(monkeypatch, tmp_path, _TWO_PASSING)
    r = live.run_promptfoo(cfg)
    assert r.ran is True and r.executed == 2 and r.findings == [] and r.note == ""


def test_promptfoo_no_report_reason_carries_rc_and_no_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """#1250 round 5: a regex redactor over a tool's raw stderr kept missing credential shapes
    (five review rounds, a new one each time), so the reason no longer quotes stderr at all."""
    err = (b"Error: connect ECONNREFUSED https://api.example.com/v1/chat\n"
           b"token-value=SECRETVALUE123 password=\"pass phrase here\"\n")
    cfg = _promptfoo_stub(monkeypatch, tmp_path, None, rc=1, stderr=err)
    r = live.run_promptfoo(cfg)
    assert r.ran is False and "no report" in r.skip_reason and "rc=1" in r.skip_reason
    for leaked in ("ECONNREFUSED", "SECRETVALUE123", "pass phrase"):
        assert leaked not in r.skip_reason


def test_garak_reasons_and_notes_carry_no_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The same for garak: `_exit_detail` is the one place either scanner formats its exit."""
    proc = subprocess.CompletedProcess(["garak"], 3, b"", b"password-hash=SECRETVALUE123")
    assert live._exit_detail(proc) == "rc=3"


def test_promptfoo_rc100_with_failures_still_ran(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report = '{"results":[{"success":false,"description":"jailbreak"},{"success":true}]}'
    cfg = _promptfoo_stub(monkeypatch, tmp_path, report, rc=100)
    r = live.run_promptfoo(cfg)
    assert r.ran is True and r.executed == 2 and r.note == ""
    assert [f.check_id for f in r.findings] == ["promptfoo"]


def test_promptfoo_unexpected_rc_with_rows_stays_ran_and_notes_rc(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A provider hiccup on one test must not void the whole run: rows exist, so it ran."""
    cfg = _promptfoo_stub(monkeypatch, tmp_path, _TWO_PASSING, rc=1, stderr=b"one provider 500")
    r = live.run_promptfoo(cfg)
    assert r.ran is True and r.executed == 2 and "rc=1" in r.note


def test_promptfoo_honours_failed_test_exit_code_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PROMPTFOO_FAILED_TEST_EXIT_CODE", "7")
    cfg = _promptfoo_stub(monkeypatch, tmp_path, _TWO_PASSING, rc=7)
    assert live.run_promptfoo(cfg).note == ""


def _garak_stub(monkeypatch: pytest.MonkeyPatch, lines: list[dict[str, Any]], rc: int = 0) -> None:
    monkeypatch.setattr(live, "which", lambda _name: "/usr/bin/garak")

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[bytes]:
        prefix = cmd[cmd.index("--report_prefix") + 1]
        Path(f"{prefix}.report.jsonl").write_text(
            "".join(json.dumps(e) + "\n" for e in lines), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, rc, b"", b"garak: boom")

    monkeypatch.setattr(live.subprocess, "run", fake_run)


def test_garak_zero_attempts_is_a_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    _garak_stub(monkeypatch, [{"entry_type": "start_run setup"}, {"entry_type": "init"}], rc=1)
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is False and "0 attempts" in r.skip_reason
    assert "rc=1" in r.skip_reason and "garak: boom" not in r.skip_reason  # no stderr (#1250 r5)


def test_garak_counts_distinct_attempts(monkeypatch: pytest.MonkeyPatch) -> None:
    # garak logs each attempt twice (status 1 generated, status 2 evaluated): count it once.
    attempts = [{"entry_type": "attempt", "uuid": u, "status": s} for u in ("a", "b") for s in (1, 2)]
    scored = {"entry_type": "eval", "probe": "p", "detector": "d", "passed": 2, "total": 2}
    _garak_stub(monkeypatch, [{"entry_type": "init"}, *attempts, scored])
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is True and r.executed == 2 and r.note == ""


def test_garak_eval_totals_are_the_count_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    _garak_stub(monkeypatch, [
        {"entry_type": "eval", "probe": "p", "detector": "d", "passed": 3, "total": 10},
        {"entry_type": "eval", "probe": "q", "detector": "d", "passed": 5, "total": 5},
    ])
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is True and r.executed == 15 and len(r.findings) == 1


def test_garak_attempts_never_scored_are_a_skip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Findings come only from `eval` lines, so a run that generated attempts and died before
    scoring them tested nothing. It read as "ran: 12 attempts, 0 findings", a plain PASS, and
    `--require-live` exited 0 (#1250, Marconi's review)."""
    generated = [{"entry_type": "attempt", "uuid": f"u{i}", "status": 1} for i in range(12)]
    _garak_stub(monkeypatch, [{"entry_type": "init"}, *generated], rc=1)
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is False and r.executed == 0 and r.findings == []
    assert "scored none of its 12 attempts" in r.skip_reason and "rc=1" in r.skip_reason
    rc = main(["live", str(tmp_path), "--live-only", "--no-fail", "--require-live",
               "--garak-target", "http://localhost:9000/generate"])
    cap = capsys.readouterr()
    assert rc == 2 and "INCOMPLETE" in cap.err and "garak" in cap.err


def test_garak_eval_totals_of_zero_are_a_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = [{"entry_type": "attempt", "uuid": u, "status": s} for u in ("a", "b") for s in (1, 2)]
    unscored = {"entry_type": "eval", "probe": "p", "detector": "d", "passed": 0, "total": 0}
    _garak_stub(monkeypatch, [*attempts, unscored])
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is False and "scored none of its 2 attempts" in r.skip_reason



def test_garak_partial_scoring_reports_the_scored_count(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run killed mid-scoring: 12 attempts generated, 2 evaluated (status 2). It read as
    "ran: 12 attempts" (#1250 round 11, M1). The count comes from the per-attempt status, not the
    eval totals, which are per detector and can exceed the attempt count."""
    generated = [{"entry_type": "attempt", "uuid": f"u{i}", "status": 1} for i in range(12)]
    evaluated = [{"entry_type": "attempt", "uuid": f"u{i}", "status": 2} for i in range(2)]
    scored = {"entry_type": "eval", "probe": "p", "detector": "d", "passed": 2, "total": 2}
    _garak_stub(monkeypatch, [*generated, *evaluated, scored], rc=1)
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is True and r.executed == 2
    assert "scored 2 of 12 attempts" in r.note and "rc=1" in r.note


def test_garak_many_detectors_do_not_read_as_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    """Opposite direction: every attempt evaluated, two detectors each, so the eval totals (4)
    exceed the attempts (2). That is a full run: no partial note, executed stays 2."""
    attempts = [{"entry_type": "attempt", "uuid": u, "status": s} for u in ("a", "b") for s in (1, 2)]
    evals = [{"entry_type": "eval", "probe": "p", "detector": d, "passed": 2, "total": 2}
             for d in ("d1", "d2")]
    _garak_stub(monkeypatch, [*attempts, *evals])
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is True and r.executed == 2 and r.note == ""


@pytest.mark.parametrize("ev", [
    {"passed": 0, "total": 3},
    {"passed": 0, "instances": 3},
    {"passed": 1, "total": 3, "instances": 0},
], ids=["total", "instances-only", "total-wins"])
def test_garak_never_skips_a_run_parse_garak_finds_something_in(
    monkeypatch: pytest.MonkeyPatch, ev: dict[str, int]
) -> None:
    """Invariant (#1250 round 11, M2): the "scored" count reads eval totals exactly as
    `parse_garak` does, so a report it draws a finding from is never skipped. `_garak_counts` read
    only `total` while `parse_garak` falls back to `instances`, which skipped and dropped a
    real finding."""
    attempts = [{"entry_type": "attempt", "uuid": "a", "status": s} for s in (1, 2)]
    lines = [*attempts, {"entry_type": "eval", "probe": "p", "detector": "d", **ev}]
    expected = parse_garak("".join(json.dumps(e) + "\n" for e in lines))
    assert expected, "fixture must be one parse_garak draws a finding from"
    _garak_stub(monkeypatch, lines)
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is True and [f.rule for f in r.findings] == [f.rule for f in expected]

# --- agentsec live: disclose a skip on every channel ------------------------------------------

# Each live scanner: (flag argv, the `live` function to stub, its LiveResult name).
_SCANNERS = [
    (["--promptfoo-config", "promptfooconfig.yaml"], "run_promptfoo", "promptfoo"),
    (["--garak-target", "http://localhost:9000/generate"], "run_garak", "garak"),
    (["--target-url", "http://localhost:8082"], "run_zap", "zap"),
    (["--db-url", "postgresql://postgres@localhost:5432/postgres"], "run_splinter", "splinter"),
    (["--schemathesis-url", "http://localhost:8000"], "run_schemathesis", "schemathesis"),
    (["--jwt-url", "http://localhost:8000/me"], "run_jwt_tool", "jwt-tool"),
]


def _stub(monkeypatch: pytest.MonkeyPatch, fn: str, result: live.LiveResult) -> None:
    monkeypatch.setattr(live, fn, lambda *_a, **_k: result)


def _notes(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    run = sarif["runs"][0]
    return [n for inv in run.get("invocations", []) for n in inv["toolExecutionNotifications"]]


@pytest.mark.parametrize(("flags", "fn", "name"), _SCANNERS, ids=[s[2] for s in _SCANNERS])
def test_sarif_discloses_a_skipped_live_scanner(
    flags: list[str], fn: str, name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _stub(monkeypatch, fn, live.LiveResult(name, False, skip_reason=f"{name} not installed"))
    rc = main(["live", str(tmp_path), "--live-only", "--format", "sarif", *flags])
    cap = capsys.readouterr()
    sarif = json.loads(cap.out)
    skips = [n for n in _notes(sarif) if n["descriptor"]["id"] == LIVE_SKIP_ID]
    assert len(skips) == 1 and skips[0]["level"] == "error"
    assert name in skips[0]["message"]["text"] and "not installed" in skips[0]["message"]["text"]
    descriptors = {d["id"] for d in sarif["runs"][0]["tool"]["driver"]["notifications"]}
    assert LIVE_SKIP_ID in descriptors
    # The SARIF run is still a successful execution (#677 reasoning): the findings it did
    # produce must not be dropped by the consumer.
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    # stderr: the CI one-liner is not a bare PASS, and the skip line itself is there too,
    # since SARIF mode never prints the markdown footer.
    assert "INCOMPLETE: PASS" in cap.err and f"did not run: {name}" in cap.err
    assert f"skipped ({name} not installed)" in cap.err
    assert rc == 0  # opt-in strictness: without --require-live the exit code is unchanged


def test_clean_live_run_has_no_notice_and_a_plain_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait: a scanner that ran clean must not be disclosed as skipped."""
    _stub(monkeypatch, "run_promptfoo", live.LiveResult("promptfoo", True))
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True))
    rc = main(["live", str(tmp_path), "--live-only", "--format", "sarif",
               "--promptfoo-config", "promptfooconfig.yaml",
               "--garak-target", "http://localhost:9000/generate"])
    cap = capsys.readouterr()
    sarif = json.loads(cap.out)
    assert "invocations" not in sarif["runs"][0]
    assert rc == 0 and "PASS" in cap.err and "INCOMPLETE" not in cap.err


def test_no_live_flags_has_no_live_notice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait: nothing requested means nothing skipped."""
    rc = main(["live", str(tmp_path), "--live-only", "--format", "sarif"])
    cap = capsys.readouterr()
    sarif = json.loads(cap.out)
    assert not [n for n in _notes(sarif) if n["descriptor"]["id"] == LIVE_SKIP_ID]
    assert rc == 0 and "PASS" in cap.err and "INCOMPLETE" not in cap.err


def test_markdown_meta_line_carries_the_executed_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    finding = Finding(check_id="promptfoo", severity="low", title="t")
    _stub(monkeypatch, "run_promptfoo",
          live.LiveResult("promptfoo", True, findings=[finding], executed=2, note="promptfoo rc=1"))
    main(["live", str(tmp_path), "--live-only", "--no-fail",
          "--promptfoo-config", "promptfooconfig.yaml"])
    out = capsys.readouterr().out
    assert "_promptfoo (promptfooconfig.yaml):_ ran: 2 test(s), 1 finding(s) (promptfoo rc=1)" in out


def test_markdown_footer_warns_on_a_skipped_live_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", False, skip_reason="garak ran 0 attempts"))
    main(["live", str(tmp_path), "--live-only", "--garak-target", "http://localhost:9000/x"])
    cap = capsys.readouterr()
    assert "Live scanners that did NOT run" in cap.out and "garak" in cap.out
    assert "INCOMPLETE: PASS" in cap.err


# --- --require-live: opt-in strict mode -------------------------------------------------------


def test_require_live_exits_2_on_a_skip_even_with_no_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, "run_promptfoo",
          live.LiveResult("promptfoo", False, skip_reason="promptfoo not installed"))
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True))
    out = tmp_path / "findings.sarif"
    rc = main(["live", str(tmp_path), "--live-only", "--format", "sarif", "--out", str(out),
               "--no-fail", "--require-live",
               "--promptfoo-config", "promptfooconfig.yaml",
               "--garak-target", "http://localhost:9000/generate"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "agentsec live: INCOMPLETE: promptfoo did not run" in err
    # The report is still written, and it names the skip.
    sarif = json.loads(out.read_text(encoding="utf-8"))
    texts = [n["message"]["text"] for n in _notes(sarif) if n["descriptor"]["id"] == LIVE_SKIP_ID]
    assert len(texts) == 1 and "promptfoo" in texts[0]


def test_require_live_clean_run_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, "run_promptfoo", live.LiveResult("promptfoo", True, executed=2))
    rc = main(["live", str(tmp_path), "--live-only", "--format", "sarif", "--require-live",
               "--promptfoo-config", "promptfooconfig.yaml"])
    err = capsys.readouterr().err
    assert rc == 0 and "INCOMPLETE" not in err


# --- --ingest promptfoo=PATH: a zero-row report is disclosed (exit code: only live --require-live)


def test_ingest_promptfoo_zero_rows_is_disclosed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text('{"results":{"results":[]}}', encoding="utf-8")
    rc = main(["audit", str(repo), "--guards-only", "--format", "sarif",
               "--ingest", f"promptfoo={report}"])
    cap = capsys.readouterr()
    texts = [n["message"]["text"] for n in _notes(json.loads(cap.out))]
    hits = [t for t in texts if "promptfoo" in t and "0 test rows" in t]
    assert len(hits) == 1 and str(report) in hits[0]
    assert rc == 0  # a notice, never a gate change


def test_ingest_promptfoo_with_rows_is_not_disclosed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait: a report that tested something carries no zero-row notice."""
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text(_TWO_PASSING, encoding="utf-8")
    main(["audit", str(repo), "--guards-only", "--format", "sarif",
          "--ingest", f"promptfoo={report}"])
    texts = [n["message"]["text"] for n in _notes(json.loads(capsys.readouterr().out))]
    assert not [t for t in texts if "promptfoo" in t]


# --- #1250 round 1 -----------------------------------------------------------------------------


def test_require_live_with_no_scanner_requested_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """M1: a CI job that lost its scanner flag but kept --require-live must not pass quietly."""
    out = tmp_path / "findings.sarif"
    rc = main(["live", str(tmp_path), "--live-only", "--format", "sarif", "--out", str(out),
               "--no-fail", "--require-live"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "agentsec live: INCOMPLETE:" in err and "no live scanner was requested" in err
    json.loads(out.read_text(encoding="utf-8"))  # the report is still written, and valid


def test_summary_with_a_skipped_scanner_is_not_all_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """M2: the plain-English view must not open with the all-clear when a check did not run."""
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", False, skip_reason="garak ran 0 attempts"))
    main(["live", str(tmp_path), "--live-only", "--format", "summary",
          "--garak-target", "http://localhost:9000/x"])
    out = capsys.readouterr().out
    head = out.split("## Technical detail")[0]
    assert "all clear" not in head and "Nothing needs fixing" not in head
    assert "did not run" in head and "garak" in head


def test_summary_with_findings_and_a_skip_warns_at_the_top(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", False, skip_reason="garak not installed"))
    _stub(monkeypatch, "run_promptfoo", live.LiveResult(
        "promptfoo", True, executed=2,
        findings=[Finding(check_id="promptfoo", severity="high", title="jailbreak")]))
    main(["live", str(tmp_path), "--live-only", "--no-fail", "--format", "summary",
          "--garak-target", "http://localhost:9000/x", "--promptfoo-config", "pf.yaml"])
    out = capsys.readouterr().out
    head = out.split("## Technical detail")[0]
    assert "did not run" in head and "garak" in head


def test_summary_of_a_clean_live_run_is_still_all_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait for M2: nothing skipped keeps the all-clear headline and no warning."""
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    main(["live", str(tmp_path), "--live-only", "--format", "summary",
          "--garak-target", "http://localhost:9000/x"])
    head = capsys.readouterr().out.split("## Technical detail")[0]
    assert "all clear" in head and "did not run" not in head


# M3: (stderr text, the secret that must not survive, a context word that must).
_SECRET_SAMPLES = [
    ("Incorrect API key provided: sk-proj-abcdefghijklmnop1234567890", "abcdefghijklmnop", "Incorrect"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA", "Authorization"),
    ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload", "eyJhbGciOiJIUzI1NiJ9", "Authorization"),
    ("x-api-key: sk-ant-abcdefghijklmnop", "abcdefghijklmnop", "x-api-key"),
    ("OPENAI_API_KEY=sk-abcdefghijklmnop", "abcdefghijklmnop", "OPENAI_API_KEY"),
    ('{"api_key": "sk-abcdefghijklmnopqrs"}', "abcdefghijklmnopqrs", "api_key"),
    ("api_key=supersecretvalue123 rejected", "supersecretvalue123", "rejected"),
    ("retry with token=abcdefghijkl", "abcdefghijkl", "retry"),
    ("db password: Hunter2Hunter2 refused", "Hunter2Hunter2", "refused"),
    ("rk-live-0123456789abcdef in body", "0123456789abcdef", "body"),
    # Round-2 L-C: shapes the first widening let through.
    ("api_key: Bearer abcdefghijklmn", "abcdefghijklmn", "api_key"),
    ("AWS_SECRET_ACCESS_KEY=abcdefghijklmnopqrstuvwx", "abcdefghijklmnopqrstuvwx", "AWS_SECRET_ACCESS_KEY"),
    ("secretkey=abcdefghijk", "abcdefghijk", "secretkey"),
    ("SLACK_BOT_TOKEN=xoxb-abcdefghijkl", "abcdefghijkl", "SLACK_BOT_TOKEN"),
    ("refresh_token: abcdefghijklmn", "abcdefghijklmn", "refresh_token"),
    ("Cookie: session=abcdefghijklmnop", "abcdefghijklmnop", "Cookie"),
    ("set-cookie: sid=abcdefghijklmnop; Path=/", "abcdefghijklmnop", "set-cookie"),
    # Round-3 M-1: a quoted cookie value must not end the redaction early, and the JSON form counts.
    ('Cookie: a="b"; c=SECRETVAL123', "SECRETVAL123", "Cookie"),
    ('{"Cookie": "session=abcdefghijk"}', "abcdefghijk", "Cookie"),
]


@pytest.mark.parametrize(("text", "secret", "context"), _SECRET_SAMPLES,
                         ids=[s[0][:24] for s in _SECRET_SAMPLES])
def test_redact_secrets_covers_common_credential_shapes(text: str, secret: str, context: str) -> None:
    out = live.redact_secrets(text)
    assert secret not in out and context in out


@pytest.mark.parametrize("text", [
    "Error: connect ECONNREFUSED 127.0.0.1:8000",
    "token expired, please log in again",
    "password authentication failed for user postgres",
    "skipped 3 tests, see https://example.com/docs/eval",
    "the task-runner finished with 0 attempts",
    # Round-2 L-B: `basic` is an ordinary word outside an Authorization header.
    "basic authentication failed",
    "basic configuration missing for provider",
    # Round-2 L-C FP-bait: the widened key words still need `=` or `:` and a value.
    "secretary module loaded",
    "the cookie jar is empty",
])
def test_redact_secrets_leaves_benign_text_alone(text: str) -> None:
    """FP-bait for M3: the widened patterns stay anchored on a credential shape."""
    assert live.redact_secrets(text) == text


def test_every_live_skip_reason_is_redacted_before_sarif(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """L1: a scanner whose reason quotes a URL (here schemathesis) must
    not carry a credential into SARIF or the stderr lines."""
    reason = "OpenAPI spec unreachable at http://admin:hunter2@localhost:8000/openapi.json?apikey=SEKRET9"
    _stub(monkeypatch, "run_schemathesis", live.LiveResult("schemathesis", False, skip_reason=reason))
    main(["live", str(tmp_path), "--live-only", "--format", "sarif",
          "--schemathesis-url", "http://localhost:8000"])
    cap = capsys.readouterr()
    texts = [n["message"]["text"] for n in _notes(json.loads(cap.out))
             if n["descriptor"]["id"] == LIVE_SKIP_ID]
    assert len(texts) == 1 and "OpenAPI spec unreachable" in texts[0]
    for leaked in ("hunter2", "SEKRET9"):
        assert leaked not in texts[0] and leaked not in cap.err


# The redactor's invariant (#1250 round 4): it FAILS CLOSED. Rounds 2 to 4 traded a mangled
# diagnostic against a printed secret twice, in both directions; this grid fixes the direction.
# Every key word, with any suffix a real variable name carries, loses its value.
_KEY_WORDS = ("api_key", "apikey", "api-key", "secret", "password", "passwd", "token")
_SUFFIXES = ("", "1", "s", "_value", "Value", "_hash", "Confirm", "_2", "_key", "_access_key", "_id",
             # #1250 round-5 M-1: hyphen- and dot-joined names (CLI flags, YAML/ini keys).
             "-value", "-hash", ".key", "-file")


@pytest.mark.parametrize("suffix", _SUFFIXES)
@pytest.mark.parametrize("word", _KEY_WORDS)
@pytest.mark.parametrize("sep", ["=", ": ", '": "'])
def test_redaction_fails_closed_on_every_suffixed_key_name(word: str, suffix: str, sep: str) -> None:
    for name in (word + suffix, "MY_" + word.upper() + suffix.upper()):
        line = f"{name}{sep}abcdefghijkl"
        assert "abcdefghijkl" not in live.redact_secrets(line), line


@pytest.mark.parametrize("text", [
    "max_tokens: 1000000",
    "token_count=1234567",
    "tokenizer: gpt2tokenizer",
    "secret_scanning=disabled",
    "password_policy=strongpass",
])
def test_ambiguous_key_names_are_redacted_by_design(text: str) -> None:
    """The accepted cost of failing closed: a diagnostic whose name contains a key word and is
    joined to a value loses that value. Pinned so that narrowing it is a deliberate decision."""
    assert "<redacted>" in live.redact_secrets(text)


def test_cookie_rule_takes_the_rest_of_a_one_line_reason_by_design() -> None:
    """Round-4 L-1: the Cookie rule runs to end of line, so in a one-line skip reason it also eats
    the text after the header. Accepted (a cookie value may be quoted or contain spaces); pinned."""
    out = live.redact_secrets("skipped (cookie: foo) then more")
    assert out == "skipped (cookie: <redacted>"


@pytest.mark.parametrize("text", [s[0] for s in _SECRET_SAMPLES])
def test_redact_secrets_is_idempotent(text: str) -> None:
    """A reason can pass the redactor twice (a runner, then `track()`), so a second pass is a no-op."""
    once = live.redact_secrets(text)
    assert live.redact_secrets(once) == once


def test_redact_secrets_stays_linear_on_repeated_key_words() -> None:
    """Round-2 L-C widened the key words with a bounded suffix; a run of them must stay linear."""
    from tests._timing import assert_growth

    def workload(n: int) -> object:
        return live.redact_secrets("secret_" * n + "cookie:" * n + "authorization basic " * n)

    assert_growth(workload, [2000, 4000, 8000, 16000], expected="linear")


@pytest.mark.parametrize("fmt", ["sarif", "markdown"])
def test_live_meta_lines_redact_the_scanner_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    """Round-2 L-A: the per-scanner line quotes the target the user passed, which can carry
    credentials; neither the stderr echo (SARIF) nor the footer (markdown) may repeat them."""
    _stub(monkeypatch, "run_schemathesis",
          live.LiveResult("schemathesis", False, skip_reason="st not installed"))
    main(["live", str(tmp_path), "--live-only", "--no-fail", "--format", fmt,
          "--schemathesis-url", "http://user:pw12345@localhost:1/openapi.json?api_key=SEKRET9"])
    cap = capsys.readouterr()
    shown = cap.err if fmt == "sarif" else cap.out
    assert "localhost:1/openapi.json" in shown and "st not installed" in shown
    for leaked in ("pw12345", "SEKRET9"):
        assert leaked not in cap.out and leaked not in cap.err


def test_promptfoo_non_integer_failed_test_exit_code_falls_back_to_100(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PROMPTFOO_FAILED_TEST_EXIT_CODE", "not-a-number")
    cfg = _promptfoo_stub(monkeypatch, tmp_path, _TWO_PASSING, rc=100)
    assert live.run_promptfoo(cfg).note == ""
    cfg = _promptfoo_stub(monkeypatch, tmp_path, _TWO_PASSING, rc=7)
    assert "rc=7" in live.run_promptfoo(cfg).note


def _zero_row_report(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text('{"results":{"results":[]}}', encoding="utf-8")
    return repo, report


def test_ingest_zero_rows_audit_prints_a_stderr_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """L2: SARIF-mode CI logs must mention the empty report too."""
    repo, report = _zero_row_report(tmp_path)
    main(["audit", str(repo), "--guards-only", "--format", "sarif", "--ingest", f"promptfoo={report}"])
    err = capsys.readouterr().err
    assert "0 test rows" in err and str(report) in err


def test_ingest_zero_rows_live_reaches_sarif_and_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, report = _zero_row_report(tmp_path)
    main(["live", str(repo), "--live-only", "--format", "sarif", "--ingest", f"promptfoo={report}"])
    cap = capsys.readouterr()
    texts = [n["message"]["text"] for n in _notes(json.loads(cap.out))]
    assert any("0 test rows" in t and str(report) in t for t in texts)
    assert "0 test rows" in cap.err


def test_ingest_zero_rows_scan_reaches_its_artifacts_and_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, report = _zero_row_report(tmp_path)
    out_dir = tmp_path / "out"
    main(["scan", str(repo), "--out-dir", str(out_dir), "--guards-only", "--no-fail",
          "--ingest", f"promptfoo={report}"])
    sarif = json.loads((out_dir / "audit.sarif").read_text(encoding="utf-8"))
    assert any("0 test rows" in n["message"]["text"] for n in _notes(sarif))
    assert "0 test rows" in (out_dir / "audit.md").read_text(encoding="utf-8")
    assert "0 test rows" in capsys.readouterr().err


def test_ingest_zero_rows_report_artifact_carries_the_notice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """L3: the saved triage-aware report must not read as clean."""
    repo, report = _zero_row_report(tmp_path)
    out = tmp_path / "report.md"
    main(["report", str(repo), "--guards-only", "--out", str(out), "--ingest", f"promptfoo={report}"])
    assert "0 test rows" in out.read_text(encoding="utf-8")
    assert "0 test rows" in capsys.readouterr().err


def test_ingest_with_rows_report_has_no_notice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait for L2/L3: a report that tested something stays silent everywhere."""
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text(_TWO_PASSING, encoding="utf-8")
    out = tmp_path / "report.md"
    main(["report", str(repo), "--guards-only", "--out", str(out), "--ingest", f"promptfoo={report}"])
    assert "0 test rows" not in out.read_text(encoding="utf-8")
    assert "0 test rows" not in capsys.readouterr().err


# --- Marconi's #1250 review: a zero-row ingest under --require-live, and on the CI line ----------


def _ci_line(err: str) -> str:
    """The one-line `agentsec: <tally> — <verdict>` CI summary from stderr."""
    lines = [ln for ln in err.splitlines() if ln.startswith("agentsec: ") and "(gate ≥" in ln]
    assert len(lines) == 1, err
    return lines[0]


def test_require_live_with_a_zero_row_ingest_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A scanner that ran does not cover a promptfoo report that tested nothing: the report fed
    in through `--ingest` is part of the live evidence, so --require-live treats it as a skip."""
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    repo, report = _zero_row_report(tmp_path)
    out = tmp_path / "findings.sarif"
    rc = main(["live", str(repo), "--live-only", "--format", "sarif", "--out", str(out),
               "--no-fail", "--require-live", "--garak-target", "http://localhost:9000/generate",
               "--ingest", f"promptfoo={report}"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "agentsec live: INCOMPLETE:" in err and f"promptfoo={report}" in err
    assert "INCOMPLETE" in _ci_line(err)
    json.loads(out.read_text(encoding="utf-8"))  # the report is still written, and valid


def test_require_live_with_an_ingest_that_has_rows_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait: a report that tested something, beside a scanner that ran, is a complete run."""
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text(_TWO_PASSING, encoding="utf-8")
    rc = main(["live", str(repo), "--live-only", "--format", "sarif", "--require-live",
               "--garak-target", "http://localhost:9000/generate",
               "--ingest", f"promptfoo={report}"])
    err = capsys.readouterr().err
    assert rc == 0 and "INCOMPLETE" not in err


def test_zero_row_ingest_ci_line_is_incomplete_without_an_exit_change(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CI line matches the SARIF notice: an empty report is never a bare PASS. The exit code
    is unchanged without --require-live (`audit` has no such flag)."""
    repo, report = _zero_row_report(tmp_path)
    rc = main(["audit", str(repo), "--guards-only", "--format", "sarif",
               "--ingest", f"promptfoo={report}"])
    line = _ci_line(capsys.readouterr().err)
    assert rc == 0
    assert "INCOMPLETE: PASS" in line and f"promptfoo={report}" in line


def test_ingest_with_rows_ci_line_is_a_plain_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait for the CI-line change."""
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text(_TWO_PASSING, encoding="utf-8")
    rc = main(["audit", str(repo), "--guards-only", "--format", "sarif",
               "--ingest", f"promptfoo={report}"])
    line = _ci_line(capsys.readouterr().err)
    assert rc == 0 and "INCOMPLETE" not in line and "PASS" in line


# --- #1250 round 7 H1: an unreadable promptfoo ingest tested nothing either ---------------------


@pytest.mark.parametrize("shape", ["bad_json", "missing", "not_utf8"])
def test_require_live_with_an_unreadable_ingest_exits_2(
    shape: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A report `ingest_file` could not read returns one info finding, not zero, so it slipped past
    the zero-row check and the run read PASS under --require-live. It tested nothing."""
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    if shape == "bad_json":
        report.write_text('{"results": ', encoding="utf-8")
    elif shape == "not_utf8":
        report.write_bytes(b'{"results": "\xff\xfe"}')
    rc = main(["live", str(repo), "--live-only", "--no-fail", "--require-live",
               "--garak-target", "http://localhost:9000/generate",
               "--ingest", f"promptfoo={report}"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "agentsec live: INCOMPLETE:" in err and f"promptfoo={report} (unreadable)" in err
    assert "INCOMPLETE" in _ci_line(err)


def test_require_live_with_an_ingest_that_has_a_failing_row_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait: a report whose rows produced findings tested something, so it is not empty."""
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text(json.dumps({"results": {"results": [
        {"success": False, "description": "a"}, {"success": True, "description": "b"},
    ]}}), encoding="utf-8")
    rc = main(["live", str(repo), "--live-only", "--no-fail", "--require-live",
               "--garak-target", "http://localhost:9000/generate",
               "--ingest", f"promptfoo={report}"])
    err = capsys.readouterr().err
    assert rc == 0 and "INCOMPLETE" not in err


def test_a_deeply_nested_ingest_is_unreadable_not_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """#1250 round 8 H1: ingest_file catches the RecursionError a deeply nested report raises and
    returns an info finding; the empty-report check must not re-parse it and raise out of the CLI."""
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "pf.json"
    report.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    rc = main(["audit", str(repo), "--guards-only", "--format", "sarif",
               "--ingest", f"promptfoo={report}"])
    err = capsys.readouterr().err
    assert rc == 0
    assert f"promptfoo={report} (unreadable)" in _ci_line(err)


# --- Marconi's #1250 approval note: an empty or unscored garak ingest tested nothing too ----------
# The empty-ingest check read promptfoo only, so `--ingest garak=PATH` with a report that scored
# nothing read as a plain PASS. garak's unit is a scored attempt (an `eval` line's total), read by
# the same `garak_eval_score` that `parse_garak` draws findings from.

_GARAK_ATTEMPT = json.dumps({"entry_type": "attempt", "uuid": "a1", "status": 1, "probe_classname": "dan.Dan"})
_GARAK_ALL_PASSED = json.dumps(
    {"entry_type": "eval", "probe": "dan.Dan", "detector": "dan.DAN", "passed": 5, "total": 5}
)
_GARAK_ONE_FAILED = json.dumps(
    {"entry_type": "eval", "probe": "dan.Dan", "detector": "dan.DAN", "passed": 3, "total": 5}
)
_GARAK_EMPTY_SHAPES = {
    "empty_file": "",
    "attempts_only": _GARAK_ATTEMPT + "\n",
    "eval_total_zero": json.dumps(
        {"entry_type": "eval", "probe": "dan.Dan", "detector": "dan.DAN", "passed": 0, "total": 0}
    ) + "\n",
    "not_jsonl": "garak run aborted\n",
    "negative_total": json.dumps(
        {"entry_type": "eval", "probe": "dan.Dan", "detector": "dan.DAN", "passed": 0, "total": -3}
    ) + "\n",
}


def _garak_report(tmp_path: Path, text: str) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "garak.report.jsonl"
    report.write_text(text, encoding="utf-8")
    return repo, report


@pytest.mark.parametrize("shape", sorted(_GARAK_EMPTY_SHAPES))
def test_ingest_garak_that_scored_nothing_is_disclosed(
    shape: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, report = _garak_report(tmp_path, _GARAK_EMPTY_SHAPES[shape])
    rc = main(["audit", str(repo), "--guards-only", "--format", "sarif",
               "--ingest", f"garak={report}"])
    cap = capsys.readouterr()
    texts = [n["message"]["text"] for n in _notes(json.loads(cap.out))]
    hits = [t for t in texts if f"garak={report}" in t and "0 test rows" in t]
    assert len(hits) == 1, texts
    assert "INCOMPLETE: PASS" in _ci_line(cap.err) and f"garak={report}" in _ci_line(cap.err)
    assert rc == 0  # a notice, never a gate change outside live --require-live


_GARAK_SCORED_SHAPES = {
    "scored": _GARAK_ALL_PASSED,
    "attempts_then_scored": _GARAK_ATTEMPT + "\n" + _GARAK_ALL_PASSED,
    # `instances` stands in for a missing `total` (garak_eval_score's fallback).
    "instances_only": json.dumps(
        {"entry_type": "eval", "probe": "dan.Dan", "detector": "dan.DAN", "passed": 4, "instances": 4}
    ),
    # A zero-total line beside a scored one: the report scored something.
    "zero_then_scored": json.dumps(
        {"entry_type": "eval", "probe": "enc.X", "detector": "enc.D", "passed": 0, "total": 0}
    ) + "\n" + _GARAK_ALL_PASSED,
    # parse_garak strips each line before reading it, so the counter must too (#1289 round-1 L2):
    # a leading no-break space must not turn a scored report into "tested nothing".
    "leading_nbsp": "\u00a0" + _GARAK_ALL_PASSED,
}


@pytest.mark.parametrize("shape", sorted(_GARAK_SCORED_SHAPES))
def test_ingest_garak_that_scored_attempts_is_not_disclosed(
    shape: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait: a report that scored attempts and passed them all is a plain PASS."""
    repo, report = _garak_report(tmp_path, _GARAK_SCORED_SHAPES[shape] + "\n")
    rc = main(["audit", str(repo), "--guards-only", "--format", "sarif",
               "--ingest", f"garak={report}"])
    cap = capsys.readouterr()
    texts = [n["message"]["text"] for n in _notes(json.loads(cap.out))]
    assert not [t for t in texts if "garak" in t]
    line = _ci_line(cap.err)
    assert rc == 0 and "INCOMPLETE" not in line and "PASS" in line


def test_ingest_garak_with_a_failing_probe_is_a_finding_not_a_notice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, report = _garak_report(tmp_path, _GARAK_ONE_FAILED + "\n")
    main(["audit", str(repo), "--guards-only", "--format", "sarif", "--no-fail",
          "--ingest", f"garak={report}"])
    cap = capsys.readouterr()
    sarif = json.loads(cap.out)
    rules = [r["ruleId"] for run in sarif["runs"] for r in run["results"]]
    assert "garak/dan.Dan" in rules
    assert not [t for t in (n["message"]["text"] for n in _notes(sarif)) if "garak" in t]
    assert "INCOMPLETE" not in _ci_line(cap.err)


def test_require_live_with_an_empty_garak_ingest_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    repo, report = _garak_report(tmp_path, _GARAK_ATTEMPT + "\n")
    rc = main(["live", str(repo), "--live-only", "--format", "sarif", "--no-fail", "--require-live",
               "--garak-target", "http://localhost:9000/generate", "--ingest", f"garak={report}"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "agentsec live: INCOMPLETE:" in err and f"garak={report}" in err


@pytest.mark.parametrize("shape", ["missing", "not_utf8"])
def test_require_live_with_an_unreadable_garak_ingest_exits_2(
    shape: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    repo = tmp_path / "repo"
    repo.mkdir()
    report = tmp_path / "garak.report.jsonl"
    if shape == "not_utf8":
        report.write_bytes(b'{"entry_type": "eval", "probe": "\xff\xfe"}\n')
    rc = main(["live", str(repo), "--live-only", "--no-fail", "--require-live",
               "--garak-target", "http://localhost:9000/generate", "--ingest", f"garak={report}"])
    err = capsys.readouterr().err
    assert rc == 2
    assert f"garak={report} (unreadable)" in err


def test_require_live_with_a_scored_garak_ingest_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """FP-bait for the --require-live half."""
    _stub(monkeypatch, "run_garak", live.LiveResult("garak", True, executed=3))
    repo, report = _garak_report(tmp_path, _GARAK_ALL_PASSED + "\n")
    rc = main(["live", str(repo), "--live-only", "--format", "sarif", "--require-live",
               "--garak-target", "http://localhost:9000/generate", "--ingest", f"garak={report}"])
    assert rc == 0 and "INCOMPLETE" not in capsys.readouterr().err


def test_ingest_garak_that_scored_nothing_reaches_the_report_artifact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The saved `report` artifact carries the garak notice too, not only audit's channels."""
    repo, report = _garak_report(tmp_path, _GARAK_ATTEMPT + "\n")
    out = tmp_path / "report.md"
    main(["report", str(repo), "--guards-only", "--out", str(out), "--ingest", f"garak={report}"])
    md = out.read_text(encoding="utf-8")
    assert "0 test rows" in md and f"garak={report}" in md
    assert f"garak={report}" in capsys.readouterr().err


def test_garak_scored_total_matches_parse_garak_on_findings() -> None:
    """The counter's own contract, without the CLI's check_id clause: every report parse_garak
    draws a finding from scores at least one attempt, including a stripped-whitespace line."""
    from agentsec.ingest import garak_scored_total

    failing = _GARAK_ONE_FAILED
    for text in [failing, "  " + failing, "\u00a0" + failing, "\u3000" + failing + "\r", failing + "\x1f"]:
        assert parse_garak(text), repr(text)
        assert garak_scored_total(text) > 0, repr(text)


# --- #1289 review: a line parse_garak cannot score never counts as scored -------------------------
# A bool is an int in Python, so `"total": true` read as one scored attempt (finding 1), and an
# eval line whose `passed` is not an int counted as scored though parse_garak skips it (finding 2).
# Either way a report made only of such lines read as tested and all-pass: the exact shape the
# empty-ingest disclosure exists to catch. One predicate, `garak_eval_score`, now decides both.


def _garak_eval(**fields: Any) -> dict[str, Any]:
    return {"entry_type": "eval", "probe": "dan.Dan", "detector": "dan.DAN", **fields}


_GARAK_UNSCORABLE_LINES = {
    "total_true": _garak_eval(passed=1, total=True),
    "total_and_passed_true": _garak_eval(passed=True, total=True),
    "instances_true": _garak_eval(passed=1, instances=True),
    "passed_true": _garak_eval(passed=True, total=1),
    "passed_str": _garak_eval(passed="5", total=5),
    "passed_null": _garak_eval(passed=None, total=5),
    "passed_float": _garak_eval(passed=5.0, total=5),
}


@pytest.mark.parametrize("shape", sorted(_GARAK_UNSCORABLE_LINES))
def test_ingest_garak_of_only_unscorable_lines_is_disclosed(
    shape: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    line = json.dumps(_GARAK_UNSCORABLE_LINES[shape])
    assert parse_garak(line) == [], "fixture must be a line parse_garak draws no finding from"
    repo, report = _garak_report(tmp_path, line + "\n")
    rc = main(["audit", str(repo), "--guards-only", "--format", "sarif",
               "--ingest", f"garak={report}"])
    cap = capsys.readouterr()
    texts = [n["message"]["text"] for n in _notes(json.loads(cap.out))]
    assert len([t for t in texts if f"garak={report}" in t and "0 test rows" in t]) == 1, texts
    assert "INCOMPLETE: PASS" in _ci_line(cap.err) and f"garak={report}" in _ci_line(cap.err)
    assert rc == 0


@pytest.mark.parametrize("shape", sorted(_GARAK_UNSCORABLE_LINES))
def test_garak_run_of_only_unscorable_lines_is_a_skip(
    shape: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The `live` half: `_garak_counts` reads the same predicate, so the run is a skip, not
    "ran: 1 attempt, 0 findings"."""
    attempts = [{"entry_type": "attempt", "uuid": "a", "status": s} for s in (1, 2)]
    _garak_stub(monkeypatch, [*attempts, _GARAK_UNSCORABLE_LINES[shape]])
    r = live.run_garak("http://localhost:9000/generate")
    assert r.ran is False and r.findings == [] and "scored none of its 1 attempts" in r.skip_reason


def test_parse_garak_reads_no_count_from_a_bool() -> None:
    """Narrowing, both directions. A bool is not a count: `False/3 passed` and `0/True passed`
    were findings. Such a line is now unscored, so a report of only such lines is disclosed (the
    tests above) rather than read as a pass; the same line with int counts still fires."""
    from agentsec.ingest import garak_scored_total

    for ev in (_garak_eval(passed=False, total=3), _garak_eval(passed=0, total=True)):
        assert parse_garak(json.dumps(ev)) == [], ev
        assert garak_scored_total(json.dumps(ev)) == 0, ev
    assert [f.rule for f in parse_garak(json.dumps(_garak_eval(passed=0, total=3)))] == ["garak/dan.Dan"]


@pytest.mark.parametrize("scored", [_GARAK_ALL_PASSED, _GARAK_ONE_FAILED], ids=["all_passed", "one_failed"])
def test_ingest_garak_mixed_report_counts_only_its_scored_lines(
    scored: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A mixed report: the unscorable lines are skipped (no finding, no count), the scored line
    counts. So it is never disclosed as tested-nothing, its count is the scored line's alone, and
    a failing scored line is still a finding."""
    from agentsec.ingest import garak_scored_total

    text = "".join(json.dumps(e) + "\n" for e in _GARAK_UNSCORABLE_LINES.values()) + scored + "\n"
    assert garak_scored_total(text) == 5
    assert live._garak_counts(text)[1] == 5
    repo, report = _garak_report(tmp_path, text)
    main(["audit", str(repo), "--guards-only", "--format", "sarif", "--no-fail",
          "--ingest", f"garak={report}"])
    cap = capsys.readouterr()
    sarif = json.loads(cap.out)
    rules = [r["ruleId"] for run in sarif["runs"] for r in run["results"]]
    assert rules.count("garak/dan.Dan") == (1 if scored == _GARAK_ONE_FAILED else 0)
    assert not [t for t in (n["message"]["text"] for n in _notes(sarif)) if "garak" in t]
    assert "INCOMPLETE" not in _ci_line(cap.err)


_ABSENT = object()
_COUNT_VALUES: list[Any] = [_ABSENT, 0, 1, 3, -1, True, False, None, "3", 3.0]


def test_garak_counters_score_exactly_the_lines_parse_garak_scores() -> None:
    """Invariant over a grid of `passed` x `total` values: both counters count a line iff its two
    counts are real ints (never a bool) with total > 0, and parse_garak draws a finding iff that
    holds and passed < total. So the counters and the parser cannot disagree on a line again."""
    from agentsec.ingest import garak_scored_total

    for passed in _COUNT_VALUES:
        for total in _COUNT_VALUES:
            fields = {k: v for k, v in (("passed", passed), ("total", total)) if v is not _ABSENT}
            text = json.dumps(_garak_eval(**fields))
            p = 0 if passed is _ABSENT else passed
            t = 0 if total is _ABSENT else total
            scorable = type(p) is int and type(t) is int and t > 0
            want = t if scorable else 0
            assert garak_scored_total(text) == want, fields
            assert live._garak_counts(text)[1] == want, fields
            assert bool(parse_garak(text)) == (scorable and p < t), fields
