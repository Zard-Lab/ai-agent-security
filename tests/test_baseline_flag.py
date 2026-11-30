"""`--baseline FILE` must be usable, or the run does not happen (#1194).

Before the fix a missing, unparseable or wrongly shaped `--baseline` ran as "no baseline": every
waived finding came back with no warning, so a typo read as a findings change (a red gate for the
wrong reason, or a green advisory summary full of already-triaged findings). An explicit registry
is now a could-not-run input (exit 2, the file named on stderr, no report written). The implicit
`./agentsec-exceptions.json` and `.agentsec/suppress.json` stay lenient: absent is normal, and a
present one that cannot be read gets a coverage notice in the SARIF and the markdown footer.
"""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

import pytest

from agentsec.audit import audit
from agentsec.cli import main
from agentsec.exceptions import DEFAULT_REGISTRY, LOCAL_REGISTRY, load_exceptions, read_exceptions

_CORS_APP = (
    "from fastapi import FastAPI\n"
    "from fastapi.middleware.cors import CORSMiddleware\n"
    "app = FastAPI()\n"
    'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n'
)
_RULE = "cors-wildcard/allow-origins-star"
_WAIVER = {"exceptions": [{"rule": _RULE, "reason": "test waiver", "review_by": "2099-01-01"}]}

# Every shape that used to read as "no baseline". name -> file content (None = no file at all,
# "<dir>" = a directory at the path).
_BAD: dict[str, bytes | str | None] = {
    "missing": None,
    "truncated-json": '{"exceptions": [ {"rule": "x"',
    "non-utf8": b'\xff\xfe{"exceptions": []}',
    "directory": "<dir>",
    "top-level-list": "[]",
    "exceptions-not-a-list": '{"exceptions": {}}',
    "no-exceptions-key": "{}",
    "empty-file": "",
    "whitespace-only": "  \n",
}


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(_CORS_APP, encoding="utf-8")
    return repo


def _plant(path: Path, content: bytes | str | None) -> None:
    if content is None:
        return
    if content == "<dir>":
        path.mkdir()
    elif isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


# --- the loader says WHY ------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(_BAD))
def test_read_exceptions_names_every_unusable_shape(tmp_path: Path, name: str) -> None:
    p = tmp_path / "reg.json"
    _plant(p, _BAD[name])
    loaded = read_exceptions(p)
    assert loaded.exceptions == []
    if name in ("missing", "directory"):
        assert loaded.status == "absent"
    else:
        assert loaded.status == "unreadable" and loaded.detail


def test_read_exceptions_details_are_specific(tmp_path: Path) -> None:
    def detail(content: bytes | str) -> str:
        p = tmp_path / "d.json"
        _plant(p, content)
        return read_exceptions(p).detail

    assert detail('{"exceptions": [').startswith("not valid JSON (")
    assert detail(b"\xff") == "not UTF-8 text"
    assert detail("[]") == "the top level is not a JSON object"
    assert detail("{}") == "no `exceptions` list"
    assert detail('{"exceptions": 3}') == "`exceptions` is not a list"
    # Review M2: an emptied file is a broken input, said plainly rather than as a JSON parse error.
    assert detail("").startswith("the file is empty")
    assert detail(" \n\t").startswith("the file is empty")


def test_read_exceptions_ok_shapes(tmp_path: Path) -> None:
    """The other direction: valid registries, including an empty one, still load."""
    empty = tmp_path / "empty.json"
    empty.write_text('{"exceptions": []}', encoding="utf-8")
    assert read_exceptions(empty).status == "ok" and read_exceptions(empty).exceptions == []
    one = tmp_path / "one.json"
    one.write_text(json.dumps(_WAIVER), encoding="utf-8")
    loaded = read_exceptions(one)
    assert loaded.status == "ok" and [e.rule for e in loaded.exceptions] == [_RULE]
    assert [e.rule for e in load_exceptions(one)] == [_RULE]   # the wrapper's list is unchanged


def test_load_exceptions_no_longer_raises_on_non_utf8(tmp_path: Path) -> None:
    """It used to escape as an uncaught UnicodeDecodeError (a traceback, exit 1)."""
    p = tmp_path / "latin.json"
    p.write_bytes(b"\xff\xfe{}")
    assert load_exceptions(p) == []


# --- an explicit --baseline is strict -----------------------------------------------------


@pytest.mark.parametrize("name", sorted(_BAD))
def test_audit_refuses_an_unusable_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    repo = _repo(tmp_path)
    bl = tmp_path / "bl.json"
    _plant(bl, _BAD[name])
    sarif = tmp_path / "out.sarif"
    rc = main(["audit", str(repo), "--guards-only", "--baseline", str(bl),
               "--sarif-out", str(sarif), "--no-fail"])
    err = capsys.readouterr().err
    assert rc == 2   # could-not-run, not 0 (no baseline) and not 1 (gate tripped)
    assert f"--baseline {bl} could not be used: " in err
    assert not sarif.exists()   # assert the artifact: nothing was reported as if it were a scan


@pytest.mark.parametrize("name", ["missing", "truncated-json"])
@pytest.mark.parametrize("cmd", ["scan", "live"])
def test_scan_and_live_refuse_an_unusable_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], cmd: str, name: str
) -> None:
    """All three `--baseline` call sites share one check, so they cannot drift apart."""
    repo = _repo(tmp_path)
    bl = tmp_path / "bl.json"
    _plant(bl, _BAD[name])
    extra = ["--out-dir", str(tmp_path / "out")] if cmd == "scan" else []
    rc = main([cmd, str(repo), "--guards-only", "--baseline", str(bl), "--no-fail", *extra])
    err = capsys.readouterr().err
    assert rc == 2
    assert f"--baseline {bl} could not be used: " in err
    assert ("no such file." in err) == (name == "missing")
    assert not (tmp_path / "out").exists()


def test_a_directory_baseline_is_not_called_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review L1: the path exists, so "no such file" would send the user looking for a typo."""
    repo = _repo(tmp_path)
    d = tmp_path / "bl.json"
    d.mkdir()
    assert main(["audit", str(repo), "--guards-only", "--baseline", str(d), "--no-fail"]) == 2
    err = capsys.readouterr().err
    assert "could not be used: not a regular file." in err and "no such file" not in err


def test_a_valid_baseline_still_suppresses(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path)
    bl = tmp_path / "bl.json"
    bl.write_text(json.dumps(_WAIVER), encoding="utf-8")
    sarif = tmp_path / "out.sarif"
    rc = main(["audit", str(repo), "--guards-only", "--baseline", str(bl),
               "--sarif-out", str(sarif), "--no-fail"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "_Accepted via exceptions (suppressed):_ 1" in out
    rules = [r["ruleId"] for r in json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]]
    assert _RULE not in rules


def test_an_empty_baseline_is_valid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _repo(tmp_path)
    bl = tmp_path / "bl.json"
    bl.write_text('{"exceptions": []}', encoding="utf-8")
    assert main(["audit", str(repo), "--guards-only", "--baseline", str(bl), "--no-fail"]) == 0
    assert "could not be used" not in capsys.readouterr().err


def test_devnull_baseline_means_none(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`os.devnull` is the codebase's own "no registry" (it is not a regular file)."""
    repo = _repo(tmp_path)
    assert main(["audit", str(repo), "--guards-only", "--baseline", os.devnull, "--no-fail"]) == 0
    assert "could not be used" not in capsys.readouterr().err


@pytest.mark.skipif(os.name != "nt", reason="Windows device names are case-insensitive; POSIX paths are not")
def test_devnull_baseline_is_case_insensitive_on_windows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review L2: a typed `NUL` is the same device as `os.devnull` ("nul")."""
    repo = _repo(tmp_path)
    assert main(["audit", str(repo), "--guards-only", "--baseline", os.devnull.upper(), "--no-fail"]) == 0
    assert "could not be used" not in capsys.readouterr().err


def test_write_baseline_can_create_the_baseline_it_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--baseline X --write-baseline X` creates X; the strict check must not run before it."""
    repo = _repo(tmp_path)
    bl = tmp_path / "bl.json"
    assert main(["audit", str(repo), "--guards-only", "--baseline", str(bl),
                 "--write-baseline", str(bl)]) == 0
    assert read_exceptions(bl).status == "ok"
    assert "is not read with --write-baseline" not in capsys.readouterr().err   # same path: no noise
    # ...and the file it wrote is then a usable --baseline.
    assert main(["audit", str(repo), "--guards-only", "--baseline", str(bl), "--no-fail"]) == 0
    assert "could not be used" not in capsys.readouterr().err


def test_write_baseline_says_a_different_baseline_is_ignored(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review M3: write mode never reads --baseline. With a DIFFERENT path that used to be dropped
    without a word; it still writes (the snapshot is unfiltered by design) but now says so."""
    repo = _repo(tmp_path)
    out = tmp_path / "new.json"
    rc = main(["audit", str(repo), "--guards-only", "--baseline", str(tmp_path / "nope.json"),
               "--write-baseline", str(out)])
    assert rc == 0 and read_exceptions(out).status == "ok"
    assert f"--baseline {tmp_path / 'nope.json'} is not read with --write-baseline" in capsys.readouterr().err


def test_write_baseline_with_devnull_baseline_is_quiet(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review round 2 L1: `--baseline os.devnull` already says "no registry", so write mode has
    nothing to warn about. The different-path warning above still fires (M3)."""
    repo = _repo(tmp_path)
    out = tmp_path / "new.json"
    rc = main(["audit", str(repo), "--guards-only", "--baseline", os.devnull, "--write-baseline", str(out)])
    assert rc == 0 and read_exceptions(out).status == "ok"
    assert "is not read with --write-baseline" not in capsys.readouterr().err


# --- the implicit registries stay lenient, but are no longer silent -------------------------

_TODAY = date(2026, 1, 1)


def _notices(repo: Path, **kw: object) -> list[str]:
    return audit(repo, run_scanners=False, today=_TODAY, **kw).coverage_notices()  # type: ignore[arg-type]


def test_absent_default_registry_is_silent(tmp_path: Path) -> None:
    assert not any("Exception registry" in n for n in _notices(_repo(tmp_path)))


def test_valid_default_registry_is_silent_and_applies(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / DEFAULT_REGISTRY).write_text(json.dumps(_WAIVER), encoding="utf-8")
    res = audit(repo, run_scanners=False, today=_TODAY)
    assert not any("Exception registry" in n for n in res.coverage_notices())
    assert any(f.rule == _RULE for f in res.suppressed)


@pytest.mark.parametrize("name", ["truncated-json", "non-utf8", "no-exceptions-key", "empty-file"])
def test_unreadable_default_registry_is_disclosed(tmp_path: Path, name: str) -> None:
    repo = _repo(tmp_path)
    _plant(repo / DEFAULT_REGISTRY, _BAD[name])
    res = audit(repo, run_scanners=False, today=_TODAY)   # runs: the implicit path stays lenient
    assert any(f.rule == _RULE for f in res.findings)
    assert any(n.startswith(f"Exception registry {DEFAULT_REGISTRY} could not be read: ")
               and n.endswith("no waivers from it were applied") for n in res.coverage_notices())


def test_unreadable_local_registry_is_disclosed(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / ".agentsec").mkdir()
    _plant(repo / LOCAL_REGISTRY, _BAD["truncated-json"])
    assert any(f"Exception registry {LOCAL_REGISTRY} could not be read" in n for n in _notices(repo))


def test_library_caller_unreadable_path_is_disclosed_by_its_own_name(tmp_path: Path) -> None:
    """`audit(exceptions_path=...)` from a library caller is not CLI-checked; it still says so."""
    repo = _repo(tmp_path)
    bad = tmp_path / "bad.json"
    _plant(bad, _BAD["truncated-json"])
    assert any(f"Exception registry {bad} could not be read" in n
               for n in _notices(repo, exceptions_path=bad))
    assert not any("Exception registry" in n for n in _notices(repo, exceptions_path=Path(os.devnull)))


def test_unreadable_default_registry_reaches_sarif_and_footer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Assert both artifacts: SARIF carries the notice (the CI path), the footer shows it."""
    repo = _repo(tmp_path)
    _plant(repo / DEFAULT_REGISTRY, _BAD["truncated-json"])
    sarif = tmp_path / "out.sarif"
    rc = main(["audit", str(repo), "--guards-only", "--sarif-out", str(sarif), "--no-fail"])
    out = capsys.readouterr().out
    assert rc == 0
    assert f"_⚠ Exception registry {DEFAULT_REGISTRY} could not be read" in out
    notes = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["invocations"][0][
        "toolExecutionNotifications"]
    assert any(f"Exception registry {DEFAULT_REGISTRY} could not be read" in n["message"]["text"]
               for n in notes)


# --- entries that can never match are ignored, and said so ---------------------------------

# One usable waiver plus three entries `Exception_.matches` could never fire: no `rule` and no
# `fingerprint`, an empty `rule`, and a non-object.
_PARTIAL = {"exceptions": [
    _WAIVER["exceptions"][0],
    {"location": "app.py", "reason": "typo'd key", "review_by": "2099-01-01"},
    {"rule": "", "fingerprint": "", "reason": "blank"},
    "cors-wildcard/allow-origins-star",
]}


def test_read_exceptions_counts_entries_it_cannot_use(tmp_path: Path) -> None:
    reg = tmp_path / "reg.json"
    reg.write_text(json.dumps(_PARTIAL), encoding="utf-8")
    loaded = read_exceptions(reg)
    assert loaded.status == "ok"
    assert [e.rule for e in loaded.exceptions] == [_RULE]
    assert loaded.skipped == 3


def test_unusable_entries_are_disclosed_and_the_usable_one_still_applies(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / DEFAULT_REGISTRY).write_text(json.dumps(_PARTIAL), encoding="utf-8")
    res = audit(repo, run_scanners=False, today=_TODAY)
    assert any(f.rule == _RULE for f in res.suppressed)
    assert (f"Exception registry {DEFAULT_REGISTRY}: 3 entries have neither a `rule` nor a "
            "`fingerprint` and were ignored") in res.coverage_notices()


def test_explicit_baseline_unusable_entries_reach_the_footer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An explicit `--baseline` with junk entries still runs (its good waivers apply) and says so."""
    repo = _repo(tmp_path)
    base = tmp_path / "base.json"
    base.write_text(json.dumps(_PARTIAL), encoding="utf-8")
    rc = main(["audit", str(repo), "--guards-only", "--baseline", str(base), "--no-fail"])
    out = capsys.readouterr().out
    assert rc == 0
    assert f"Exception registry {base}: 3 entries have neither" in out


def test_explicit_baseline_of_only_unusable_entries_stops_the_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Zero usable waivers from a named file is the #1194 state: stop, do not run as "no baseline"."""
    repo = _repo(tmp_path)
    base = tmp_path / "base.json"
    base.write_text(json.dumps({"exceptions": _PARTIAL["exceptions"][1:]}), encoding="utf-8")
    rc = main(["audit", str(repo), "--guards-only", "--baseline", str(base), "--no-fail"])
    err = capsys.readouterr().err
    assert rc == 2
    assert (f"--baseline {base} could not be used: none of its 3 entries has a `rule` or a "
            "`fingerprint`") in err


def test_implicit_registry_of_only_unusable_entries_still_runs_with_a_notice(tmp_path: Path) -> None:
    """The implicit registry stays lenient: same file, the run continues and says so (singular)."""
    repo = _repo(tmp_path)
    (repo / DEFAULT_REGISTRY).write_text(
        json.dumps({"exceptions": [_PARTIAL["exceptions"][1]]}), encoding="utf-8")
    res = audit(repo, run_scanners=False, today=_TODAY)
    assert any(f.rule == _RULE for f in res.findings)
    assert (f"Exception registry {DEFAULT_REGISTRY}: 1 entry has neither a `rule` nor a "
            "`fingerprint` and was ignored") in res.coverage_notices()
