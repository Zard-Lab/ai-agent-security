"""#1221: the dependency scanners must not run code a scanned repo supplies.

Measured before the fix, through agentsec's own runners: pip-audit 2.10.1 (`-r FILE`, pip enabled) ran
the `setup.py` of a `./localpkg` requirement, and `pnpm audit` (9.15.9 and 10.11.0) ran the top-level
code of the repo's `.pnpmfile.cjs`. After it, on the same fixtures with the real binaries: no marker,
and findings still reported (8 for a pinned `requests==2.25.0`, 4 pnpm advisories).

These tests pin the argv and the requirements copy that make that true, using the runners' existing
`invoke()` so they fail on the unfixed tree for behaviour, not for a missing import.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import agentsec.runners.node_audit as na_mod
import agentsec.runners.pip_audit as pa_mod
from agentsec.detect import StackProfile
from agentsec.runners.base import ScannerExecError
from agentsec.runners.node_audit import NodeAuditRunner
from agentsec.runners.pip_audit import PipAuditRunner

_VULN = {"dependencies": [{"name": "requests", "version": "2.25.0", "vulns": [
    {"id": "GHSA-x", "aliases": ["CVE-2023-32681"], "fix_versions": ["2.31.0"], "description": "leak"}]}]}


class _Seen:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []


def _fake_pip_audit(monkeypatch: pytest.MonkeyPatch, out: str = json.dumps(_VULN)) -> _Seen:
    seen = _Seen()

    def fake(args: list[str], cwd: Path, *a: object, **kw: Any) -> tuple[int, str, str]:
        req = Path(args[args.index("-r") + 1])
        seen.calls.append({"args": list(args), "cwd": Path(cwd), "req_text": req.read_text(encoding="utf-8")})
        return 1, out, ""

    monkeypatch.setattr(pa_mod, "exec_capture_or_raise", fake)
    return seen


def _repo(tmp_path: Path, text: str, name: str = "requirements.txt") -> Path:
    (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


# --- pip-audit: pip never sees the repo's requirements file ------------------------------------------


def test_pip_audit_runs_pip_free(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`--no-deps` alone still runs pip (measured); only the pair stops it."""
    seen = _fake_pip_audit(monkeypatch)
    PipAuditRunner().invoke(_repo(tmp_path, "requests==2.25.0\n"), StackProfile(root=tmp_path))
    (call,) = seen.calls
    assert "--disable-pip" in call["args"] and "--no-deps" in call["args"]


def test_pip_audit_never_hands_pip_audit_the_repo_file_or_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file pip-audit reads holds exact pins only: a local path, a VCS URL and an index directive
    from the repo never reach it, and it does not run in the repo."""
    seen = _fake_pip_audit(monkeypatch)
    text = ("./localpkg\nrequests==2.25.0\ngit+https://example.com/x.git#egg=xpkg\n"
            "--extra-index-url https://user:tok@example.com/simple\n-e .\n")
    PipAuditRunner().invoke(_repo(tmp_path, text), StackProfile(root=tmp_path))
    (call,) = seen.calls
    assert call["req_text"] == "requests==2.25.0\n"
    assert Path(call["args"][call["args"].index("-r") + 1]) != tmp_path / "requirements.txt"
    assert call["cwd"] != tmp_path


def test_pip_audit_still_reports_a_pinned_vulnerability(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The direction traded against: pip-free mode must still produce the finding."""
    _fake_pip_audit(monkeypatch)
    r = PipAuditRunner()
    findings = r.parse(r.invoke(_repo(tmp_path, "requests==2.25.0\n"), StackProfile(root=tmp_path)))
    assert [f.rule for f in findings] == ["CVE-2023-32681"]


def test_pip_audit_with_no_exact_pin_errors_instead_of_reading_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure that presents as success: files with nothing auditable are an error, not 0 findings."""
    seen = _fake_pip_audit(monkeypatch)
    with pytest.raises(ScannerExecError, match="no requirements file has an exact"):
        PipAuditRunner().invoke(_repo(tmp_path, "tiktoken\nstarlette>=1.3\n./localpkg\n"),
                                StackProfile(root=tmp_path))
    assert seen.calls == []


def test_pip_audit_coverage_note_names_what_was_not_audited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skipped = {"dependencies": [{"name": "xpkg", "skip_reason": "URL requirements cannot be pinned"}]}
    _fake_pip_audit(monkeypatch, json.dumps(skipped))
    r = PipAuditRunner()
    text = "requests==2.25.0\ntiktoken\n--extra-index-url https://user:SEKRET9@example.com/simple\n"
    r.invoke(_repo(tmp_path, text), StackProfile(root=tmp_path))
    note = r.coverage_note(StackProfile(root=tmp_path)) or ""
    assert "transitive dependencies are not resolved" in note
    assert "requirements.txt: 2 line(s) (tiktoken, --extra-index-url)" in note
    assert "xpkg (URL requirements cannot be pinned)" in note
    assert "SEKRET9" not in note and "example.com" not in note  # a dropped line is named, never echoed


def test_pip_audit_note_is_reset_between_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Runner instances are shared across audits, so one repo's gaps must not leak into the next."""
    _fake_pip_audit(monkeypatch)
    r = PipAuditRunner()
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    r.invoke(_repo(a, "requests==2.25.0\ntiktoken\n"), StackProfile(root=a))
    r.invoke(_repo(b, "requests==2.25.0\n"), StackProfile(root=b))
    assert "not audited" not in (r.coverage_note(StackProfile(root=b)) or "")


def test_pip_audit_without_requirements_files_makes_no_coverage_claim(tmp_path: Path) -> None:
    r = PipAuditRunner()
    assert r.invoke(tmp_path, StackProfile(root=tmp_path)) == '{"dependencies": []}'
    assert r.coverage_note(StackProfile(root=tmp_path)) is None


# --- the sanitizer ------------------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "kept"), [
    ("requests==2.25.0", "requests==2.25.0"),
    ("Flask[async] == 2.0.1", "Flask[async]==2.0.1"),
    ('pkg==1.0 ; python_version < "3.12"', 'pkg==1.0 ; python_version < "3.12"'),
    ("torch==2.1.0+cpu --hash=sha256:abc", "torch==2.1.0+cpu"),
    ("epoch==1!2.0", "epoch==1!2.0"),
    ("pinned==1.0  # trailing comment", "pinned==1.0"),
])
def test_exact_pins_keeps_every_exact_pin_shape(line: str, kept: str) -> None:
    """FP-bait: the shapes a pip-freeze file actually uses must survive the filter."""
    assert pa_mod.exact_pins(line + "\n") == ([kept], [])


@pytest.mark.parametrize(("line", "label"), [
    ("./localpkg", "(unnamed)"),
    ("foo @ https://user:tok@example.com/foo.whl", "foo"),
    ("git+https://example.com/x.git#egg=xpkg", "git"),
    ("--extra-index-url https://user:tok@example.com/simple", "--extra-index-url"),
    ("--index-url=https://example.com/simple", "--index-url"),
    ("-f ./wheels", "-f"),
    ("-r other.txt", "-r"),
    ("-c constraints.txt", "-c"),
    ("-e .", "-e"),
    ("tiktoken", "tiktoken"),
    ("starlette>=1.3.1", "starlette"),
    ("numpy==1.*", "numpy"),
    ("x==1.0,<2", "x"),
    ("y===1.0", "y"),
])
def test_exact_pins_drops_everything_pip_would_have_to_resolve(line: str, label: str) -> None:
    assert pa_mod.exact_pins(line + "\n") == ([], [label])


def test_exact_pins_reads_continuations_crlf_and_comments() -> None:
    text = "# == not a pin\r\npkg-a==1.0 \\\r\n    --hash=sha256:def\r\n\r\npkg-b==2.0\r\n"
    assert pa_mod.exact_pins(text) == (["pkg-a==1.0", "pkg-b==2.0"], [])


def test_exact_pins_is_linear_on_hostile_lines() -> None:
    from tests._timing import assert_growth

    def workload(n: int) -> object:
        return pa_mod.exact_pins("a" + " " * n + "x\n" + "b" + "-" * n + "\n" + "c==" + "1" * n + " " * n + "y\n")

    assert_growth(workload, [20000, 40000, 80000, 160000], expected="linear")


# --- pnpm: the repo's .pnpmfile.cjs is never loaded ----------------------------------------------------


def _node_calls(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    seen: list[list[str]] = []

    def fake(args: list[str], *a: object, **kw: Any) -> tuple[int, str, str]:
        seen.append(list(args))
        return 0, json.dumps({"invalid": [], "missing": []} if "signatures" in args else {"advisories": {}}), ""

    monkeypatch.setattr(na_mod, "exec_capture_or_raise", fake)
    return seen


def test_pnpm_audit_ignores_the_repo_pnpmfile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _node_calls(monkeypatch)
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=["pnpm"]))
    (args,) = seen
    assert "--config.ignore-pnpmfile=true" in args
    assert "--ignore-pnpmfile" not in args  # `pnpm audit` rejects that spelling as an unknown option


def test_npm_audit_gets_no_pnpm_only_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """FP-bait: npm does not read these keys and warns about them, so its argv stays as it was."""
    seen = _node_calls(monkeypatch)
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=["npm"]))
    assert seen and all(
        not any(k in a for a in args for k in ("pnpmfile", "manage-package-manager", "pm-on-fail"))
        for args in seen
    )


# --- #1255 review: the repo's `packageManager` pin never picks the binary -------------------------------
# Measured (see `PNPM_PIN_VERSION_ARGS` / `COREPACK_PIN_ENV`): pnpm 10 downloads and runs the pinned
# version unless `manage-package-manager-versions=false`; pnpm 11 and 12 unless `pm-on-fail=ignore`;
# a corepack shim unless `COREPACK_ENABLE_PROJECT_SPEC=0`. These tests pin the argv and environment
# only; the behaviour behind them was measured against the real binaries, not here.


def _node_envs(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], dict[str, str]]]:
    seen: list[tuple[list[str], dict[str, str]]] = []

    def fake(args: list[str], *a: object, **kw: Any) -> tuple[int, str, str]:
        seen.append((list(args), dict(kw.get("env_extra") or {})))
        return 0, json.dumps({"invalid": [], "missing": []} if "signatures" in args else {"advisories": {}}), ""

    monkeypatch.setattr(na_mod, "exec_capture_or_raise", fake)
    return seen


def test_pnpm_audit_does_not_let_the_repo_pick_the_pnpm_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _node_calls(monkeypatch)
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers={"pnpm"}))
    (args,) = seen
    assert "--config.manage-package-manager-versions=false" in args  # pnpm 10
    assert "--config.pm-on-fail=ignore" in args  # pnpm 11 and 12 switch even with the first
    assert "--config.ignore-pnpmfile=true" in args  # still there alongside them


@pytest.mark.parametrize("manager,calls", [("pnpm", 1), ("npm", 2)])
def test_every_node_audit_call_turns_off_corepacks_project_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, manager: str, calls: int,
) -> None:
    seen = _node_envs(monkeypatch)
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers={manager}))
    assert len(seen) == calls
    for _args, env in seen:
        assert env.get("COREPACK_ENABLE_PROJECT_SPEC") == "0"
        assert env.get("COREPACK_ENV_FILE") == "0"
        # The direction traded against: the corepack keys are added to the config isolation
        # overlay (#1224), never in place of it.
        assert env.get("npm_config_userconfig") and env.get("XDG_CONFIG_HOME") and env.get("HOME")


# --- #1255 round 1: read the file the way pip would have ---------------------------------------------


@pytest.mark.parametrize("text,expected", [
    ("# note \\\nevil==1.0\nok==2.0\n", ["evil==1.0", "ok==2.0"]),   # a comment line never continues
    ("a==1\n  # indented comment\\\nb==2\n", ["a==1", "b==2"]),       # nor does an indented one
    ("a==1 \\\n# ends the continuation \\\nb==2\n", ["a==1", "b==2"]),  # it ends one in progress
])
def test_exact_pins_never_lets_a_comment_swallow_the_next_pin(text: str, expected: list[str]) -> None:
    """#1255 M1: joining continuations before comments were removed made `# ...\\` eat the next pin,
    which was then neither audited nor named in the coverage note. pip's join_lines never continues
    a comment line."""
    assert pa_mod.exact_pins(text) == (expected, [])


def test_exact_pins_still_joins_a_real_continuation() -> None:
    """The direction traded against: a requirement continued onto its `--hash` line is still one pin,
    and a trailing comment that ends in `\\` still continues, as it does in pip."""
    kept, dropped = pa_mod.exact_pins("a==1 \\\n    --hash=sha256:abc\nb==2 # c \\\nc==3\n")
    assert kept == ["a==1", "b==2"] and dropped == []


@pytest.mark.parametrize("encoding,bom", [
    ("utf-8", b"\xef\xbb\xbf"),
    ("utf-16-le", b"\xff\xfe"),  # PowerShell 5 `pip freeze > requirements.txt`
    ("utf-16-be", b"\xfe\xff"),
])
def test_pip_audit_reads_a_bom_file_like_pip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, encoding: str, bom: bytes
) -> None:
    """#1255 M2: a BOM made the first pin an "(unnamed)" dropped line (UTF-8) or every line garbage
    (UTF-16). pip honours the BOM, so the pins must reach pip-audit."""
    seen = _fake_pip_audit(monkeypatch)
    (tmp_path / "requirements.txt").write_bytes(bom + "requests==2.25.0\r\nb==1\r\n".encode(encoding))
    runner = PipAuditRunner()
    runner.invoke(tmp_path, StackProfile(root=tmp_path))
    (call,) = seen.calls
    assert call["req_text"] == "requests==2.25.0\nb==1\n"
    assert "not audited" not in (runner.coverage_note(StackProfile(root=tmp_path)) or "")


@pytest.mark.parametrize("out", ["", "not json", "[]"])
def test_pip_audit_unreadable_output_is_an_error_not_a_clean_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, out: str
) -> None:
    """#1255 L1: output that is empty or not a JSON object counted the file as audited, so the run read
    as a clean (reduced-coverage) scan with that file's dependencies lost."""
    _fake_pip_audit(monkeypatch, out=out)
    with pytest.raises(ScannerExecError):
        PipAuditRunner().invoke(_repo(tmp_path, "requests==2.25.0\n"), StackProfile(root=tmp_path))
