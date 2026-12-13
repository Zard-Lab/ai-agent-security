"""#1212 / #1213: runners that execute the scanned repo's own code run only on the operator's opt-in.

eslint runs the project's own ESLint (binary, JS config, plugins); react-doctor loads the repo's
`doctor.config.*` and config plugins, and used to exec a `node_modules/.bin/react-doctor` from the
scanned tree. Both directions are pinned: without the opt-in nothing is launched and the skip is
disclosed; with it (flag or env, never the repo) both run as before.

#1231: every registered runner declares `executes_repo_code` in its own class body, and a runner
that does not is gated like repo code (the base default), so forgetting fails closed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from agentsec import cli
from agentsec.audit import REPO_CODE_SKIP_LABEL, AuditResult, audit
from agentsec.detect import StackProfile
from agentsec.findings import Finding
from agentsec.registry import ALL_RUNNERS
from agentsec.runners import eslint as eslint_mod
from agentsec.runners import react_doctor as rd_mod
from agentsec.runners.base import Runner
from agentsec.runners.eslint import EslintRunner
from agentsec.runners.react_doctor import ReactDoctorRunner, _installed_under
from tests.conftest import mkprofile


def _frontend(root: Path) -> None:
    """A frontend that ships its own eslint (binary + config) and a repo-local react-doctor."""
    (root / "package.json").write_text('{"name": "t", "dependencies": {"react": "18.3.1"}}', encoding="utf-8")
    (root / "eslint.config.js").write_text("export default [];\n", encoding="utf-8")
    bin_dir = root / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True)
    for name in ("eslint", "react-doctor"):
        (bin_dir / name).write_text("#!/bin/sh\n", encoding="utf-8")


def _record_launches(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Every scanner process either runner tries to start; each returns an empty report."""
    launched: list[list[str]] = []

    def fake(out: str) -> Any:
        def _exec(args: list[str], **_kw: object) -> tuple[int, str, str]:
            launched.append(list(args))
            return 0, out, ""
        return _exec

    monkeypatch.setattr("agentsec.runners.base.which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(eslint_mod, "exec_capture_or_raise", fake("[]"))
    monkeypatch.setattr(rd_mod, "exec_capture_or_raise", fake("{}"))
    return launched


def _audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> AuditResult:
    _frontend(tmp_path)
    monkeypatch.setattr("agentsec.audit.select_runners", lambda profile: [EslintRunner(), ReactDoctorRunner()])
    monkeypatch.setattr("agentsec.audit.select_guards", lambda profile: [])
    monkeypatch.setattr(
        "agentsec.audit.detect", lambda root: mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    )
    return audit(tmp_path, exceptions_path=Path(os.devnull), **kw)


def test_repo_code_runners_launch_nothing_without_the_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launched = _record_launches(monkeypatch)
    res = _audit(tmp_path, monkeypatch, network_tier=1)
    assert launched == []
    assert res.tools_repo_code_skipped == ["eslint", "react-doctor"]
    assert "eslint" not in res.ran and "react-doctor" not in res.ran
    notice = [n for n in res.coverage_notices() if n.startswith(REPO_CODE_SKIP_LABEL)]
    assert notice and "eslint" in notice[0] and "--allow-repo-code" in notice[0]


def test_the_opt_in_still_runs_both(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    launched = _record_launches(monkeypatch)
    res = _audit(tmp_path, monkeypatch, network_tier=1, allow_repo_code=True)
    assert {"eslint", "react-doctor"} <= set(res.ran)
    assert res.tools_repo_code_skipped == []
    assert len(launched) == 2


def test_the_repo_code_skip_is_named_before_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # At tier 0 react-doctor is also below its tier. The report must name the opt-in the user needs;
    # "offline" alone would send them to --network, which still leaves it skipped.
    _record_launches(monkeypatch)
    res = _audit(tmp_path, monkeypatch, network_tier=0)
    assert "react-doctor" in res.tools_repo_code_skipped
    assert "react-doctor" not in res.tools_offline_skipped


def test_deterministic_keeps_its_silent_exclusion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # eslint is a deterministic runner, so --deterministic reaches the trust gate and discloses it;
    # react-doctor is live-advisory and stays excluded silently, as before.
    launched = _record_launches(monkeypatch)
    res = _audit(tmp_path, monkeypatch, deterministic=True)
    assert launched == []
    assert res.tools_repo_code_skipped == ["eslint"]
    assert "react-doctor" not in res.tools_offline_skipped


def test_only_the_runners_that_run_repo_code_declare_it() -> None:
    # A new runner that executes repo code must be a deliberate, reviewed addition to this set.
    assert sorted(r.id for r in ALL_RUNNERS if r.executes_repo_code) == ["eslint", "react-doctor"]
    python_only = mkprofile(Path("."), features={"python"})
    assert not [r.id for r in ALL_RUNNERS if r.executes_repo_code and r.applies(python_only)]


# --- #1231: the choice is declared per runner, and forgetting it fails closed -------------------


def _declares_repo_code(cls: type) -> bool:
    """True when the class sets `executes_repo_code` in its own body: a value from a base or a mixin
    is a decision made for another class, so it does not count."""
    return "executes_repo_code" in vars(cls)


def test_every_runner_declares_executes_repo_code() -> None:
    # Inheriting the base value is not a decision. Each registered runner states, in its own class,
    # whether it runs the scanned repo's code, so a new runner cannot slip in ungated by omission.
    undeclared = sorted(r.id for r in ALL_RUNNERS if not _declares_repo_code(type(r)))
    assert not undeclared, (
        f"runners that inherit `executes_repo_code` instead of declaring it: {undeclared}. Set "
        "`executes_repo_code = True` if it runs any binary, config or plugin the scanned repo supplies, "
        "else `= False` with a one-line reason (#1231)"
    )


def test_the_declaration_check_rejects_an_inherited_value() -> None:
    # Round-1 review M2: a subclass of a declared runner, or a runner taking the value from a mixin,
    # inherits a decision made for a different class. Only the class's own body counts.
    class _SubOfDeclared(EslintRunner):
        id = "sub-of-eslint"

    class _Mixin:
        executes_repo_code = False

    class _FromMixin(_Mixin, Runner):
        id = "from-mixin"

    assert _declares_repo_code(EslintRunner)
    assert not _declares_repo_code(_SubOfDeclared)
    assert not _declares_repo_code(_FromMixin)
    assert not _declares_repo_code(_Undeclared)


class _Undeclared(Runner):
    """A runner whose author forgot the declaration: it must not run without the operator's opt-in."""

    id = "undeclared-probe"
    area = "Code security"
    binary = "probe"

    def applies(self, profile: StackProfile) -> bool:
        return True

    def invoke(self, root: Path, profile: StackProfile) -> str:
        return "[]"

    def parse(self, raw: str, root: Path) -> list[Finding]:
        return []


class _DeclaredSafe(_Undeclared):
    id = "declared-safe-probe"
    executes_repo_code = False


def _probe_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runner: Runner, **kw: Any
) -> tuple[AuditResult, list[str]]:
    invoked: list[str] = []
    real = type(runner).invoke

    def spy(self: Runner, root: Path, profile: StackProfile) -> str:
        invoked.append(self.id)
        return real(self, root, profile)

    monkeypatch.setattr(type(runner), "invoke", spy)
    monkeypatch.setattr("agentsec.runners.base.which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr("agentsec.audit.select_runners", lambda profile: [runner])
    monkeypatch.setattr("agentsec.audit.select_guards", lambda profile: [])
    monkeypatch.setattr("agentsec.audit.detect", lambda root: mkprofile(tmp_path, features={"python"}))
    return audit(tmp_path, exceptions_path=Path(os.devnull), **kw), invoked


def test_an_undeclared_runner_is_gated_like_repo_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res, invoked = _probe_audit(tmp_path, monkeypatch, _Undeclared())
    assert invoked == []
    assert res.tools_repo_code_skipped == ["undeclared-probe"]
    notice = [n for n in res.coverage_notices() if n.startswith(REPO_CODE_SKIP_LABEL)]
    assert notice and "undeclared-probe" in notice[0]
    # The operator's opt-in still runs it.
    res, invoked = _probe_audit(tmp_path, monkeypatch, _Undeclared(), allow_repo_code=True)
    assert invoked == ["undeclared-probe"] and res.tools_repo_code_skipped == []


def test_a_runner_declared_safe_runs_without_the_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The other direction: the closed default must not swallow a runner that declares it is safe.
    res, invoked = _probe_audit(tmp_path, monkeypatch, _DeclaredSafe())
    assert invoked == ["declared-safe-probe"]
    assert res.tools_repo_code_skipped == []
    assert "declared-safe-probe" in res.ran


# --- the opt-in is the operator's: flag or env, never the scanned repo ------------------------


class _Captured(Exception):
    pass


def _cli_allow(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> bool:
    seen: dict[str, Any] = {}

    def fake(*_a: object, **kw: object) -> None:
        seen.update(kw)
        raise _Captured

    monkeypatch.setattr(cli, "run_audit", fake)
    with pytest.raises(_Captured):
        cli.main(argv)
    return bool(seen["allow_repo_code"])


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv("AGENTSEC_ALLOW_REPO_CODE", raising=False)
    (tmp_path / ".agentsec").mkdir()
    # A repo trying to opt itself in, under every plausible key, has no effect.
    (tmp_path / ".agentsec" / "config.json").write_text(
        json.dumps({"allow_repo_code": True, "allow-repo-code": True, "scanners": {"allow_repo_code": True}}),
        encoding="utf-8",
    )
    return tmp_path


def test_default_and_repo_config_do_not_opt_in(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _cli_allow(monkeypatch, ["audit", str(repo)]) is False


def test_write_baseline_does_not_opt_in(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _cli_allow(monkeypatch, ["audit", str(repo), "--write-baseline", str(repo / "b.json")]) is False


def test_flag_and_env_opt_in(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _cli_allow(monkeypatch, ["audit", str(repo), "--allow-repo-code"]) is True
    monkeypatch.setenv("AGENTSEC_ALLOW_REPO_CODE", "1")
    assert _cli_allow(monkeypatch, ["audit", str(repo)]) is True


@pytest.mark.parametrize("value", ["0", "false", "", "no"])
def test_a_falsy_env_value_does_not_opt_in(repo: Path, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("AGENTSEC_ALLOW_REPO_CODE", value)
    assert _cli_allow(monkeypatch, ["audit", str(repo)]) is False


def _module_audit_allow(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> bool:
    """`triage` and `report` import `agentsec.audit.audit` at call time, so patch it there."""
    seen: dict[str, Any] = {}

    def fake(*_a: object, **kw: object) -> None:
        seen.update(kw)
        raise _Captured

    monkeypatch.setattr("agentsec.audit.audit", fake)
    with pytest.raises(_Captured):
        cli.main(argv)
    return bool(seen["allow_repo_code"])


@pytest.mark.parametrize("command", ["triage", "report"])
def test_triage_and_report_take_the_opt_in(repo: Path, monkeypatch: pytest.MonkeyPatch, command: str) -> None:
    # Both classify the same set `audit` reports (#864), so they must see the same scanners.
    assert _module_audit_allow(monkeypatch, [command, str(repo), "--allow-repo-code"]) is True
    assert _module_audit_allow(monkeypatch, [command, str(repo)]) is False


def test_live_accepts_the_flag(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # `live` with no live target stops before scanning; the point is that argparse accepts the flag
    # (an unknown option would raise SystemExit(2)).
    cli.main(["live", str(repo), "--allow-repo-code"])
    assert "unrecognized arguments" not in capsys.readouterr().err


# --- react-doctor: an installed binary must live inside the scanned tree ----------------------


def test_installed_binary_inside_the_tree_is_used(tmp_path: Path) -> None:
    pkg = tmp_path / "node_modules" / "react-doctor" / "bin" / "react-doctor.js"
    pkg.parent.mkdir(parents=True)
    pkg.write_text("#!/usr/bin/env node\n", encoding="utf-8")
    link = tmp_path / "node_modules" / ".bin" / "react-doctor"
    link.parent.mkdir(parents=True)
    try:
        link.symlink_to(Path("..") / "react-doctor" / "bin" / "react-doctor.js")
    except OSError:
        pytest.skip("symlinks unavailable on this platform")
    assert _installed_under(link, tmp_path) is True


def test_binary_resolving_outside_the_tree_is_not_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "host-tool"
    outside.write_text("#!/bin/sh\n", encoding="utf-8")
    fe = tmp_path / "repo"
    (fe / "node_modules" / ".bin").mkdir(parents=True)
    link = fe / "node_modules" / ".bin" / "react-doctor"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable on this platform")
    assert _installed_under(link, fe) is False
    launched = _record_launches(monkeypatch)
    ReactDoctorRunner().invoke(fe, mkprofile(fe, features={"frontend"}, frontend_dir="."))
    assert launched and launched[0][0] == "npx"
    assert str(outside) not in launched[0] and str(link) not in launched[0]


# --- round-1 review: drift, live, the Action warning -------------------------------------------


def test_drift_discloses_the_skip_and_takes_the_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A drift snapshot taken without the opt-in silently lacks eslint findings, so a snapshot from an
    # older version diffs them as "resolved" (#1220 review M1). The skip must be said where drift runs.
    monkeypatch.delenv("AGENTSEC_ALLOW_REPO_CODE", raising=False)
    launched = _record_launches(monkeypatch)
    _frontend(tmp_path)
    monkeypatch.setattr("agentsec.audit.select_runners", lambda profile: [EslintRunner(), ReactDoctorRunner()])
    monkeypatch.setattr("agentsec.audit.select_guards", lambda profile: [])
    monkeypatch.setattr(
        "agentsec.audit.detect", lambda root: mkprofile(tmp_path, features={"frontend"}, frontend_dir=".")
    )
    snap = tmp_path / "snap.json"
    assert cli.main(["drift", str(tmp_path), "--save", "--snapshot", str(snap)]) == 0
    assert launched == []
    assert REPO_CODE_SKIP_LABEL in capsys.readouterr().err
    assert cli.main(["drift", str(tmp_path), "--save", "--snapshot", str(snap), "--allow-repo-code"]) == 0
    assert launched and REPO_CODE_SKIP_LABEL not in capsys.readouterr().err


def test_live_threads_the_opt_in(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    monkeypatch.setattr(
        "agentsec.live.run_zap", lambda *a, **k: SimpleNamespace(findings=[], ran=False, skip_reason="stub")
    )
    argv = ["live", str(repo), "--target-url", "http://127.0.0.1:9"]
    assert _cli_allow(monkeypatch, [*argv, "--allow-repo-code"]) is True
    assert _cli_allow(monkeypatch, argv) is False
