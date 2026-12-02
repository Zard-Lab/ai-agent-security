"""#1218: trivy runs with an agentsec-owned config, so a scanned repo's `trivy.yaml` cannot steer it.

Without `--config`, trivy loads `./trivy.yaml` from its cwd (the scanned repo): a one-line
`output: ../x` sent the report outside the tree, left stdout empty, and the run read as a clean
PASS. Both directions are pinned: the repo file no longer applies and an empty report is disclosed,
while the repo's `.trivyignore` (read from the same cwd) and normal reports keep working.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

import agentsec.runners.trivy as trivy_mod
from agentsec.detect import StackProfile
from agentsec.runners.trivy import TrivyRunner

_GO_IMAGE = "go (Docker base image `golang:1.22`)"
_CLEAN = json.dumps({"SchemaVersion": 2, "Results": []})


def _capture(monkeypatch: pytest.MonkeyPatch, out: str = _CLEAN) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def fake_exec(args: list[str], cwd: Path, timeout: int = 300,
                  env_extra: dict[str, str] | None = None) -> tuple[int, str, str]:
        cfg = args[args.index("--config") + 1] if "--config" in args else None
        calls.append({
            "args": list(args), "cwd": cwd, "config": cfg,
            "config_existed": cfg is not None and Path(cfg).is_file(),
            "config_bytes": Path(cfg).read_bytes() if cfg and Path(cfg).is_file() else None,
        })
        return 0, out, ""

    monkeypatch.setattr(trivy_mod, "exec_capture_or_raise", fake_exec)
    return calls


def test_every_trivy_call_pins_an_empty_agentsec_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture(monkeypatch)
    profile = StackProfile(root=tmp_path, foreign_artifacts=[_GO_IMAGE])
    TrivyRunner().invoke(tmp_path, profile)
    assert [c["args"][1] for c in calls] == ["fs", "image"]
    for c in calls:
        assert c["config_existed"] and c["config_bytes"] == b""
        assert not Path(c["config"]).resolve().is_relative_to(tmp_path.resolve())
    assert not Path(calls[0]["config"]).exists()   # cleaned up after the run


def test_cwd_stays_at_the_repo_so_trivyignore_keeps_working(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The direction traded against: trivy reads `.trivyignore` from its cwd (measured), so moving it
    # out of the repo would silently void a user's own ignore file.
    calls = _capture(monkeypatch)
    TrivyRunner().invoke(tmp_path, StackProfile(root=tmp_path))
    assert calls[0]["cwd"] == tmp_path


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, out: str, **profile: Any) -> Any:
    monkeypatch.setattr("agentsec.runners.base.which", lambda binary: f"/usr/bin/{binary}")
    _capture(monkeypatch, out)
    return TrivyRunner().run(tmp_path, StackProfile(root=tmp_path, **profile))


def test_an_empty_report_is_a_disclosed_partial_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res = _run(tmp_path, monkeypatch, "")
    assert res.error is not None and "printed no report" in res.error
    assert any("printed no report" in f.message for f in res.findings)


def test_an_empty_image_report_is_disclosed_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_exec(args: list[str], **_kw: object) -> tuple[int, str, str]:
        calls.append(args)
        return 0, (_CLEAN if args[1] == "fs" else ""), ""

    monkeypatch.setattr("agentsec.runners.base.which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(trivy_mod, "exec_capture_or_raise", fake_exec)
    res = TrivyRunner().run(tmp_path, StackProfile(root=tmp_path, foreign_artifacts=[_GO_IMAGE]))
    assert res.error is not None and "golang:1.22: trivy exited 0 but printed no report" in res.error


def test_a_clean_report_is_still_a_clean_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    res = _run(tmp_path, monkeypatch, _CLEAN)
    assert res.error is None and res.findings == []


# --- real trivy, offline against the local DB cache (skipped where trivy or its DB is absent) -----

_TRIVY_DB = Path(os.environ.get("TRIVY_CACHE_DIR") or Path.home() / ".cache" / "trivy") / "db" / "trivy.db"


@pytest.mark.slow
@pytest.mark.skipif(shutil.which("trivy") is None or not _TRIVY_DB.is_file(),
                    reason="needs trivy and a cached vulnerability DB")
def test_real_trivy_ignores_a_repo_trivy_yaml_but_honours_trivyignore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for k, v in {"TRIVY_SKIP_DB_UPDATE": "true", "TRIVY_SKIP_CHECK_UPDATE": "true",
                 "TRIVY_OFFLINE_SCAN": "true"}.items():
        monkeypatch.setenv(k, v)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    (repo / "trivy.yaml").write_text("output: ../ESCAPED.json\n", encoding="utf-8")

    res = TrivyRunner().run(repo, StackProfile(root=repo))
    assert not (tmp_path / "ESCAPED.json").exists()
    assert res.error is None, res.error
    cves = {f.rule for f in res.findings if f.rule.startswith("CVE-")}
    assert cves, [f.rule for f in res.findings]

    ignored = sorted(cves)[0]
    (repo / ".trivyignore").write_text(ignored + "\n", encoding="utf-8")
    after = {f.rule for f in TrivyRunner().run(repo, StackProfile(root=repo)).findings}
    assert ignored not in after and after & (cves - {ignored})
