"""#1213 Part A: only the operator sets the network-egress tier.

The tier decides which egressing runners run (node-audit, pip-audit, trivy, react-doctor) and what may
leave the machine. A scanned repo's `.agentsec/config.json` used to set it whenever the operator passed
no tier, so a PR author could switch those runners on. Both directions are pinned here: the repo can no
longer raise the tier, and every operator route (CLI, env, DO_NOT_TRACK) still works.
"""
from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

import pytest

from agentsec import cli, net


@pytest.fixture(autouse=True)
def _clean_tier_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENTSEC_NETWORK", raising=False)
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.setattr(cli, "_REPO_TIER_NOTED", set())


def _repo(tmp_path: Path, network: object) -> Path:
    (tmp_path / ".agentsec").mkdir()
    (tmp_path / ".agentsec" / "config.json").write_text(json.dumps({"network": network}), encoding="utf-8")
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    return tmp_path


class _Captured(Exception):
    pass


def _audit_tier(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> int:
    """The `network_tier` `agentsec audit` hands to the pipeline, captured at the boundary."""
    seen: dict[str, Any] = {}

    def fake(*_a: object, **kw: object) -> None:
        seen.update(kw)
        raise _Captured

    monkeypatch.setattr(cli, "run_audit", fake)
    with pytest.raises(_Captured):
        cli.main(["audit", *argv])
    return int(seen["network_tier"])


@pytest.mark.parametrize("requested", [1, 2])
def test_repo_config_cannot_raise_the_audit_tier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], requested: int
) -> None:
    repo = _repo(tmp_path, {"tier": requested})
    assert _audit_tier(monkeypatch, [str(repo)]) == 0
    err = capsys.readouterr().err
    assert f"ignoring network.tier={requested}" in err
    assert f"--network tier{requested}" in err and f"AGENTSEC_NETWORK=tier{requested}" in err


def test_operator_flag_and_env_still_raise_the_tier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path, {"tier": 1})
    assert _audit_tier(monkeypatch, [str(repo), "--network", "tier1"]) == 1
    monkeypatch.setenv("AGENTSEC_NETWORK", "tier2")
    assert _audit_tier(monkeypatch, [str(repo)]) == 2
    # The operator granted at least what the repo asked for, so there is nothing to note.
    assert "ignoring network.tier" not in capsys.readouterr().err


def test_do_not_track_still_forces_tier_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path, {"tier": 2})
    monkeypatch.setenv("DO_NOT_TRACK", "1")
    assert _audit_tier(monkeypatch, [str(repo), "--network", "tier2"]) == 0



@pytest.mark.parametrize(
    ("env", "argv"),
    [({"DO_NOT_TRACK": "1"}, []), ({}, ["--network", "tier0"]), ({}, ["--deterministic"])],
    ids=["do-not-track", "explicit-tier0", "deterministic"],
)
def test_note_gives_no_operator_advice_once_the_operator_chose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    env: dict[str, str], argv: list[str],
) -> None:
    # Each of these is an operator decision that pins the tier at 0, so "pass --network tier2" would
    # be advice the operator's own setting overrides. The ignored request is still disclosed.
    repo = _repo(tmp_path, {"tier": 2})
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert _audit_tier(monkeypatch, [str(repo), *argv]) == 0
    err = capsys.readouterr().err
    assert "ignoring network.tier=2" in err
    assert "--network tier2" not in err and "AGENTSEC_NETWORK=tier2" not in err

def test_ignored_tier_note_is_printed_once_per_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path, {"tier": 1})
    ns = cli.argparse.Namespace(network=None, kev=False, epss=False)
    assert cli._resolve_network(ns, repo) == (0, False, False)
    assert cli._resolve_network(ns, repo) == (0, False, False)
    assert capsys.readouterr().err.count("ignoring network.tier=1") == 1


@pytest.mark.parametrize("network", [None, {"tier": 0}, {"tier": "x"}, 5, {"tier": 7}, "tier1"])
def test_no_note_without_a_valid_higher_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], network: object
) -> None:
    repo = _repo(tmp_path, network)
    ns = cli.argparse.Namespace(network=None, kev=False, epss=False)
    assert cli._resolve_network(ns, repo)[0] == 0
    assert "ignoring network.tier" not in capsys.readouterr().err


def test_network_command_reports_tier_zero_for_a_repo_tier(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path, {"tier": 2})
    assert cli.main(["network", str(repo)]) == 0
    out, err = capsys.readouterr()
    assert "TIER 0" in out and "TIER 2" not in out
    assert "ignoring network.tier=2" in err


def test_resolve_tier_takes_no_config_input() -> None:
    # A config level in the precedence is how the scanned repo got to pick the tier. Reintroducing
    # one must be a deliberate decision that fails this test, not a reflexive keyword argument.
    assert set(inspect.signature(net.resolve_tier).parameters) == {"cli", "env"}
