"""#1214 part A (RFC operating-security Decision #1): scanner subprocesses get an allowlisted env.

Asserted on the FINAL environment a real child process receives, not on the dicts we build: the
RFC's point was that an overlay-only test let the filter regress silently. Both directions: secrets
and tool-steering variables are withheld; plumbing, proxies, explicit grants, `env_extra` and the
full-env opt-out still arrive.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from agentsec.runners import base
from agentsec.runners.base import exec_capture, exec_capture_or_raise
from agentsec.tooling import managed_bin_dir

_PRINT_ENV = [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"]

_WITHHELD = {
    "PLANTED_SECRET": "s3cr3t",
    "GH_TOKEN": "ghp_planted",
    "GITHUB_TOKEN": "ghs_planted",
    "AWS_SECRET_ACCESS_KEY": "planted",
    "npm_config_registry": "http://127.0.0.1:4873/",
    "SEMGREP_ENABLE_VERSION_CHECK": "1",
    "NODE_OPTIONS": "--require /tmp/x.js",
    "PYTHONPATH": "/planted",
}


@pytest.fixture
def planted(monkeypatch: pytest.MonkeyPatch) -> None:
    for k, v in _WITHHELD.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    monkeypatch.setenv("TRIVY_CACHE_DIR", "/planted/trivy-cache")
    monkeypatch.setenv("DO_NOT_TRACK", "0")


def _child_env(tmp_path: Path, **kw: Any) -> dict[str, str]:
    rc, out, err = exec_capture(_PRINT_ENV, tmp_path, **kw)
    assert rc == 0, err
    env: dict[str, str] = json.loads(out)
    return {k.upper() if os.name == "nt" else k: v for k, v in env.items()}


def _key(name: str) -> str:
    return name.upper() if os.name == "nt" else name


@pytest.mark.usefixtures("planted")
def test_a_scanner_child_does_not_see_secrets_or_steering_variables(tmp_path: Path) -> None:
    env = _child_env(tmp_path)
    leaked = sorted(k for k in _WITHHELD if _key(k) in env)
    assert leaked == []
    assert _key("TRIVY_CACHE_DIR") not in env   # a prefix grant is per call, not global


@pytest.mark.usefixtures("planted")
def test_plumbing_proxies_and_do_not_track_still_arrive(tmp_path: Path) -> None:
    env = _child_env(tmp_path)
    assert str(managed_bin_dir()) in env[_key("PATH")].split(os.pathsep)
    assert env[_key("HTTPS_PROXY")] == "http://proxy.example:3128"
    assert env["DO_NOT_TRACK"] == "1"   # forced on, whatever the parent said
    if "HOME" in os.environ:
        assert env[_key("HOME")] == os.environ["HOME"]


@pytest.mark.usefixtures("planted")
def test_grants_and_env_extra_widen_one_call_only(tmp_path: Path) -> None:
    env = _child_env(tmp_path, env_grants=("GITHUB_TOKEN",), env_grant_prefixes=("TRIVY_",),
                     env_extra={"NODE_OPTIONS": "--max-old-space-size=64"})
    assert env[_key("GITHUB_TOKEN")] == "ghs_planted"
    assert env[_key("TRIVY_CACHE_DIR")] == "/planted/trivy-cache"
    # env_extra is overlaid after the filter, so a runner's own setting is never stripped.
    assert env[_key("NODE_OPTIONS")] == "--max-old-space-size=64"
    assert _key("GH_TOKEN") not in env and _key("PLANTED_SECRET") not in env


@pytest.mark.usefixtures("planted")
def test_exec_capture_or_raise_applies_the_same_filter(tmp_path: Path) -> None:
    _, out, _ = exec_capture_or_raise(_PRINT_ENV, tmp_path, env_grants=("GITHUB_TOKEN",))
    env = {k.upper() if os.name == "nt" else k: v for k, v in json.loads(out).items()}
    assert _key("PLANTED_SECRET") not in env and env[_key("GITHUB_TOKEN")] == "ghs_planted"


@pytest.mark.usefixtures("planted")
def test_inherit_env_keeps_everything_for_the_users_own_toolchain(tmp_path: Path) -> None:
    # python_harden runs `uv` on the user's own project; it must keep their UV_*/PIP_*/index creds.
    from agentsec.python_harden import _uv_exec

    rc, out, err = _uv_exec(_PRINT_ENV, tmp_path)
    assert rc == 0, err
    env = {k.upper() if os.name == "nt" else k: v for k, v in json.loads(out).items()}
    assert env[_key("PLANTED_SECRET")] == "s3cr3t"


# --- each runner asks for exactly the grant it needs ------------------------------------------


def _capture_kwargs(monkeypatch: pytest.MonkeyPatch, module: str, out: str) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []

    def fake(args: list[str], *a: object, **kw: Any) -> tuple[int, str, str]:
        seen.append(kw)
        return 0, out, ""

    monkeypatch.setattr(f"agentsec.runners.{module}.exec_capture_or_raise", fake)
    return seen


def test_scorecard_is_granted_its_github_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agentsec.detect import StackProfile
    from agentsec.runners.scorecard import ScorecardRunner

    monkeypatch.setenv("GITHUB_TOKEN", "ghs_planted")
    monkeypatch.setattr("agentsec.runners.scorecard._github_slug", lambda root: "o/r")
    seen = _capture_kwargs(monkeypatch, "scorecard", "{}")
    ScorecardRunner().invoke(tmp_path, StackProfile(root=tmp_path))
    assert set(seen[0]["env_grants"]) == {"GITHUB_AUTH_TOKEN", "GITHUB_TOKEN"}


def test_eslint_is_granted_its_flat_config_switch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agentsec.runners.eslint import EslintRunner
    from tests.conftest import mkprofile

    seen = _capture_kwargs(monkeypatch, "eslint", "[]")
    EslintRunner().invoke(tmp_path, mkprofile(tmp_path, features={"frontend"}, frontend_dir="."))
    assert tuple(seen[0]["env_grants"]) == ("ESLINT_USE_FLAT_CONFIG",)


def test_pip_audit_is_granted_the_private_index_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agentsec.detect import StackProfile
    from agentsec.runners.pip_audit import PipAuditRunner

    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    seen = _capture_kwargs(monkeypatch, "pip_audit", '{"dependencies": []}')
    PipAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, python_dirs=["."]))
    assert seen and "PIP_INDEX_URL" in seen[0]["env_grants"]
    assert not any("TOKEN" in g or "SECRET" in g for g in seen[0]["env_grants"])


def test_trivy_forwards_only_the_operators_trivy_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agentsec.detect import StackProfile
    from agentsec.runners.trivy import TrivyRunner

    monkeypatch.setenv("TRIVY_CACHE_DIR", "/planted/trivy-cache")
    monkeypatch.setenv("TRIVY_DISABLE_TELEMETRY", "false")   # the shell cannot turn telemetry back on
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_planted")
    seen = _capture_kwargs(monkeypatch, "trivy", '{"Results": []}')
    TrivyRunner().invoke(tmp_path, StackProfile(root=tmp_path))
    extra = seen[0]["env_extra"]
    assert extra["TRIVY_CACHE_DIR"] == "/planted/trivy-cache"
    assert extra["TRIVY_DISABLE_TELEMETRY"] == "true" and extra["TRIVY_SKIP_VERSION_CHECK"] == "true"
    assert "GITHUB_TOKEN" not in extra


def test_the_base_allowlist_grants_no_credential_shaped_name() -> None:
    # A drift guard: the base list is plumbing and proxy settings. Credentials are per-runner grants.
    bad = [n for n in base._SCANNER_ENV_BASE if any(s in n.upper() for s in ("TOKEN", "SECRET", "KEY", "PASS"))]
    assert bad == []


# --- round-1 review ---------------------------------------------------------------------------


def test_trivy_never_forwards_registry_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # `trivy image <ref>` contacts a registry the scanned repo's Dockerfile names, so trivy's own
    # credential variables must not ride along (#1223 review M1). Configuration still does.
    from agentsec.detect import StackProfile
    from agentsec.runners.trivy import TrivyRunner

    creds = {"TRIVY_USERNAME": "u", "TRIVY_PASSWORD": "p", "TRIVY_REGISTRY_TOKEN": "t",
             "TRIVY_GITHUB_TOKEN": "g", "TRIVY_AWS_SECRET_ACCESS_KEY": "k"}
    for k, v in creds.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("TRIVY_DB_REPOSITORY", "mirror.example/trivy-db")
    seen = _capture_kwargs(monkeypatch, "trivy", '{"Results": []}')
    TrivyRunner().invoke(tmp_path, StackProfile(root=tmp_path, foreign_artifacts=["go (Docker base image `evil.example/caddy:2`)"]))
    for call in seen:
        assert not set(creds) & set(call["env_extra"]), call["env_extra"]
        assert call["env_extra"]["TRIVY_DB_REPOSITORY"] == "mirror.example/trivy-db"


def test_windows_names_match_case_insensitively(monkeypatch: pytest.MonkeyPatch) -> None:
    # Pins the Windows branch on the Linux gate (#1223 review L2): a mixed-case key still matches.
    monkeypatch.setattr(base.os, "name", "nt")
    monkeypatch.setattr(base, "child_env", lambda: {"Path": "C:\\bin", "SystemRoot": "C:\\Windows",
                                                    "Planted_Secret": "x", "github_token": "g"})
    env = base.scanner_env(grants=("GITHUB_TOKEN",))
    assert env["Path"] == "C:\\bin" and env["SystemRoot"] == "C:\\Windows" and env["github_token"] == "g"
    assert "Planted_Secret" not in env


@pytest.mark.parametrize("which_call", ["audit", "signatures"])
def test_an_npm_json_error_body_is_not_a_clean_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, which_call: str
) -> None:
    # npm reports a failure under --json as an `{"error": ...}` body on stdout with rc 1, which
    # exec_capture_or_raise does not raise on (stdout is not empty). A repo `.npmrc` naming an unset
    # `${VAR}` now hits that path, so it must read as an error, never as zero advisories (#1223 M2).
    from agentsec.detect import StackProfile
    from agentsec.runners.node_audit import NodeAuditRunner

    err = json.dumps({"error": {"code": "ERR_TEST", "summary": "Failed to replace env in config: ${NPM_TOKEN}"}})
    ok_audit = json.dumps({"auditReportVersion": 2, "vulnerabilities": {}})

    def fake(args: list[str], *a: object, **kw: Any) -> tuple[int, str, str]:
        failing = "signatures" in args if which_call == "signatures" else "signatures" not in args
        return (1, err, "") if failing else (0, ok_audit if "signatures" not in args else '{"invalid": [], "missing": []}', "")

    monkeypatch.setattr("agentsec.runners.base.which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr("agentsec.runners.node_audit.exec_capture_or_raise", fake)
    res = NodeAuditRunner().run(tmp_path, StackProfile(root=tmp_path, package_managers=["npm"]))
    assert res.error is not None and "ERR_TEST" in res.error, res
