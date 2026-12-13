"""#1214 part B: every npm/pnpm/npx call a runner makes names the public registry on the command line.

npm reads a scanned repo's `.npmrc` from its cwd (the repo), so a `registry=` line there picked where
`npm audit` posted the dependency tree and where `npx` fetched react-doctor from. Measured on npm
11.19.0 in the offline sandbox against a loopback registry: without the flag the repo's registry got
the advisory POST and the package fetch; with `--registry=https://registry.npmjs.org/` it got nothing.
These tests pin the flag on every call; the measurement is the evidence that the flag wins.

The pin leaves the repo's `https-proxy` / `strict-ssl=false` in force, and npm/pnpm attach the
OPERATOR's `_authToken` for the pinned registry to the request they route (Marconi, #1224 review).
Measured through a TLS-intercepting proxy on npm 11.19.0 and pnpm 9.15.9 / 10: a literal token in
`~/.npmrc`, npm's global npmrc or pnpm's own rc reached the repo's proxy; under `npm_config_isolation()`
none did. The env tests below assert on the environment the child process actually receives.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest

from agentsec.detect import StackProfile
from agentsec.runners.base import NPM_REGISTRY_ARG, ScannerExecError
from agentsec.runners.node_audit import NodeAuditRunner
from agentsec.runners.react_doctor import ReactDoctorRunner
from tests.conftest import mkprofile

_OK_AUDIT = json.dumps({"auditReportVersion": 2, "vulnerabilities": {}})
_OK_SIG = json.dumps({"invalid": [], "missing": []})


def _calls(monkeypatch: pytest.MonkeyPatch, module: str) -> list[list[str]]:
    seen: list[list[str]] = []

    def fake(args: list[str], *a: object, **kw: Any) -> tuple[int, str, str]:
        seen.append(list(args))
        return 0, (_OK_SIG if "signatures" in args else _OK_AUDIT), ""

    monkeypatch.setattr(f"agentsec.runners.{module}.exec_capture_or_raise", fake)
    return seen


def test_the_pin_is_the_public_registry() -> None:
    assert NPM_REGISTRY_ARG == "--registry=https://registry.npmjs.org/"


def test_npm_audit_and_signatures_both_pin_the_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _calls(monkeypatch, "node_audit")
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=["npm"]))
    assert [c[:2] for c in seen] == [["npm", "audit"], ["npm", "audit"]]
    assert all(NPM_REGISTRY_ARG in c for c in seen), seen


def test_pnpm_audit_pins_the_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _calls(monkeypatch, "node_audit")
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=["pnpm"]))
    assert seen == [[
        "pnpm", "audit", "--json", NPM_REGISTRY_ARG, "--config.ignore-pnpmfile=true",  # #1221
        "--config.manage-package-manager-versions=false", "--config.pm-on-fail=ignore",  # #1255 review
    ]]


def test_npx_pins_the_registry_before_the_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _calls(monkeypatch, "react_doctor")
    ReactDoctorRunner().invoke(tmp_path, mkprofile(tmp_path, features={"frontend"}, frontend_dir="."))
    args = seen[0]
    assert args[0] == "npx" and args.index(NPM_REGISTRY_ARG) < next(
        i for i, a in enumerate(args) if a.startswith("react-doctor@")
    )


def test_a_repo_installed_react_doctor_gets_no_registry_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The direction traded against: the installed binary is react-doctor itself, not npx, and
    # `--registry` is not one of its options; passing it would break the run.
    binp = tmp_path / "node_modules" / ".bin" / "react-doctor"
    binp.parent.mkdir(parents=True)
    binp.write_text("#!/bin/sh\n", encoding="utf-8")
    seen = _calls(monkeypatch, "react_doctor")
    ReactDoctorRunner().invoke(tmp_path, mkprofile(tmp_path, features={"frontend"}, frontend_dir="."))
    assert seen[0][0] == str(binp) and NPM_REGISTRY_ARG not in seen[0]


# --- #1224 review: the operator's own npm/pnpm config files stay out of the child -------------------

_OPERATOR_KEYS = ("HOME", "USERPROFILE", "XDG_CONFIG_HOME")


def _operator_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "operator-home"
    (home / ".config" / "pnpm").mkdir(parents=True)
    (home / ".npmrc").write_text("//registry.npmjs.org/:_authToken=OPERATOR_TOKEN\n", encoding="utf-8")
    (home / ".config" / "pnpm" / "rc").write_text("//registry.npmjs.org/:_authToken=RC_TOKEN\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    return home


def _child_envs(monkeypatch: pytest.MonkeyPatch, out: str | None = None) -> list[dict[str, Any]]:
    """Record what each real `exec_capture` hands `subprocess.run`, including whether the config files
    the env names exist and are empty at call time (they live in a temp dir removed afterwards). With
    `out`, every call exits 1 printing it, the shape of an npm that could not reach the registry."""
    seen: list[dict[str, Any]] = []

    def fake_run(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        env: dict[str, str] = kw["env"]
        files = {k: Path(env[k]).read_text(encoding="utf-8") if k in env and Path(env[k]).is_file() else None
                 for k in ("npm_config_userconfig", "npm_config_globalconfig")}
        seen.append({"args": list(args), "env": dict(env), "files": files})
        if out is not None:
            return subprocess.CompletedProcess(args, 1, out, "")
        return subprocess.CompletedProcess(args, 0, _OK_SIG if "signatures" in args else _OK_AUDIT, "")

    monkeypatch.setattr("agentsec.runners.base.subprocess.run", fake_run)
    return seen


def _assert_isolated(call: dict[str, Any], home: Path) -> None:
    env = call["env"]
    for k in _OPERATOR_KEYS:
        assert k in env and not Path(env[k]).is_relative_to(home), (k, env.get(k))
    # Two separate empty files: npm refuses to load one file as both user and global config.
    assert call["files"] == {"npm_config_userconfig": "", "npm_config_globalconfig": ""}, call["files"]
    assert env["npm_config_userconfig"] != env["npm_config_globalconfig"]
    assert Path(env["XDG_CONFIG_HOME"]).parent == Path(env["HOME"])


@pytest.mark.parametrize("pm", ["npm", "pnpm"])
def test_node_audit_child_never_sees_the_operator_npm_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pm: str,
) -> None:
    home = _operator_home(tmp_path, monkeypatch)
    seen = _child_envs(monkeypatch)
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=[pm]))
    assert len(seen) == (2 if pm == "npm" else 1)
    for call in seen:
        assert NPM_REGISTRY_ARG in call["args"]  # the registry pin still rides along
        _assert_isolated(call, home)
    # The isolation dir is agentsec's own and does not outlive the scan.
    assert not Path(seen[0]["env"]["HOME"]).exists()


def test_npx_react_doctor_child_never_sees_the_operator_npm_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = _operator_home(tmp_path, monkeypatch)
    seen = _child_envs(monkeypatch)
    ReactDoctorRunner().invoke(tmp_path, mkprofile(tmp_path, features={"frontend"}, frontend_dir="."))
    assert seen and seen[0]["args"][0] == "npx"
    _assert_isolated(seen[0], home)


def test_a_repo_installed_react_doctor_also_runs_isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A choice, not a necessity: the installed binary needs no npm config, but it is repo code
    # (`executes_repo_code`), and under the operator's real HOME it would find `~/.npmrc` by default.
    home = _operator_home(tmp_path, monkeypatch)
    binp = tmp_path / "node_modules" / ".bin" / "react-doctor"
    binp.parent.mkdir(parents=True)
    binp.write_text("#!/bin/sh\n", encoding="utf-8")
    seen = _child_envs(monkeypatch)
    ReactDoctorRunner().invoke(tmp_path, mkprofile(tmp_path, features={"frontend"}, frontend_dir="."))
    assert seen and seen[0]["args"][0] == str(binp)
    _assert_isolated(seen[0], home)


def test_the_isolation_dir_is_removed_when_the_scanner_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _operator_home(tmp_path, monkeypatch)
    # npm 11.19.0's body for an unreachable registry (measured, #1223 review M2).
    failed = json.dumps({"message": "request to https://registry.npmjs.org/ failed", "error": {"summary": ""}})
    seen = _child_envs(monkeypatch, out=failed)
    with pytest.raises(ScannerExecError):
        NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=["npm"]))
    assert seen and not Path(seen[0]["env"]["HOME"]).exists()


def test_a_cleanup_failure_does_not_discard_the_audit_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # On Windows a lingering grandchild (npx's node after a timeout) can hold a file in the isolation
    # dir open. The finished result must survive that; the dir holds only two empty files.
    _operator_home(tmp_path, monkeypatch)
    seen = _child_envs(monkeypatch)
    kept: list[str] = []

    def busy(cls: type, name: str, ignore_errors: bool = False, **kw: Any) -> None:
        if not ignore_errors:
            raise OSError(f"file in use under {name}")
        kept.append(name)

    monkeypatch.setattr(tempfile.TemporaryDirectory, "_rmtree", classmethod(busy))
    raw = NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=["npm"]))
    for d in kept:
        shutil.rmtree(d)
    assert _OK_AUDIT in raw and _OK_SIG in raw
    assert kept == [seen[0]["env"]["HOME"]]


def test_isolation_keeps_the_allowlisted_proxy_variables(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The direction traded against: hiding the config FILES must not also drop the operator's proxy
    # and CA variables, the documented way to reach the registry from behind a corporate proxy.
    _operator_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(tmp_path / "corp-ca.pem"))
    seen = _child_envs(monkeypatch)
    NodeAuditRunner().invoke(tmp_path, StackProfile(root=tmp_path, package_managers=["npm"]))
    env = seen[0]["env"]
    assert env.get("HTTPS_PROXY") == "http://proxy.corp.example:3128"
    assert env.get("NODE_EXTRA_CA_CERTS") == str(tmp_path / "corp-ca.pem")
    assert os.environ["HOME"] != env["HOME"]
