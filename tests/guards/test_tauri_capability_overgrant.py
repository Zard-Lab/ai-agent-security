from __future__ import annotations

import json

import pytest

from agentsec.guards.tauri_capability_overgrant import TauriCapabilityOvergrantGuard
from tests.guards._common import *  # noqa: F401,F403

_G = TauriCapabilityOvergrantGuard()
_P = "tauri-capability-overgrant/"
_SAFE_CSP = {"app": {"security": {"csp": "default-src 'self'; script-src 'self'"}}}
_NO_CSP: dict[str, object] = {"app": {"security": {"csp": None}}}


def _run(tmp_path: Path, files: dict[str, object]) -> list[Finding]:
    for name, body in files.items():
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body if isinstance(body, str) else json.dumps(body, indent=1), encoding="utf-8")
    out = _G.run(tmp_path, mkprofile(tmp_path, features={"tauri"}))
    for f in out:
        f.location = f.location.replace("\\", "/")
    return out


def _cap(*perms: object, **extra: object) -> dict[str, object]:
    return {"identifier": "default", "windows": ["main"], "permissions": list(perms), **extra}


def _shell(cmd: str, args: object = True, **more: object) -> dict[str, object]:
    return {"identifier": "shell:allow-execute", "allow": [{"name": "run", "cmd": cmd, "args": args, **more}]}


def _rules(out: list[Finding]) -> dict[str, str]:
    return {f.rule.removeprefix(_P): f.severity for f in out}


def test_applies_only_to_tauri() -> None:
    assert _G.applies(mkprofile(Path("."), features={"tauri"}))
    assert not _G.applies(mkprofile(Path("."), features={"electron"}))


@pytest.mark.parametrize("cmd", ["bash", "sh", "powershell", "cmd.exe", "/usr/bin/python3", "node", "osascript"])
def test_a_shell_or_interpreter_with_any_arguments_is_high(tmp_path: Path, cmd: str) -> None:
    out = _run(tmp_path, {"src-tauri/tauri.conf.json": _SAFE_CSP,
                          "src-tauri/capabilities/default.json": _cap(_shell(cmd))})
    assert _rules(out) == {"shell-any-command": "high"}
    assert out[0].location.startswith("src-tauri/capabilities/default.json:")


def test_an_argument_validator_counts_as_any_arguments(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src-tauri/capabilities/default.json":
                          _cap(_shell("bash", ["-c", {"validator": "\\S+"}]))})
    assert _rules(out) == {"shell-any-command": "high"}


def test_another_program_or_a_sidecar_with_any_arguments_is_medium(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src-tauri/capabilities/default.json":
                          _cap(_shell("git"), _shell("bin/ffmpeg", True, sidecar=True))})
    assert [(f.rule.removeprefix(_P), f.severity) for f in out] == [("shell-any-args", "medium")] * 2


def test_a_bare_shell_permission_and_fixed_arguments_are_silent(tmp_path: Path) -> None:
    """A bare `shell:allow-execute` runs nothing (the plugin finds no configured command)."""
    out = _run(tmp_path, {"src-tauri/tauri.conf.json": _NO_CSP, "src-tauri/capabilities/default.json": _cap(
        "shell:allow-execute", "shell:allow-open",
        _shell("bash", ["-c", "echo hello"]), _shell("git", False),
    )})
    assert out == []


@pytest.mark.parametrize("path", ["**", "/**", "$HOME/**", "$HOME/**/*", "C:/**", "**/*"])
def test_an_fs_scope_of_any_path_fires_high_when_it_can_write(tmp_path: Path, path: str) -> None:
    out = _run(tmp_path, {"src-tauri/capabilities/default.json": _cap(
        {"identifier": "fs:allow-write-text-file", "allow": [{"path": path}]})})
    assert _rules(out) == {"fs-any-path": "high"}


def test_a_read_only_any_path_scope_is_medium_and_app_folders_are_silent(tmp_path: Path) -> None:
    out = _run(tmp_path, {"a/src-tauri/capabilities/default.json": _cap(
        {"identifier": "fs:allow-read-text-file", "allow": [{"path": "$HOME/**"}]})})
    assert _rules(out) == {"fs-any-path": "medium"}
    out = _run(tmp_path / "b", {"src-tauri/capabilities/default.json": _cap(
        {"identifier": "fs:allow-write-text-file", "allow": [{"path": "$APPDATA/**"}, {"path": "$HOME/notes/**"}]})})
    assert out == []


def test_an_fs_scope_entry_grants_no_write_of_its_own(tmp_path: Path) -> None:
    # `fs:scope` sets where the other fs permissions reach; it is not a write verb (#1293 review M1).
    scope = {"identifier": "fs:scope", "allow": [{"path": "$HOME/**"}]}
    out = _run(tmp_path / "read", {"src-tauri/capabilities/default.json": _cap("fs:allow-read-file", scope)})
    assert _rules(out) == {"fs-any-path": "medium"}
    assert "can read every file" in out[0].message
    out = _run(tmp_path / "write", {"src-tauri/capabilities/default.json": _cap("fs:allow-write-file", scope)})
    assert _rules(out) == {"fs-any-path": "high"}


@pytest.mark.parametrize("url", ["https://*", "http://*:*", "https://**", "*://**:*/**", "http://*/*"])
def test_an_http_scope_of_any_host_is_medium(tmp_path: Path, url: str) -> None:
    out = _run(tmp_path, {"src-tauri/capabilities/default.json": _cap(
        {"identifier": "http:default", "allow": [{"url": url}]})})
    assert _rules(out) == {"http-any-host": "medium"}


def test_named_hosts_and_subdomain_wildcards_are_silent(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src-tauri/capabilities/default.json": _cap(
        {"identifier": "http:default", "allow": [{"url": "https://api.openai.com/*"}, {"url": "https://*.example.com"}]})})
    assert out == []


def test_a_remote_origin_is_high_with_a_system_power_and_medium_without(tmp_path: Path) -> None:
    remote = {"urls": ["https://chat.example.com/*"]}
    out = _run(tmp_path / "a", {"src-tauri/capabilities/remote.json": _cap(_shell("bash"), remote=remote)})
    assert _rules(out) == {"shell-any-command": "high", "remote-origin-ipc": "high"}
    out = _run(tmp_path / "b", {"src-tauri/capabilities/remote.json": _cap("core:default", remote=remote)})
    assert _rules(out) == {"remote-origin-ipc": "medium"}


@pytest.mark.parametrize(("csp", "why"), [
    (None, "is not set"),
    ("default-src 'self'; script-src 'self' 'unsafe-inline'", "inline"),
    ({"default-src": "'self'", "script-src": ["'self'", "'unsafe-eval'"]}, "eval"),
])
def test_a_weak_csp_is_reported_only_beside_a_system_power(tmp_path: Path, csp: object, why: str) -> None:
    conf = {"app": {"security": {"csp": csp}}}
    out = _run(tmp_path / "a", {"src-tauri/tauri.conf.json": conf,
                                "src-tauri/capabilities/default.json": _cap(_shell("bash"))})
    weak = [f for f in out if f.rule == _P + "weak-csp-with-system-access"]
    assert len(weak) == 1 and why in weak[0].message and weak[0].location.startswith("src-tauri/tauri.conf.json:")
    out = _run(tmp_path / "b", {"src-tauri/tauri.conf.json": conf,
                                "src-tauri/capabilities/default.json": _cap("core:default")})
    assert out == []


def test_a_strict_csp_with_wasm_eval_is_not_weak(tmp_path: Path) -> None:
    conf = {"app": {"security": {"csp": "script-src 'self' 'wasm-unsafe-eval'"}}}
    out = _run(tmp_path, {"src-tauri/tauri.conf.json": conf,
                          "src-tauri/capabilities/default.json": _cap(_shell("bash"))})
    assert _rules(out) == {"shell-any-command": "high"}


def test_the_asset_protocol_any_file_is_low_and_counts_toward_a_weak_csp(tmp_path: Path) -> None:
    proto = {"enable": True, "scope": ["**"]}
    out = _run(tmp_path / "a", {"src-tauri/tauri.conf.json": {"app": {"security": {"csp": None, "assetProtocol": proto}}}})
    assert _rules(out) == {"asset-protocol-any-file": "low", "weak-csp-with-system-access": "medium"}
    out = _run(tmp_path / "b", {"src-tauri/tauri.conf.json": {"app": {"security": {
        "csp": "script-src 'self'", "assetProtocol": {"enable": True, "scope": {"allow": ["$APPDATA/**"]}}}}}})
    assert out == []


def test_only_the_capabilities_the_config_names_are_read(tmp_path: Path) -> None:
    conf = {"app": {"security": {"csp": "script-src 'self'", "capabilities": ["main"]}}}
    out = _run(tmp_path, {"src-tauri/tauri.conf.json": conf,
                          "src-tauri/capabilities/main.json": {**_cap("core:default"), "identifier": "main"},
                          "src-tauri/capabilities/unused.json": {**_cap(_shell("bash")), "identifier": "unused"}})
    assert out == []


def test_an_inline_capability_in_the_config_is_read(tmp_path: Path) -> None:
    conf = {"app": {"security": {"csp": "script-src 'self'", "capabilities": [_cap(_shell("sh"))]}}}
    out = _run(tmp_path, {"src-tauri/tauri.conf.json": conf})
    assert _rules(out) == {"shell-any-command": "high"}
    assert out[0].location.startswith("src-tauri/tauri.conf.json:")


def test_list_and_named_list_capability_files_and_toml(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "a/src-tauri/capabilities/list.json": [_cap(_shell("bash"))],
        "b/src-tauri/capabilities/named.json": {"capabilities": [_cap(_shell("bash"))]},
        "c/src-tauri/capabilities/caps.toml": (
            'identifier = "default"\nwindows = ["main"]\n'
            '[[permissions]]\nidentifier = "shell:allow-execute"\n'
            '[[permissions.allow]]\nname = "run"\ncmd = "bash"\nargs = true\n'
        ),
        "d/src-tauri/capabilities/caps.json5": (
            "// app capabilities\n{identifier: 'x', permissions: [],}\n"
        ),
    })
    assert sorted(f.location.split("/")[0] for f in out) == ["a", "b", "c"]


def test_the_pragma_silences_the_file_and_a_quoted_one_does_not(tmp_path: Path) -> None:
    body = json.dumps(_cap(_shell("bash")))
    out = _run(tmp_path, {
        "a/src-tauri/capabilities/c.json5": "// security: allow-tauri-capability-overgrant\n" + body,
        "b/src-tauri/capabilities/c.toml": (
            "# security: allow-tauri-capability-overgrant\nidentifier = 'x'\n[[permissions]]\n"
            "identifier = 'shell:allow-execute'\n[[permissions.allow]]\ncmd = 'bash'\nargs = true\n"
        ),
        "c/src-tauri/capabilities/c.json5": body.replace('"windows"', '"note": "security: allow-tauri-capability-overgrant", "windows"'),
    })
    assert [f.location.split("/")[0] for f in out] == ["c"]


def test_the_pragma_in_the_config_silences_its_inline_capabilities(tmp_path: Path) -> None:
    # #1293 review M2: the inline capabilities were read before the config's pragma was.
    conf = json.dumps({"app": {"security": {"csp": "script-src 'self'", "capabilities": [_cap(_shell("bash"))]}}})
    toml = (
        "[app.security]\ncsp = \"script-src 'self'\"\n[[app.security.capabilities]]\nidentifier = 'x'\n"
        "[[app.security.capabilities.permissions]]\nidentifier = 'shell:allow-execute'\n"
        "[[app.security.capabilities.permissions.allow]]\ncmd = 'bash'\nargs = true\n"
    )
    out = _run(tmp_path, {
        "a/src-tauri/tauri.conf.json5": "// security: allow-tauri-capability-overgrant\n" + conf,
        "b/src-tauri/Tauri.toml": "# security: allow-tauri-capability-overgrant\n" + toml,
        "c/src-tauri/tauri.conf.json5": conf,
        "d/src-tauri/Tauri.toml": toml,
    })
    assert sorted(f.location.split("/")[0] for f in out) == ["c", "d"]
    assert _rules(out) == {"shell-any-command": "high"}


def test_fixture_paths_are_skipped_and_the_same_file_elsewhere_fires(tmp_path: Path) -> None:
    cap = _cap(_shell("bash"))
    out = _run(tmp_path, {"tests/fixtures/app/src-tauri/capabilities/d.json": cap,
                          "app/src-tauri/capabilities/d.json": cap})
    assert [f.location.split(":")[0] for f in out] == ["app/src-tauri/capabilities/d.json"]


def test_a_json_file_outside_a_capabilities_folder_is_not_read(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src-tauri/gen/schemas/desktop-schema.json": _cap(_shell("bash")),
                          "docs/capabilities.md": "shell:allow-execute with args: true"})
    assert out == []


def test_malformed_files_raise_nothing(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src-tauri/tauri.conf.json": "{not json",
                          "src-tauri/capabilities/a.json": "[1, 2,",
                          "src-tauri/capabilities/b.json": '{"permissions": "shell:allow-execute"}',
                          "src-tauri/capabilities/c.json": '{"permissions": [{"identifier": 3, "allow": "x"}]}'})
    assert out == []
