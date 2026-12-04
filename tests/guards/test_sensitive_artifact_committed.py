from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentsec.guards import sensitive_artifact_committed as sac
from agentsec.guards.sensitive_artifact_committed import SensitiveArtifactCommittedGuard
from tests.conftest import mkprofile

_TF = "sensitive-artifact-committed/terraform-state-committed"
_VPN = "sensitive-artifact-committed/vpn-client-config-committed"
_KUBE = "sensitive-artifact-committed/kubeconfig-credentials-committed"
_HAR = "sensitive-artifact-committed/har-capture-committed"

# Secret-looking values, assembled from fragments so no real-looking key sits in this file.
_WG_KEY = "kT3pQ9xLm2vB7nR5" + "cW8yH1dF4gJ6sA0z" + "UeIoXaPb2Mc="
_TOKEN = "tok" + "en-value-0123456789abcdef"
_B64 = "QWxsIHlvdXIgYmFzZSBhcmUgYmVsb25nIHRvIHVz" + "QWxsIHlvdXIgYmFzZQ=="
_SECRETS = (_WG_KEY, _TOKEN, _B64, "hunter2hunter2", "sessionvalue12345678")


def _cases(argname: str, values: list[object]) -> pytest.MarkDecorator:
    """parametrize with short ASCII ids: the values are multi-line or bracket-heavy payloads that
    would otherwise become test node ids."""
    return pytest.mark.parametrize(argname, values, ids=[f"case{i}" for i in range(len(values))])


def _run(tmp_path: Path, files: dict[str, str | bytes], archive: frozenset[str] = frozenset()):
    for name, content in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8", newline="")
    profile = mkprofile(tmp_path, features=set())
    if archive:
        profile.archive_segments = archive
    return SensitiveArtifactCommittedGuard().run(tmp_path, profile)


def _rules(findings) -> list[str]:
    return [f.rule for f in findings]


def _state(resources: object = None, outputs: object = None, **extra: object) -> str:
    doc: dict[str, object] = {"version": 4, "terraform_version": "1.5.0", "serial": 2, "lineage": "abc"}
    doc["outputs"] = {} if outputs is None else outputs
    doc["resources"] = [] if resources is None else resources
    doc.update(extra)
    return json.dumps(doc)


_RES = [{"type": "aws_db_instance", "name": "db", "instances": [{"attributes": {"password": "hunter2hunter2"}}]}]


def _har(headers: list[dict[str, str]], post: dict | None = None, cookies: list | None = None) -> str:
    req: dict[str, object] = {"method": "POST", "headers": headers}
    if post is not None:
        req["postData"] = post
    if cookies is not None:
        req["cookies"] = cookies
    return json.dumps({"log": {"version": "1.2", "entries": [{"request": req, "response": {"headers": []}}]}})


def test_applies_on_any_stack(tmp_path: Path) -> None:
    assert SensitiveArtifactCommittedGuard().applies(mkprofile(tmp_path, features=set()))


# --- terraform state -----------------------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "terraform.tfstate", "infra/prod/terraform.tfstate", "terraform.tfstate.backup", "x/env.tfstate",
    "TERRAFORM.TFSTATE", "a/b/c/d/Prod.TfState.Backup", "terraform.tfstate.d/staging/terraform.tfstate",
])
def test_state_fires(tmp_path: Path, name: str) -> None:
    f = _run(tmp_path, {name: _state(resources=_RES)})
    assert _rules(f) == [_TF]
    assert f[0].severity == "high"
    assert f[0].location.endswith(":1")
    assert "hunter2hunter2" not in f[0].message + f[0].remediation


def test_state_outputs_only_fires(tmp_path: Path) -> None:
    f = _run(tmp_path, {"terraform.tfstate": _state(outputs={"pw": {"value": "x", "sensitive": True}})})
    assert _rules(f) == [_TF]


def test_state_crlf_bom_and_tabs_still_fires(tmp_path: Path) -> None:
    body = _state(resources=_RES).replace(", ", ",\r\n\t")
    f = _run(tmp_path, {"terraform.tfstate": "﻿" + body})
    assert _rules(f) == [_TF]


def test_state_v3_modules_fires(tmp_path: Path) -> None:
    doc = {"version": 3, "terraform_version": "0.11.14", "serial": 1, "lineage": "l",
           "modules": [{"path": ["root"], "outputs": {}, "resources": {"aws_instance.a": {"type": "aws_instance"}}}]}
    assert _rules(_run(tmp_path, {"terraform.tfstate": json.dumps(doc)})) == [_TF]


def test_state_empty_skeleton_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"terraform.tfstate": _state()}) == []
    doc = {"version": 3, "terraform_version": "0.11.0", "serial": 1, "modules": [{"resources": {}, "outputs": {}}]}
    assert _run(tmp_path, {"b.tfstate": json.dumps(doc)}) == []


def test_state_provider_cache_dir_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {".terraform/terraform.tfstate": _state(resources=_RES)}) == []


def test_state_fixture_path_silent_but_real_path_fires(tmp_path: Path) -> None:
    assert _run(tmp_path, {"tests/fixtures/terraform.tfstate": _state(resources=_RES)}) == []
    assert _rules(_run(tmp_path, {"infra/terraform.tfstate": _state(resources=_RES)})) == [_TF]


def test_state_archive_segment_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"old/terraform.tfstate": _state(resources=_RES)}, archive=frozenset({"old"})) == []


@_cases("content", [
    "", "not json", "{", '{"terraform_version": "1.0"', "[]", '{"a": 1}', "null",
    '{"version": 4, "serial": 1, "resources": [{"a": 1}]}',  # no terraform_version: not state
    '{"terraform_version": 5, "serial": 1, "resources": [{"a": 1}]}',
    "[" * 100000,  # deep nesting must not raise
    '{"terraform_version":"1","serial":' + "9" * 6000 + ',"resources":[1]}',  # huge integer
])
def test_state_malformed_silent(tmp_path: Path, content: str) -> None:
    assert _run(tmp_path, {"terraform.tfstate": content}) == []


def test_state_oversized_silent_not_raising(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = _state(resources=_RES)
    assert _rules(_run(tmp_path, {"terraform.tfstate": body})) == [_TF]  # under the cap: fires
    monkeypatch.setattr(sac, "_JSON_MAX_BYTES", len(body.encode()) - 1)
    assert _run(tmp_path, {"terraform.tfstate": body}) == []  # over the cap: silent


def test_state_gitignored_silent(tmp_path: Path) -> None:
    # Pins the tree walk honouring .gitignore. Known limit, not a claim that the file is untracked:
    # a state committed BEFORE the ignore rule was added is still tracked, and this guard cannot see it.
    f = _run(tmp_path, {".gitignore": "*.tfstate\n", "terraform.tfstate": _state(resources=_RES)})
    assert f == []


def test_plain_json_not_named_state_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"config.json": _state(resources=_RES)}) == []


# --- VPN -----------------------------------------------------------------------------------------


def test_wireguard_private_key_fires(tmp_path: Path) -> None:
    f = _run(tmp_path, {"vpn/wg0.conf": f"[Interface]\nPrivateKey = {_WG_KEY}\nAddress = 10.0.0.2/32\n"})
    assert _rules(f) == [_VPN]
    assert f[0].severity == "high"
    assert _WG_KEY not in f[0].message


def test_wireguard_crlf_tabs_uppercase_ext(tmp_path: Path) -> None:
    f = _run(tmp_path, {"WG0.CONF": f"[INTERFACE]\r\n\tPRIVATEKEY=\t{_WG_KEY}\r\n"})
    assert _rules(f) == [_VPN]


@_cases("value", [
    "<PRIVATE_KEY>", "YOUR_PRIVATE_KEY", "", "xxxx", "A" * 43 + "=", "base64-private-key-here",
    "short=", "${WG_PRIVATE_KEY}",
])
def test_wireguard_placeholders_silent(tmp_path: Path, value: str) -> None:
    assert _run(tmp_path, {"wg0.conf": f"[Interface]\nPrivateKey = {value}\n"}) == []


def test_wireguard_key_outside_interface_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"wg0.conf": f"[Peer]\nPrivateKey = {_WG_KEY}\n"}) == []


def test_unrelated_conf_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"nginx.conf": "server {\n listen 80;\n}\n", "app.conf": "[Interface]\nname = eth0\n"}) == []


_OVPN_BASE = "client\ndev tun\nproto udp\nremote vpn.example.net 1194\n"


def test_openvpn_inline_auth_user_pass_fires_medium(tmp_path: Path) -> None:
    body = _OVPN_BASE + "<auth-user-pass>\nalice\nhunter2hunter2\n</auth-user-pass>\n"
    f = _run(tmp_path, {"client.ovpn": body, "work.conf": body, "UPPER.OVPN": body})
    assert _rules(f) == [_VPN] * 3
    assert {x.severity for x in f} == {"medium"}
    assert all("hunter2hunter2" not in x.message for x in f)


def test_openvpn_crlf_fires(tmp_path: Path) -> None:
    body = (_OVPN_BASE + "<auth-user-pass>\nalice\nhunter2hunter2\n</auth-user-pass>\n").replace("\n", "\r\n")
    assert _rules(_run(tmp_path, {"c.ovpn": body})) == [_VPN]


@_cases("block", [
    "auth-user-pass creds.txt\n",  # a path reference, not inline creds
    "auth-user-pass\n",
    "<auth-user-pass>\nalice\n</auth-user-pass>\n",
    "<auth-user-pass>\nalice\nYOUR_PASSWORD\n</auth-user-pass>\n",
    "<auth-user-pass>\nalice\n<password>\n</auth-user-pass>\n",
    "<auth-user-pass>\nalice\nxxxx\n</auth-user-pass>\n",
    "<auth-user-pass>\n</auth-user-pass>\n",
])
def test_openvpn_non_inline_or_placeholder_silent(tmp_path: Path, block: str) -> None:
    assert _run(tmp_path, {"c.ovpn": _OVPN_BASE + block}) == []


def test_conf_with_auth_block_but_not_openvpn_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"x.conf": "<auth-user-pass>\nalice\nhunter2hunter2\n</auth-user-pass>\n"}) == []


def test_openvpn_inline_key_left_to_pem_guard(tmp_path: Path) -> None:
    body = _OVPN_BASE + "<key>\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n</key>\n"
    assert _run(tmp_path, {"c.ovpn": body}) == []


def test_vpn_fixture_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"examples/wg0.conf": f"[Interface]\nPrivateKey = {_WG_KEY}\n"}) == []


def test_vpn_oversized_silent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = "[Interface]\nPrivateKey = " + _WG_KEY + "\n"
    assert _rules(_run(tmp_path, {"wg0.conf": body})) == [_VPN]  # under the cap: fires
    monkeypatch.setattr(sac, "_TEXT_MAX_BYTES", len(body.encode()) - 1)
    assert _run(tmp_path, {"wg0.conf": body}) == []  # over the cap: silent


# --- kubeconfig ----------------------------------------------------------------------------------


def _kube(user: str) -> str:
    return f"apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: https://k\nusers:\n- name: u\n  user:\n{user}\ncontexts: []\n"


@pytest.mark.parametrize("name", [
    "kubeconfig", "deploy/prod.kubeconfig", "prod.kubeconfig.yaml", ".kube/config", "KUBECONFIG", "kubeconfig.yml",
])
def test_kube_token_fires(tmp_path: Path, name: str) -> None:
    f = _run(tmp_path, {name: _kube(f"    token: {_TOKEN}")})
    assert _rules(f) == [_KUBE]
    assert f[0].severity == "high"
    assert _TOKEN not in f[0].message
    assert "token" in f[0].message


def test_kube_client_key_data_and_password_fire(tmp_path: Path) -> None:
    f = _run(tmp_path, {"a.kubeconfig": _kube(f"    client-key-data: {_B64}")})
    assert _rules(f) == [_KUBE] and "client-key-data" in f[0].message and _B64 not in f[0].message
    f = _run(tmp_path, {"b.kubeconfig": _kube("    username: admin\n    password: hunter2hunter2")})
    assert _rules(f)[-1] == _KUBE


def test_kube_crlf_tabs_and_quotes_fire(tmp_path: Path) -> None:
    body = _kube(f'\ttoken: "{_TOKEN}"  # note').replace("\n", "\r\n")
    assert _rules(_run(tmp_path, {"kubeconfig": body})) == [_KUBE]


@_cases("user", [
    "    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: aws\n      args: [eks, get-token]",
    "    auth-provider:\n      name: gcp\n      config:\n        cmd-path: gcloud",
    "    token: ${KUBE_TOKEN}",
    "    token: REDACTED",
    "    token: <token>",
    "    token: ''",
    "    token:",
    "    client-key-data: DATA+OMITTED",
    "    client-key-data: REDACTED",
    "    client-key: /home/u/.kube/key.pem\n    client-certificate: /home/u/c.pem",
    "    tokenFile: /var/run/secrets/token",
    "    password: changeme",
    "    password: YOUR_PASSWORD",
])
def test_kube_non_literal_credentials_silent(tmp_path: Path, user: str) -> None:
    assert _run(tmp_path, {"kubeconfig": _kube(user)}) == []


def test_kube_token_outside_users_section_silent(tmp_path: Path) -> None:
    doc = f"apiVersion: v1\nkind: Config\nextensions:\n- name: e\n  extension:\n    token: {_TOKEN}\nusers: []\n"
    assert _run(tmp_path, {"kubeconfig": doc}) == []


def test_kube_not_kind_config_silent(tmp_path: Path) -> None:
    doc = f"kind: Secret\nusers:\n- name: u\n  user:\n    token: {_TOKEN}\n"
    assert _run(tmp_path, {"kubeconfig": doc}) == []


def test_config_outside_dot_kube_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"app/config": _kube(f"    token: {_TOKEN}")}) == []


def test_kube_fixture_silent(tmp_path: Path) -> None:
    assert _run(tmp_path, {"test/data/kubeconfig": _kube(f"    token: {_TOKEN}")}) == []


# --- HAR -----------------------------------------------------------------------------------------


def test_har_authorization_fires_medium(tmp_path: Path) -> None:
    f = _run(tmp_path, {"cap/session.har": _har([{"name": "Authorization", "value": "Bearer " + _TOKEN}])})
    assert _rules(f) == [_HAR]
    assert f[0].severity == "medium"
    assert _TOKEN not in f[0].message and "Authorization header" in f[0].message


def test_har_cookie_setcookie_uppercase_name_and_ext(tmp_path: Path) -> None:
    hdr = [{"name": "COOKIE", "value": "sid=sessionvalue12345678; theme=a"},
           {"name": "set-cookie", "value": "sid=sessionvalue12345678; Path=/; HttpOnly"}]
    f = _run(tmp_path, {"NET.HAR": _har(hdr)})
    assert _rules(f) == [_HAR]
    assert "Cookie header" in f[0].message and "Set-Cookie header" in f[0].message
    assert "sessionvalue12345678" not in f[0].message


def test_har_post_data_password_params_and_text(tmp_path: Path) -> None:
    f = _run(tmp_path, {"a.har": _har([], post={"params": [{"name": "password", "value": "hunter2hunter2"}]})})
    assert _rules(f) == [_HAR] and "postData password field" in f[0].message
    f = _run(tmp_path, {"b.har": _har([], post={"text": '{"user": "a", "access_token": "' + _TOKEN + '"}'})})
    assert "postData token field" in f[-1].message
    f = _run(tmp_path, {"c.har": _har([], post={"text": "user=a&passwd=hunter2hunter2"})})
    assert "postData password field" in f[-1].message
    assert all("hunter2hunter2" not in x.message for x in f)


def test_har_cookie_array_fires(tmp_path: Path) -> None:
    f = _run(tmp_path, {"a.har": _har([], cookies=[{"name": "sid", "value": "sessionvalue12345678"}])})
    assert _rules(f) == [_HAR]


def test_har_crlf_pretty_printed_fires(tmp_path: Path) -> None:
    text = json.dumps(json.loads(_har([{"name": "Authorization", "value": "Basic " + _TOKEN}])), indent="\t")
    assert _rules(_run(tmp_path, {"a.har": text.replace("\n", "\r\n")})) == [_HAR]


@_cases("headers", [
    [{"name": "Authorization", "value": ""}],
    [{"name": "Authorization", "value": "Bearer "}],
    [{"name": "Authorization", "value": "Bearer REDACTED"}],
    [{"name": "Authorization", "value": "[REDACTED]"}],
    [{"name": "Authorization", "value": "Bearer ********"}],
    [{"name": "Authorization", "value": "Bearer <token>"}],
    [{"name": "Cookie", "value": "sid=REDACTED"}],
    [{"name": "Cookie", "value": "a=b"}],
    [{"name": "Set-Cookie", "value": "lang=en; Path=/; Secure"}],
    [{"name": "Accept", "value": "application/json"}, {"name": "X-Other", "value": _TOKEN}],
])
def test_har_redacted_or_irrelevant_headers_silent(tmp_path: Path, headers: list[dict[str, str]]) -> None:
    assert _run(tmp_path, {"a.har": _har(headers)}) == []


def test_har_post_data_placeholder_silent(tmp_path: Path) -> None:
    f = _run(tmp_path, {"a.har": _har([], post={"params": [{"name": "password", "value": "REDACTED"},
                                                           {"name": "username", "value": "alice"}]})})
    assert f == []


def test_har_fixture_silent(tmp_path: Path) -> None:
    hdr = [{"name": "Authorization", "value": "Bearer " + _TOKEN}]
    assert _run(tmp_path, {"tests/data/a.har": _har(hdr), "fixtures/b.har": _har(hdr)}) == []


@_cases("content", [
    "", "{", "[]", '{"log": 1}', '{"log": {"entries": "x"}}', '{"log": {"entries": [1, null, "a"]}}',
    '{"log": {"entries": [{"request": {"headers": "Authorization"}}]}}',
    '{"log": {"entries": [{"request": {"headers": [1, {"name": 5, "value": 6}]}}]}}',
    "[" * 100000,
])
def test_har_malformed_silent(tmp_path: Path, content: str) -> None:
    assert _run(tmp_path, {"a.har": content}) == []


def test_har_oversized_silent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = _har([{"name": "Authorization", "value": "Bearer " + _TOKEN}])
    assert _rules(_run(tmp_path, {"a.har": body})) == [_HAR]  # under the cap: fires
    monkeypatch.setattr(sac, "_JSON_MAX_BYTES", len(body.encode()) - 1)
    assert _run(tmp_path, {"a.har": body}) == []  # over the cap: silent


# --- cross-cutting -------------------------------------------------------------------------------


def test_no_finding_ever_carries_a_secret_value(tmp_path: Path) -> None:
    f = _run(tmp_path, {
        "terraform.tfstate": _state(resources=_RES),
        "wg0.conf": f"[Interface]\nPrivateKey = {_WG_KEY}\n",
        "kubeconfig": _kube(f"    token: {_TOKEN}\n    client-key-data: {_B64}"),
        "a.har": _har([{"name": "Authorization", "value": "Bearer " + _TOKEN}]),
    })
    assert sorted(_rules(f)) == sorted([_TF, _VPN, _KUBE, _HAR])
    for x in f:
        blob = " ".join([x.message, x.remediation, x.title, x.location])
        assert not any(s in blob for s in _SECRETS)


def test_canary_plant_fires_every_rule(tmp_path: Path) -> None:
    plant = SensitiveArtifactCommittedGuard.canary_plant
    assert plant is not None
    f = _run(tmp_path, dict(plant.files))
    assert {x.rule for x in f} == set(plant.expects)
