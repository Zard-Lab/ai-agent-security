from __future__ import annotations

import json

import pytest

from agentsec.guards.updater_integrity_disabled import UpdaterIntegrityDisabledGuard, _spans
from tests.guards._common import *  # noqa: F401,F403

_G = UpdaterIntegrityDisabledGuard()
_P = "updater-integrity-disabled/"


def _run(tmp_path: Path, files: dict[str, str], features: set[str]) -> list[Finding]:
    for name, body in files.items():
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body, encoding="utf-8")
    out = _G.run(tmp_path, mkprofile(tmp_path, features=features))
    for f in out:
        f.location = f.location.replace("\\", "/")
    return out


def _rules(findings: list[Finding]) -> set[str]:
    return {f.rule for f in findings}


def test_applies_only_to_desktop_updater_stacks(tmp_path: Path) -> None:
    assert _G.applies(mkprofile(tmp_path, features={"electron"}))
    assert _G.applies(mkprofile(tmp_path, features={"tauri"}))
    assert _G.applies(mkprofile(tmp_path, features={"sparkle"}))
    assert not _G.applies(mkprofile(tmp_path, features={"python"}))


def test_electron_builder_signature_check_off_fires_high_in_package_json(tmp_path: Path) -> None:
    out = _run(tmp_path, {"package.json": '{\n "build": {\n  "win": {"verifyUpdateCodeSignature": false}\n }\n}\n'},
               {"electron"})
    assert _rules(out) == {_P + "verify-signature-disabled"}
    assert out[0].severity == "high"
    assert out[0].location == "package.json:3"


def test_electron_builder_yaml_signature_off_and_downgrade(tmp_path: Path) -> None:
    out = _run(tmp_path, {"electron-builder.yml": "win:\n  verifyUpdateCodeSignature: false\nallowDowngrade: true\n"},
               {"electron"})
    assert _rules(out) == {_P + "verify-signature-disabled", _P + "downgrade-allowed"}
    assert {f.rule: f.severity for f in out}[_P + "downgrade-allowed"] == "medium"


def test_signature_check_left_on_or_commented_out_is_silent(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "electron-builder.yml": "win:\n  verifyUpdateCodeSignature: true\n# verifyUpdateCodeSignature: false\n",
        "package.json": '{"build": {"win": {"verifyUpdateCodeSignature": true}}}\n',
    }, {"electron"})
    assert out == []


def test_electron_builder_plain_http_publish_url_fires_high(tmp_path: Path) -> None:
    out = _run(tmp_path, {"package.json":
        '{"build": {"publish": {"provider": "generic", "url": "http://updates.acme.test/app"}}}\n'},
        {"electron"})
    assert _rules(out) == {_P + "plain-http-feed"}
    assert out[0].severity == "high"


def test_electron_builder_publish_list_and_yaml_url(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "package.json": '{"build": {"publish": [{"provider": "generic", "url": "http://a.test/x"}]}}\n',
        "electron-builder.yml": "publish:\n  provider: generic\n  url: http://b.test/y\n",
    }, {"electron"})
    assert [f.rule for f in out] == [_P + "plain-http-feed"] * 2


def test_https_and_loopback_feeds_are_silent(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "package.json": '{"build": {"publish": {"provider": "generic", "url": "https://updates.acme.test/app"}}}\n',
        "electron-builder.yml": "publish:\n  url: http://localhost:8080/updates\n",
        "app-update.yml": "url: http://127.0.0.1:9000/x\n",
    }, {"electron"})
    assert out == []


def test_url_outside_publish_in_package_json_is_not_a_feed(tmp_path: Path) -> None:
    out = _run(tmp_path, {"package.json":
        '{"homepage": "http://acme.test", "repository": {"url": "http://github.test/x"}, '
        '"build": {"publish": {"provider": "github"}}}\n'}, {"electron"})
    assert out == []


def test_autoupdater_allow_downgrade_in_main_process(tmp_path: Path) -> None:
    out = _run(tmp_path, {"main.js": "const { autoUpdater } = require('electron-updater');\n"
                                     "autoUpdater.allowDowngrade = true;\n"}, {"electron"})
    assert _rules(out) == {_P + "downgrade-allowed"}
    out = _run(tmp_path, {"main.js": "const { autoUpdater } = require('electron-updater');\n"
                                     "// autoUpdater.allowDowngrade = true;\n"}, {"electron"})
    assert out == []


def test_tauri_insecure_transport_and_http_endpoint(tmp_path: Path) -> None:
    out = _run(tmp_path, {"src-tauri/tauri.conf.json":
        '{"plugins": {"updater": {"pubkey": "k", "dangerousInsecureTransportProtocol": true,\n'
        '  "endpoints": ["http://updates.acme.test/{{target}}/{{current_version}}"]}}}\n'}, {"tauri"})
    # One cause, one finding: the flag is what makes the http endpoint work.
    assert [(f.rule, f.severity) for f in out] == [(_P + "tauri-insecure-transport", "high")]


def test_tauri_http_endpoint_without_the_flag_is_medium(tmp_path: Path) -> None:
    """A release build refuses it (tauri-plugin-updater's config check), so it is broken, not exploitable."""
    out = _run(tmp_path, {"tauri.conf.json":
        '{"tauri": {"updater": {"active": true,\n  "endpoints": ["https://a.test/x", "http://b.test/x"]}}}\n'},
        {"tauri"})
    assert [(f.rule, f.severity, f.location) for f in out] == [
        (_P + "tauri-http-endpoint", "medium", "tauri.conf.json:2")]


def test_tauri_endpoints_outside_the_updater_are_silent(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "a/tauri.conf.json": '{"app": {"security": {"endpoints": ["http://a.test/x"]}},\n'
                             ' "plugins": {"updater": {"endpoints": ["https://a.test/x"]}}}\n',
        "b/Tauri.toml": '[plugins.updater]\nendpoints = ["https://a.test/x"]\n'
                        '[plugins.other]\nendpoints = ["http://a.test/x"]\n',
    }, {"tauri"})
    assert out == []


def test_tauri_toml_and_json5(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "a/Tauri.toml": "[plugins.updater]\ndangerousInsecureTransportProtocol = true\n"
                        "endpoints = [\"http://u.test/x\"]\n",
        "b/tauri.conf.json5": "{ plugins: { updater: { endpoints: ['http://v.test/x'] } } } // ok\n",
    }, {"tauri"})
    assert sorted((f.location, f.rule) for f in out) == [
        ("a/Tauri.toml:2", _P + "tauri-insecure-transport"),
        ("b/tauri.conf.json5:1", _P + "tauri-http-endpoint"),
    ]


def test_tauri_https_loopback_and_false_are_silent(tmp_path: Path) -> None:
    out = _run(tmp_path, {"tauri.conf.json":
        '{"plugins": {"updater": {"dangerousInsecureTransportProtocol": false,\n'
        '  "endpoints": ["https://u.test/x", "http://localhost:3000/x", "http://[::1]:3000/x"]}}}\n'}, {"tauri"})
    assert out == []


def test_sparkle_plain_http_feed_fires_and_https_is_silent(tmp_path: Path) -> None:
    plist = "<plist><dict><key>SUFeedURL</key><string>{u}</string></dict></plist>\n"
    out = _run(tmp_path, {"mac/Info.plist": plist.format(u="http://updates.acme.test/appcast.xml")},
               {"sparkle"})
    assert _rules(out) == {_P + "plain-http-feed"}
    out = _run(tmp_path, {"mac/Info.plist": plist.format(u="https://updates.acme.test/appcast.xml")},
               {"sparkle"})
    assert out == []


def test_pragma_silences_the_file_in_each_comment_dialect(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "electron-builder.yml": "# security: allow-updater-integrity-disabled\nwin:\n  verifyUpdateCodeSignature: false\n",
        "tauri.conf.json5": "// security: allow-updater-integrity-disabled\n{ plugins: { updater: "
                            "{ dangerousInsecureTransportProtocol: true } } }\n",
    }, {"electron", "tauri"})
    assert out == []


def test_pragma_quoted_in_a_string_does_not_silence(tmp_path: Path) -> None:
    out = _run(tmp_path, {"electron-builder.yml":
        "note: 'security: allow-updater-integrity-disabled'\nwin:\n  verifyUpdateCodeSignature: false\n"},
        {"electron"})
    assert _rules(out) == {_P + "verify-signature-disabled"}


def test_fixture_and_test_paths_are_skipped(tmp_path: Path) -> None:
    body = "win:\n  verifyUpdateCodeSignature: false\n"
    out = _run(tmp_path, {"tests/fixtures/app/electron-builder.yml": body,
                          "desktop/electron-builder.yml": body}, {"electron"})
    assert [f.location for f in out] == ["desktop/electron-builder.yml:2"]


def test_docs_that_quote_the_settings_are_never_read(tmp_path: Path) -> None:
    out = _run(tmp_path, {"README.md": "Set `verifyUpdateCodeSignature: false` to skip. url: http://x.test\n",
                          "docs/updater.md": "dangerousInsecureTransportProtocol: true\n"},
               {"electron", "tauri"})
    assert out == []


@pytest.mark.parametrize("url", [
    "http://localhost@evil.test/x", "http://localhost:80@evil.test/x", "http://localhost.evil.test/x",
    "http://127.0.0.1.evil.test/x", "http://127.0.0.1@evil.test/", "HTTP://updates.acme.test/x",
    # A templated port is loopback only when the template is the whole port.
    "http://localhost:${a}@evil.test/x", "http://localhost:${a@evil.test}/x",
    "http://localhost:{{p}}@evil.test/x", "http://localhost:{{p@evil.test}}/x",
])
def test_a_host_that_only_looks_local_still_fires(tmp_path: Path, url: str) -> None:
    out = _run(tmp_path, {"electron-builder.yml": f"publish:\n  url: {url}\n"}, {"electron"})
    assert [(f.rule, f.location) for f in out] == [(_P + "plain-http-feed", "electron-builder.yml:2")]


@pytest.mark.parametrize("url", [
    "http://localhost", "http://localhost:8080/x", "http://localhost?c=1", "http://127.0.0.1:9000",
    "http://[::1]:3000/x", "http://app.localhost/x", "http://0.0.0.0:1/x", "HTTP://LOCALHOST/x",
    "http://localhost:${PORT}/x", "http://localhost:${PORT}", "http://localhost:{{port}}/x",
    "http://127.0.0.1:{{ port }}",
])
def test_every_loopback_form_is_silent(tmp_path: Path, url: str) -> None:
    assert _run(tmp_path, {"electron-builder.yml": f"publish:\n  url: {url}\n"}, {"electron"}) == []


@pytest.mark.parametrize(("name", "body"), [
    ("electron-builder.yml", "publish: {provider: generic, url: http://localhost:8080}\n"),
    ("electron-builder.yml", "publish: {provider: generic, url: http://localhost}\n"),
    ("electron-builder.yml", "publish: {url: http://localhost:8080, provider: generic}\n"),
    ("electron-builder.yml", "publish: [{provider: generic, url: http://localhost}]\n"),
    ("electron-builder.yml", "publish: {\n  url: http://localhost:8080,\n  provider: generic\n}\n"),
    ("electron-builder.yml", "publish: {url: http://localhost:8080\n}\n"),
    ("electron-builder.yml", "publish:\n  - url: http://localhost:8080\n    provider: generic\n"),
    ("electron-builder.yml", "publish:\r\n  url: http://localhost:8080 # dev server\r\n  provider: generic\r\n"),
    ("package.json", '{"build": {"publish": {"url": "http://localhost:8080"}}}\n'),
    ("electron-builder.json5", "{ publish: { url: 'http://127.0.0.1' } }\n"),
    ("tauri.conf.json", '{"plugins": {"updater": {"endpoints": ["http://localhost", "http://[::1]"]}}}\n'),
    ("Info.plist", "<plist><dict><key>SUFeedURL</key><string> http://localhost:8080 </string></dict></plist>\n"),
])
def test_every_way_a_loopback_value_ends_is_silent(tmp_path: Path, name: str, body: str) -> None:
    """The loopback host is judged on what follows it in the file: a closing quote, the end of the line,
    or the `}` / `]` / `, ` that ends a flow value. The flow forms fired at 719cbde1, reading the url as
    `http://localhost:8080}`."""
    assert _run(tmp_path, {name: body}, {"electron", "tauri", "sparkle"}) == []


# Every character either URL capture stops at (`_URL_KEY`, `_HTTP_URL`), plus `}`. Placed after a
# loopback host it may sit inside userinfo, which makes evil.test the host.
_DELIMITERS = [" ", "\t", '"', "'", ",", "]", "}", ")", "<", ">"]


@pytest.mark.parametrize("delim", _DELIMITERS)
def test_a_loopback_host_cut_by_a_capture_delimiter_still_fires(tmp_path: Path, delim: str) -> None:
    url = f"http://localhost{delim}x@evil.test/"
    out = _run(tmp_path, {
        "a/electron-builder.yml": f"publish:\n  url: {url}\n",
        "b/package.json": json.dumps({"build": {"publish": {"url": url}}}) + "\n",
        "c/tauri.conf.json": json.dumps({"plugins": {"updater": {"endpoints": [url]}}}) + "\n",
    }, {"electron", "tauri"})
    assert sorted((f.location, f.rule) for f in out) == [
        ("a/electron-builder.yml:2", _P + "plain-http-feed"),
        ("b/package.json:1", _P + "plain-http-feed"),
        ("c/tauri.conf.json:1", _P + "tauri-http-endpoint"),
    ]


@pytest.mark.parametrize("body", [
    "publish:\n  url: http://localhost, x@evil.test/\n",
    "publish:\n  url: http://localhost\n    x@evil.test/\n",
    "publish:\n  url: http://localhost,\n    x@evil.test/\n",
    "publish: {url: http://localhost x@evil.test/}\n",
    "publish: {url: http://localhost\n  x@evil.test/}\n",
    "publish: [{url: 'http://localhost\"x@evil.test/'}]\n",
    "publish:\n  url: 'http://localhost''@evil.test/'\n",
    "publish: {url: http://localhost,x@evil.test/}\n",
])
def test_a_bare_yaml_value_that_runs_on_past_the_host_still_fires(tmp_path: Path, body: str) -> None:
    """A block scalar runs to the end of its line and folds a deeper-indented next line in; a flow
    scalar keeps a space. Either way the text after the host is part of the url."""
    out = _run(tmp_path, {"electron-builder.yml": body}, {"electron"})
    assert _rules(out) == {_P + "plain-http-feed"}


def test_a_flow_mapping_feed_is_reported_without_its_closing_brace(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "a/electron-builder.yml": "publish: {provider: generic, url: http://a.test/x}\n",
        "b/electron-builder.yml": "publish: {provider: generic, url: http://a.test/{arch}/x}\n",
        "c/electron-builder.yml": "publish: {provider: generic, url: http://a.test/{arch}}\n",
    }, {"electron"})
    assert sorted(f.message.split("`")[1] for f in out) == [
        "http://a.test/x", "http://a.test/{arch}", "http://a.test/{arch}/x",
    ]


def test_a_plist_loopback_host_cut_inside_userinfo_still_fires(tmp_path: Path) -> None:
    plist = "<plist><dict><key>SUFeedURL</key><string>http://localhost,x@evil.test/</string></dict></plist>\n"
    out = _run(tmp_path, {"mac/Info.plist": plist}, {"sparkle"})
    assert _rules(out) == {_P + "plain-http-feed"}


def test_yaml_url_outside_publish_is_not_a_feed(tmp_path: Path) -> None:
    out = _run(tmp_path, {"electron-builder.yml":
        "extraMetadata:\n  url: http://x.test\npublish:\n  provider: github\n"
        "nsis:\n  url: http://y.test\n"}, {"electron"})
    assert out == []


@pytest.mark.parametrize(("body", "line"), [
    ("publish: {provider: generic, url: http://a.test/x}\n", 1),
    ("publish: [{provider: generic, url: 'http://a.test/x'}]\n", 1),
    ("publish:\n- provider: generic\n  url: http://a.test/x\n", 3),
    ("win:\n  publish:\n    - provider: generic\n\n      url: http://a.test/x\nmac: {}\n", 5),
    ("publish:\n  - url: http://a.test/x\n", 2),
    ("publish: &feed\n  url: http://a.test/x\n", 2),
    ("publish: !!map\n  url: http://a.test/x\n", 2),
    ("win:\n  - publish: &p !!map\n      url: http://a.test/x\n", 3),
])
def test_every_yaml_publish_shape_fires(tmp_path: Path, body: str, line: int) -> None:
    out = _run(tmp_path, {"electron-builder.yml": body}, {"electron"})
    assert [(f.rule, f.location) for f in out] == [(_P + "plain-http-feed", f"electron-builder.yml:{line}")]


def test_an_anchored_publish_block_ends_at_its_sibling(tmp_path: Path) -> None:
    out = _run(tmp_path, {"electron-builder.yml":
        "extraMetadata: &meta\n  url: http://x.test\npublish: &p\n  provider: github\n"
        "nsis:\n  url: http://y.test\nmac:\n  publish: *p\n  url: http://z.test\n"}, {"electron"})
    assert out == []


def test_yaml_is_read_for_publish_only(tmp_path: Path) -> None:
    """Asking for another key's spans in a YAML file is an error, not a silent read of `publish`."""
    with pytest.raises(KeyError):
        _spans(tmp_path / "electron-builder.yml", "updater:\n  url: http://a.test\n", "updater")


def test_publish_in_json5_and_toml_is_scoped_too(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "a/electron-builder.json5": "{ extra: { url: 'http://no.test' },\n  publish: { url: 'http://a.test/x' } }\n",
        "b/electron-builder.toml": "[extra]\nurl = \"http://no.test\"\n[[publish]]\nurl = \"http://b.test/x\"\n",
    }, {"electron"})
    assert sorted(f.location for f in out) == ["a/electron-builder.json5:2", "b/electron-builder.toml:4"]


def test_app_update_yml_is_the_feed_itself(tmp_path: Path) -> None:
    out = _run(tmp_path, {"app-update.yml": "provider: generic\nurl: http://a.test/x\n"}, {"electron"})
    assert [f.location for f in out] == ["app-update.yml:2"]


def test_downgrade_false_and_publish_without_a_url_are_silent(tmp_path: Path) -> None:
    out = _run(tmp_path, {
        "electron-builder.yml": "allowDowngrade: false\npublish:\n  provider: github\n",
        "main.js": "const { autoUpdater } = require('electron-updater');\nautoUpdater.allowDowngrade = false;\n",
    }, {"electron"})
    assert out == []


def test_allow_downgrade_needs_the_electron_updater_in_the_file(tmp_path: Path) -> None:
    out = _run(tmp_path, {"lib/x.js": "foo.allowDowngrade = true; // updater unrelated\n"}, {"electron"})
    assert out == []


def test_yaml_capitalised_boolean_and_flow_mapping_fire(tmp_path: Path) -> None:
    out = _run(tmp_path, {"electron-builder.yml": "win: {verifyUpdateCodeSignature: False}\n"}, {"electron"})
    assert _rules(out) == {_P + "verify-signature-disabled"}


def test_a_bom_does_not_hide_the_feed_and_the_line_is_the_feed_line(tmp_path: Path) -> None:
    out = _run(tmp_path, {"package.json":
        '\ufeff{"homepage": "http://a.test/x",\n "build": {"publish": {"url": "http://a.test/x"},}}\n'},
        {"electron"})
    assert [f.location for f in out] == ["package.json:2"]
