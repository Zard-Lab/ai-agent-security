"""The live-target gate, written down and tested.

**Rule.** Any agentsec command that sends traffic to a target outside the repo keeps a hard
precondition a user cannot switch off by editing a config file or a database row:

- an INTRUSIVE scan (active ZAP, Schemathesis fuzzing, the jwt_tool attack scan, a garak red-team)
  of a REMOTE target is refused unless `--allow-remote-target` is passed on that run, and the
  runner refuses again on its own, so a caller that skips the CLI check still cannot reach it;
- a READ-ONLY scan of a remote target (the Splinter DB lint) needs `--allow-remote-db` or an
  interactive yes;
- `scan-live-url`, which has no repo at all, needs an ownership token on the target before any probe.

The table below classifies every CLI option that names a URL, DSN or target. A new one fails
`test_every_target_option_is_classified` until someone decides its gate here, which is the point:
the gate is a decision made once per option, not a default that new options inherit by accident.
"""
from __future__ import annotations

import argparse
import io
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agentsec import live, net
from agentsec.cli import main

_REMOTE = "https://app.example.com/api"
_LOCAL = "http://localhost:8001/api"

# (subcommand path, option) -> the gate that applies, with the reason in the value.
_GATES: dict[tuple[str, str], str] = {
    ("live", "--target-url"): (
        "passive ZAP baseline runs anywhere by design; --zap-active is intrusive and hard-gated"
    ),
    ("live", "--zap-openapi"): "intrusive: part of the active scan, hard-gated with --target-url",
    ("live", "--db-url"): "read-only: remote needs --allow-remote-db or an interactive yes",
    ("live", "--schemathesis-url"): "intrusive: remote hard-refused without --allow-remote-target",
    ("live", "--jwt-url"): "intrusive: remote hard-refused without --allow-remote-target",
    ("live", "--garak-target"): "intrusive: remote hard-refused without --allow-remote-target",
    ("live", "--supabase-url"): "not a scan: the user's own login for --supabase-login",
    ("scan-live-url", "url"): "ownership token (well-known file or DNS TXT) before any probe",
    ("scan-live-url", "--supabase-url"): (
        "ownership: refused unless it is on the proven page's domain, or is a <ref>.supabase.co host "
        "the page HTML or a same-site script names; "
        "see test_scan_live_url_refuses_an_override_the_owned_page_does_not_reference"
    ),
    ("corpus-scan", "--repos"): "not a live target: clones a repo and reads it statically",
}


class _Stop(Exception):
    pass


def _parser(monkeypatch: pytest.MonkeyPatch) -> argparse.ArgumentParser:
    """The real top-level parser `main()` builds, captured at its `parse_args` call."""
    captured: dict[str, argparse.ArgumentParser] = {}

    def grab(self: argparse.ArgumentParser, *_a: Any, **_k: Any) -> argparse.Namespace:
        captured["p"] = self
        raise _Stop

    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", grab)
    with pytest.raises(_Stop):
        main(["detect", "."])
    return captured["p"]


def _target_options(p: argparse.ArgumentParser, path: tuple[str, ...] = ()) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for a in p._actions:
        if isinstance(a, argparse._SubParsersAction):
            for name, sub in a.choices.items():
                out |= _target_options(sub, (*path, name))
            continue
        if a.metavar in ("URL", "DSN") or (a.dest.endswith(("_url", "_target")) and a.nargs != 0):
            out.add((" ".join(path), a.option_strings[0] if a.option_strings else a.dest))
    return out


def test_every_target_option_is_classified(monkeypatch: pytest.MonkeyPatch) -> None:
    found = _target_options(_parser(monkeypatch))
    assert found, "the parser walk found no target options at all; the walk is broken"
    assert found - set(_GATES) == set(), "a new target-taking option needs a gate decision in _GATES"
    assert set(_GATES) - found == set(), "an option in _GATES no longer exists; drop it from the table"


def _no_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("a refused live scan must not start a process")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(live, "which", lambda _name: "/usr/bin/tool")


@pytest.mark.parametrize(
    ("call", "reason"),
    [
        (lambda: live.run_jwt_tool(_REMOTE), "JWT attack scan refused"),
        (lambda: live.run_garak(_REMOTE), "LLM red-team refused"),
        (lambda: live.run_schemathesis(_REMOTE), "fuzzing refused"),
        (lambda: live.run_zap(_REMOTE, active=True), "active scan refused"),
    ],
    ids=["jwt_tool", "garak", "schemathesis", "zap-active"],
)
def test_intrusive_runner_refuses_a_remote_target_on_its_own(
    monkeypatch: pytest.MonkeyPatch, call: Any, reason: str
) -> None:
    # The runner is the second lock: called directly, with no CLI consent, nothing starts.
    _no_subprocess(monkeypatch)
    r = call()
    assert r.ran is False
    assert reason in r.skip_reason and "--allow-remote-target" in r.skip_reason


def test_local_targets_are_not_refused_by_the_runner_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    # The traded-against direction: a local target still reaches the tool.
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_k: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(live, "which", lambda _name: "/usr/bin/tool")
    assert live.run_jwt_tool(_LOCAL).ran is True
    live.run_garak("http://127.0.0.1:9000/generate")
    assert [c[0] for c in calls] == ["jwt_tool", "garak"]


@pytest.mark.parametrize(
    ("option", "runner", "label"),
    [("--jwt-url", "run_jwt_tool", "jwt_tool"), ("--garak-target", "run_garak", "garak")],
)
@pytest.mark.parametrize("allow", [False, True])
def test_cli_passes_remote_consent_to_the_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    option: str, runner: str, label: str, allow: bool,
) -> None:
    seen: dict[str, Any] = {}

    def fake(url: str, **kwargs: Any) -> live.LiveResult:
        seen.update(kwargs, url=url)
        return live.LiveResult(label, False, skip_reason="stub")

    monkeypatch.setattr(live, runner, fake)
    argv = ["live", str(tmp_path), "--live-only", "--no-fail", option, _REMOTE]
    main([*argv, "--allow-remote-target"] if allow else argv)
    err = capsys.readouterr().err
    assert seen["allow_remote"] is allow
    if allow:
        assert "proceeding (--allow-remote-target set)" in err
    else:
        assert "Refusing intrusive scan" in err and "app.example.com" in err


def test_cli_local_jwt_and_garak_targets_need_no_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[bool] = []

    def fake(_url: str, **kwargs: Any) -> live.LiveResult:
        seen.append(kwargs["allow_remote"])
        return live.LiveResult("x", False, skip_reason="stub")

    monkeypatch.setattr(live, "run_jwt_tool", fake)
    monkeypatch.setattr(live, "run_garak", fake)
    main(["live", str(tmp_path), "--live-only", "--no-fail", "--jwt-url", _LOCAL,
          "--garak-target", "http://127.0.0.1:9000/generate"])
    assert seen == [True, True]
    assert "Refusing" not in capsys.readouterr().err


def test_scan_live_url_runs_no_probe_without_a_verified_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agentsec import livescan

    def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("no probe may run before ownership is verified")

    for name in ("probe_exposed_tables", "probe_public_storage", "probe_pg_graphql", "discover_supabase_config"):
        monkeypatch.setattr(livescan, name, boom)
    main(["scan-live-url", _REMOTE])  # no token: instructions only, every probe would raise
    out = capsys.readouterr()
    assert "requires proof you own this URL" in out.out + out.err
    monkeypatch.setattr(
        livescan, "verify_ownership_file",
        lambda _u, _t: livescan.OwnershipResult(False, "file", "token not found"),
    )
    assert main(["scan-live-url", _REMOTE, "--verify-token", "agentsec-verify-abc"]) == 2


_PROJ = "https://proj.supabase.co"
_WAY_FORWARD = ("behind the page's own domain", "scan the page that loads the Supabase client")


def _stub_ownership_and_probes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Ownership passes and every probe records the URL it was given; the list of probed URLs."""
    from agentsec import livescan

    monkeypatch.setattr(
        livescan, "verify_ownership_file", lambda _u, _t: livescan.OwnershipResult(True, "file", "")
    )
    probed: list[str] = []

    def probe(url: str, _key: str) -> Any:
        probed.append(url)
        return live.LiveResult("probe", True, findings=[])

    for name in ("probe_exposed_tables", "probe_public_storage", "probe_pg_graphql"):
        monkeypatch.setattr(livescan, name, probe)
    return probed


def _run_override(page: str, override: str) -> int:
    return main(["scan-live-url", page, "--verify-token", "t", "--supabase-url", override,
                 "--supabase-anon-key", "anon"])


def _scan_with_override(
    monkeypatch: pytest.MonkeyPatch, override: str, page_text: str, page: str = _REMOTE,
) -> tuple[int, list[str]]:
    """Run scan-live-url on an owned page with an explicit override; the exit code and what was probed."""
    from agentsec import livescan

    probed = _stub_ownership_and_probes(monkeypatch)
    monkeypatch.setattr(livescan, "_page_text", lambda _u, _t, **_k: page_text)
    return _run_override(page, override), probed


def _scan_with_site(
    monkeypatch: pytest.MonkeyPatch, override: str, site: dict[str, str], page: str = "https://app.example/",
) -> tuple[int, list[str], list[str]]:
    """Like `_scan_with_override`, but the real `_page_text` reads `site` (URL -> body) through a stubbed
    `net.urlopen`, so the script leg runs. The exit code, what was probed, and what was fetched."""
    probed = _stub_ownership_and_probes(monkeypatch)
    fetched: list[str] = []

    def urlopen(url: str, timeout: int = 15) -> io.BytesIO:
        fetched.append(url)
        if url not in site:
            raise OSError(f"no such page in the test site: {url}")
        return io.BytesIO(site[url].encode("utf-8"))

    monkeypatch.setattr(net, "urlopen", urlopen)
    return _run_override(page, override), probed, fetched


@pytest.mark.parametrize("page_text", [
    "<html>nothing here</html>",
    'createClient("https://mine.supabase.co")',
    "https://not-someone-else.supabase.co",           # a longer name that ends the same way
    "https://someone-else.supabase.co.evil.test/",    # a longer name that starts the same way
])
def test_scan_live_url_refuses_an_override_the_owned_page_does_not_reference(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], page_text: str,
) -> None:
    from agentsec import livescan

    rc, probed = _scan_with_override(monkeypatch, "https://someone-else.supabase.co", page_text)
    assert rc == 2 and probed == []
    err = capsys.readouterr().err
    assert "refusing to probe" in err and "someone-else.supabase.co" in err
    # What was searched, and the way forward (#1274 review M3).
    assert f"neither the page HTML nor up to {livescan._MAX_SCRIPTS_FETCHED} same-site scripts" in err
    assert all(hint in err for hint in _WAY_FORWARD)


def test_scan_live_url_refuses_an_override_when_the_page_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    rc, probed = _scan_with_override(monkeypatch, "https://someone-else.supabase.co", "")
    assert rc == 2 and probed == []
    err = capsys.readouterr().err
    assert "refusing to probe" in err and "could not read" in err and "someone-else.supabase.co" in err


# What a typical React bundle, an HTML comment and a vendor config put on a page. None of these hosts
# is a Supabase project the page uses (#1274 review M1).
_NON_PROJECT_MENTIONS = (
    'xmlns="http://www.w3.org/2000/svg" https://reactjs.org/docs/error-decoder.html?invariant= '
    "http://localhost:3000 <!-- https://169.254.169.254 --> https://127.0.0.1/x "
    'fetch("https://db.vendor.example/rest/v1/")'
)


@pytest.mark.parametrize("override", [
    "https://www.w3.org",
    "https://reactjs.org",
    "https://localhost",
    "https://localhost:3000",
    "https://127.0.0.1",
    "https://169.254.169.254",
    "https://db.vendor.example",                   # a custom domain the page talks to, not its own
])
def test_scan_live_url_refuses_a_non_project_host_the_page_mentions(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], override: str,
) -> None:
    rc, probed = _scan_with_override(monkeypatch, override, _NON_PROJECT_MENTIONS, page="https://app.example")
    assert (rc, probed) == (2, [])
    err = capsys.readouterr().err
    host = override.removeprefix("https://").split(":")[0]
    assert "refusing to probe" in err and host in err and "is not a Supabase project host" in err
    assert all(hint in err for hint in _WAY_FORWARD)


@pytest.mark.parametrize("page_text", [
    'createClient("https://proj.supabase.co", "k")',
    '{"url":"https:\\/\\/proj.supabase.co"}',
    "see PROJ.supabase.co.",
])
def test_scan_live_url_still_probes_an_override_the_page_references(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], page_text: str,
) -> None:
    rc, probed = _scan_with_override(monkeypatch, _PROJ, page_text)
    assert rc == 0 and probed == [_PROJ] * 3
    assert "refusing" not in capsys.readouterr().err


@pytest.mark.parametrize(("page", "override"), [
    ("https://app.example", "https://app.example/supabase"),
    ("https://app.example", "https://db.app.example:8443"),
    ("https://app.example", "https://db.app.example"),       # a custom Supabase domain on the page's domain
    ("https://www.app.example", "https://app.example"),      # the apex of a www. page
    ("https://www.app.example", "https://db.www.app.example"),
    ("https://localhost", "https://localhost:54321"),        # a local page owns its own host
])
def test_scan_live_url_override_on_the_owned_domain_needs_no_reference(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], page: str, override: str,
) -> None:
    rc, probed = _scan_with_override(monkeypatch, override, "", page=page)
    assert rc == 0 and probed == [override] * 3
    assert "refusing" not in capsys.readouterr().err


@pytest.mark.parametrize(("page", "override"), [
    # Owning www. covers the apex only, not the apex's other subdomains (#1274 review L3).
    ("https://www.app.example", "https://api.app.example"),
    ("https://www.app.example", "https://other.app.example"),
    ("https://www.supabase.co", "https://evil.supabase.co"),
])
def test_scan_live_url_www_page_does_not_cover_its_apex_subdomains(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], page: str, override: str,
) -> None:
    rc, probed = _scan_with_override(monkeypatch, override, "<html></html>", page=page)
    assert (rc, probed) == (2, [])
    err = capsys.readouterr().err
    assert "refusing to probe" in err and override.removeprefix("https://") in err


@pytest.mark.parametrize("override", [
    "http://app.example",                          # plaintext
    "https://app.example@someone-else.supabase.co",
    "https://evilapp.example",
    "https://example",                             # a parent of the page's host
    "https://app.example:notaport",
    "someone-else.supabase.co",
])
def test_scan_live_url_refuses_an_override_that_only_looks_owned(
    monkeypatch: pytest.MonkeyPatch, override: str,
) -> None:
    rc, probed = _scan_with_override(monkeypatch, override, "<html></html>", page="https://app.example")
    assert (rc, probed) == (2, [])


def test_scan_live_url_probes_the_host_it_checked_not_the_raw_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """A browser reads a backslash as a slash and Python does not. The probed URL is rebuilt from the
    host that was checked, so the two readings cannot differ."""
    rc, probed = _scan_with_override(
        monkeypatch, "https://someone-else.supabase.co\\@app.example", "", page="https://app.example")
    assert (rc, probed) == (0, ["https://app.example"] * 3)


# --- the script leg, through the real _page_text (#1274 review M2, L4) ----------------------------

_USES_PROJ = 'createClient("https://proj.supabase.co", "anon")'


def test_scan_live_url_override_named_in_the_page_html_is_probed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    rc, probed, _ = _scan_with_site(monkeypatch, _PROJ, {"https://app.example/": f"<script>{_USES_PROJ}</script>"})
    assert rc == 0 and probed == [_PROJ] * 3
    assert "refusing" not in capsys.readouterr().err


@pytest.mark.parametrize(("src", "script_url"), [
    ("/static/main.js", "https://app.example/static/main.js"),
    ("https://app.example/main.js", "https://app.example/main.js"),
    ("https://cdn.app.example/main.js", "https://cdn.app.example/main.js"),
])
def test_scan_live_url_override_named_only_in_a_same_site_script_is_probed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], src: str, script_url: str,
) -> None:
    site = {"https://app.example/": f'<script src="{src}"></script>', script_url: _USES_PROJ}
    rc, probed, fetched = _scan_with_site(monkeypatch, _PROJ, site)
    assert rc == 0 and probed == [_PROJ] * 3 and script_url in fetched
    assert "refusing" not in capsys.readouterr().err


@pytest.mark.parametrize("script_url", [
    "https://widget.vendor.example/w.js",
    "https://app.example.evil.test/w.js",          # starts like the page's host
    "https://notapp.example/w.js",                 # ends like the page's host
])
def test_scan_live_url_override_named_only_in_a_third_party_script_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], script_url: str,
) -> None:
    """A vendor's bundle naming its own project is not evidence that the page's owner owns it."""
    site = {"https://app.example/": f'<script src="{script_url}"></script>', script_url: _USES_PROJ}
    rc, probed, fetched = _scan_with_site(monkeypatch, _PROJ, site)
    assert (rc, probed) == (2, [])
    assert script_url not in fetched
    err = capsys.readouterr().err
    assert "refusing to probe" in err and "proj.supabase.co" in err and "same-site scripts" in err


def test_scan_live_url_override_named_only_past_the_script_cap_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from agentsec import livescan

    cap = livescan._MAX_SCRIPTS_FETCHED
    urls = [f"https://app.example/s{i}.js" for i in range(cap + 1)]
    site = {"https://app.example/": "".join(f'<script src="{u}"></script>' for u in urls)}
    site.update(dict.fromkeys(urls[:-1], "// nothing"))
    site[urls[-1]] = _USES_PROJ
    rc, probed, fetched = _scan_with_site(monkeypatch, _PROJ, site)
    assert (rc, probed) == (2, [])
    assert urls[:-1] == fetched[1:] and urls[-1] not in fetched
    err = capsys.readouterr().err
    assert "refusing to probe" in err and f"up to {cap} same-site scripts" in err


def test_scan_live_url_third_party_scripts_do_not_use_up_the_script_cap(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """The cap counts same-site scripts, so a page that loads its vendors first is still read."""
    from agentsec import livescan

    vendors = [f"https://vendor{i}.example/v.js" for i in range(livescan._MAX_SCRIPTS_FETCHED)]
    own = "https://app.example/main.js"
    site = {"https://app.example/": "".join(f'<script src="{u}"></script>' for u in [*vendors, own]),
            own: _USES_PROJ}
    rc, probed, fetched = _scan_with_site(monkeypatch, _PROJ, site)
    assert rc == 0 and probed == [_PROJ] * 3
    assert fetched == ["https://app.example/", own]
    assert "refusing" not in capsys.readouterr().err
