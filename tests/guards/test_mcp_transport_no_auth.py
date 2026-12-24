from __future__ import annotations

import pytest

from agentsec.findings import Finding
from agentsec.guards.mcp_transport_no_auth import McpTransportNoAuthGuard
from tests._timing import assert_growth
from tests.guards._common import *  # noqa: F401,F403


def _mcp_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"mcp", "llm", "python"}, python_dirs=["."])


def _mcp_js_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"mcp", "llm", "javascript"})


def test_flags_sse_transport_with_no_auth_marker(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text(
        "from mcp.server.sse import SSEServerTransport\n"
        "from mcp.server import Server\n"
        "\n"
        "app = Server('my-server')\n"
        "transport = SSEServerTransport('/messages')\n"
        "\n"
        "def main():\n"
        "    app.run(transport='sse', host='0.0.0.0', port=8080)\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert len(findings) == 1
    assert findings[0].rule == "mcp-transport-no-auth/http-transport-unauthenticated"
    assert findings[0].severity == "critical"
    # Line-anchors on the FIRST line matching any transport signal -- here that's the
    # `SSEServerTransport` import on line 1, not the later `.run(transport='sse', ...)`
    # call on line 8; both are real transport signals, the guard doesn't privilege one.
    assert findings[0].location == "server.py:1"


def test_flags_streamable_http_transport_with_unset_host(tmp_path: Path) -> None:
    # No explicit host literal at all -- the SDK's own default bind is not loopback-only,
    # so this must still fire (mirrors the real CVE-2026-59971 shape: no security_settings,
    # no explicit host, binds 0.0.0.0 by the framework's own default).
    (tmp_path / "server.py").write_text(
        "from mcp.server.streamable_http import StreamableHTTPServerTransport\n"
        "\n"
        "def main():\n"
        "    app.run(transport='streamable-http', port=8080)\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert len(findings) == 1


def test_stdio_only_server_does_not_fire(tmp_path: Path) -> None:
    # FP bait: stdio transport has no network exposure by construction -- must not fire.
    (tmp_path / "server.py").write_text(
        "from mcp.server import Server\n"
        "\n"
        "app = Server('my-server')\n"
        "\n"
        "def main():\n"
        "    app.run(transport='stdio')\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


def test_explicit_loopback_bind_does_not_fire(tmp_path: Path) -> None:
    # FP bait: explicitly bound to localhost -- not network-reachable from another host.
    (tmp_path / "server.py").write_text(
        "from mcp.server.sse import SSEServerTransport\n"
        "\n"
        "def main():\n"
        "    app.run(transport='sse', host='127.0.0.1', port=8080)\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


def test_auth_provider_present_does_not_fire(tmp_path: Path) -> None:
    # FP bait: a real auth marker anywhere in the file silences the guard, even with a
    # bind-all host -- the whole-file marker check errs toward not double-flagging a server
    # that visibly wires SOME auth mechanism, matching mcp-tool-unverified's own trust-marker
    # philosophy.
    (tmp_path / "server.py").write_text(
        "from mcp.server.sse import SSEServerTransport\n"
        "from mcp.server.auth.provider import TokenVerifier\n"
        "\n"
        "def main():\n"
        "    app.run(transport='sse', host='0.0.0.0', port=8080)\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


def test_bearer_token_check_marker_does_not_fire(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text(
        "from mcp.server.sse import SSEServerTransport\n"
        "\n"
        "def check(req):\n"
        "    token = req.headers.get('Authorization')\n"
        "    if not token or not token.startswith('Bearer '):\n"
        "        raise PermissionError\n"
        "\n"
        "def main():\n"
        "    app.run(transport='sse', host='0.0.0.0', port=8080)\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


def test_non_mcp_http_server_does_not_fire(tmp_path: Path) -> None:
    # FP bait: a plain, unrelated Python web server with no MCP transport signal at all.
    (tmp_path / "server.py").write_text(
        "import http.server\n"
        "\n"
        "server = http.server.HTTPServer(('0.0.0.0', 8080), http.server.BaseHTTPRequestHandler)\n"
        "server.serve_forever()\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


def test_pragma_suppresses_finding(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text(
        "from mcp.server.sse import SSEServerTransport\n"
        "# security: allow-mcp-transport-no-auth\n"
        "\n"
        "def main():\n"
        "    app.run(transport='sse', host='0.0.0.0', port=8080)\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


def test_applies_requires_mcp_and_python_features(tmp_path: Path) -> None:
    guard = McpTransportNoAuthGuard()
    assert guard.applies(mkprofile(tmp_path, features={"mcp", "python"})) is True
    assert guard.applies(mkprofile(tmp_path, features={"python"})) is False
    # widening: the JS/TS rule applies on mcp + javascript/typescript too.
    assert guard.applies(mkprofile(tmp_path, features={"mcp", "typescript"})) is True
    assert guard.applies(mkprofile(tmp_path, features={"mcp", "javascript"})) is True
    assert guard.applies(mkprofile(tmp_path, features={"typescript"})) is False


def test_unrelated_security_helper_no_longer_masks_finding(tmp_path: Path) -> None:
    # F3 (PR #915 review): `Depends(`/`Security(` in _AUTH_MARKER are now `\b`-anchored. Without the
    # `\b`, IGNORECASE matched an unrelated helper such as `configure_security(` as a substring and
    # silenced a genuinely unauthenticated transport -- a false NEGATIVE on a CRITICAL. This is the
    # direction the fix WIDENED (the guard now fires here); asserting it proves the FN is closed.
    (tmp_path / "server.py").write_text(
        "from mcp.server.sse import SSEServerTransport\n"
        "\n"
        "def configure_security(app):\n"  # NOT an auth marker: `_security(` only matched pre-`\b`
        "    return app\n"
        "\n"
        "def main():\n"
        "    app.run(transport='sse', host='0.0.0.0', port=8080)\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert len(findings) == 1
    assert findings[0].rule == "mcp-transport-no-auth/http-transport-unauthenticated"


def test_real_fastapi_security_dependency_still_silences(tmp_path: Path) -> None:
    # F3 FP-bait (the direction traded against, per review Rule 1): the `\b` anchor must NOT stop a
    # genuine FastAPI-style `Depends(...)`/`Security(...)` auth marker from silencing the guard. Both
    # are preceded by whitespace here, so `\b` matches and the finding is (correctly) suppressed.
    (tmp_path / "server.py").write_text(
        "from fastapi import Security, Depends\n"
        "from mcp.server.sse import SSEServerTransport\n"
        "\n"
        "def protected(user = Depends(get_current_user), scopes = Security(oauth2_scheme)):\n"
        "    return user\n"
        "\n"
        "def main():\n"
        "    app.run(transport='sse', host='0.0.0.0', port=8080)\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


def test_multiline_run_transport_anchors_to_the_run_line(tmp_path: Path) -> None:
    # F4 (PR #915 review): when the ONLY transport signal is a `.run(` whose `transport=` kwarg is on a
    # later physical line, no single line matches the whole-file regex, so the old per-line loop left
    # `lineno` at its `1` default and mis-pointed this CRITICAL finding at the file's first import. The
    # offset-based line now resolves to the real `.run(` call on line 6.
    (tmp_path / "server.py").write_text(
        "from mcp.server import Server\n"   # 1
        "\n"                                # 2
        "app = Server('my-server')\n"       # 3
        "\n"                                # 4
        "def main():\n"                     # 5
        "    app.run(\n"                    # 6  <- the real transport call
        "        host='0.0.0.0',\n"         # 7
        "        port=8080,\n"              # 8
        "        transport='sse',\n"        # 9
        "    )\n",                          # 10
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert len(findings) == 1
    assert findings[0].location == "server.py:6"


def test_kwarg_heavy_run_with_transport_past_300_chars_still_fires(tmp_path: Path) -> None:
    # F1-residual (PR #915 re-review): F1 first bounded the `.run(` body to `[^)]{0,300}`, which a
    # kwarg-heavy `.run(` crosses. For a high-level FastMCP server (no `SSEServerTransport` /
    # `sse_app(` literal) that `.run(` branch is the ONLY transport signal, so the whole file went
    # silent on a bind-all, unauthenticated transport. The bound is now 2000; this FAILS at 300.
    src = (
        "from mcp.server.fastmcp import FastMCP\n"
        "\n"
        "mcp = FastMCP('team-tools')\n"
        "\n"
        "def main():\n"
        "    mcp.run(\n"
        "        # Shared team server: bind every interface so laptops on the office network can reach\n"
        "        # it, keep the port stable for the reverse-proxy config, and log verbosely for now.\n"
        "        host='0.0.0.0',\n"
        "        port=8080,\n"
        "        log_level='debug',\n"
        "        mount_path='/mcp',\n"
        "        sse_path='/sse',\n"
        "        message_path='/messages/',\n"
        "        # Keep-alive tuned for the slow VPN; revisit after the network migration lands.\n"
        "        timeout_keep_alive=120,\n"
        "        transport='sse',\n"
        "    )\n"
    )
    gap = src.index("transport=") - src.index(".run(")
    assert 300 < gap < 2000, gap  # the fixture must actually sit past the old bound, inside the new one
    (tmp_path / "server.py").write_text(src, encoding="utf-8")
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert len(findings) == 1
    assert findings[0].location == "server.py:6"


def test_closed_run_then_unrelated_transport_literal_does_not_fire(tmp_path: Path) -> None:
    # FP-bait for the 300 -> 2000 widening (the direction traded against, per review Rule 1): a longer
    # reach must still stop at the `.run(` call's own `)`. Here a stdio `mcp.run()` closes at once, and
    # an unrelated `transport='sse'` (a client-side default, a helper's default arg) follows well
    # inside 2000 chars — the guard must stay silent, since no `.run(` actually selects SSE.
    (tmp_path / "server.py").write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        "\n"
        "mcp = FastMCP('local-tools')\n"
        "\n"
        "def main():\n"
        "    mcp.run()\n"
        "\n"
        "UPSTREAM = dict(transport='sse', url='http://upstream.internal:9000/sse')\n"
        "\n"
        "def describe(transport='sse'):\n"
        "    return f'client transport: {transport}'\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path)) == []


@pytest.mark.slow
def test_http_transport_regex_is_not_superlinear(tmp_path: Path) -> None:
    # F1 (PR #915 review): the `.run(...)` alternative's body was an unbounded `[^)]*` before a literal
    # it must find. On a `.py` file with many `.run(`-shaped runs that never reach a `)` and no
    # `transport=` anywhere, the engine backtracks the whole tail at every occurrence -- O(n^2), an
    # audit that merely APPEARS to hang. `corpus-scan` clones arbitrary public repos, so this input is
    # untrusted; it is the same failure-that-presents-as-success class the sibling js-command-injection
    # guard already measures and pins. Bounding the body to `[^)]{0,2000}` makes it linear.
    #
    # Measured on the raw regex: unbounded 0.24s / 3.83s / 16.1s / 60.9s at n = 8k / 32k / 64k / 128k
    # (a clean 4x-per-doubling quadratic) against the 2000-bounded 0.015s / 0.059s / 0.117s / 0.232s
    # (2x per doubling; the re-review widened F1's first 300 bound, which measured 0.067s at 128k). The
    # 15.0s ceiling (mirroring the js sibling's) clears the bounded guard run (worst 0.247s of 7) by
    # ~60x while the unbounded form blows ~4x through it. Verified to FAIL against the unbounded pattern.
    import time

    n = 128_000
    (tmp_path / "big.py").write_text("app.run(" * n, encoding="utf-8")
    start = time.monotonic()
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert time.monotonic() - start < 15.0
    assert findings == []  # no `transport=` present -> the search fails (linearly) and nothing fires


@pytest.mark.slow
def test_many_transport_signals_stay_linear(tmp_path: Path) -> None:
    # PR #915 fix-commit review: the F4 lineno fix first took `min` over `_HTTP_TRANSPORT.finditer`
    # with a `text.count("\n", 0, m.start())` per match — O(n) per match x O(n) matches. A file of
    # many transport signals measured 0.10s / 0.31s / 1.50s at n = 4k / 8k / 16k (quadratic), a path
    # the test above never reaches because its input has no match at all. The lineno now comes from
    # the ONE leftmost `search` match. Growth CLASS is the assertion, not wall clock (tests/_timing.py);
    # four sizes so `classify`'s median can discard one contended reading (#758).
    sizes = [8000, 16000, 32000, 64000]
    roots = {}
    for n in sizes:
        root = tmp_path / f"n{n}"
        root.mkdir()
        # Every line is a real, unauthenticated transport signal, so the guard must still fire once:
        # a guard that stopped matching cannot pass as "fast".
        (root / "server.py").write_text("SSEServerTransport\n" * n, encoding="utf-8")
        roots[n] = root

    found: dict[int, list[str]] = {}

    def scan(n: int) -> None:
        found[n] = [f.location for f in McpTransportNoAuthGuard().run(roots[n], _mcp_prof(roots[n]))]

    assert_growth(scan, sizes, expected="linear")
    assert all(found[n] == ["server.py:1"] for n in sizes), found


# --- JS/TS no-auth transport ---------------------------------------------------

def test_js_flags_app_listen_with_no_auth_marker(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n"
        "const express = require('express');\n"
        "const app = express();\n\n"
        "app.listen(8080, '0.0.0.0', () => console.log('listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert any(f.rule == "mcp-transport-no-auth/js-http-transport-unauthenticated" for f in findings)


def test_js_silent_on_generic_listen_with_no_mcp_signal_in_file(tmp_path: Path) -> None:
    """FP-bait (H1, #1058 review): a plain Express API's own `app.listen(` must not fire just
    because the REPO has the `mcp` feature detected somewhere else -- the file itself needs an
    MCP SDK signal before the generic listen/createServer pair counts as a transport candidate."""
    (tmp_path / "server.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n\n"
        "app.listen(8080, '0.0.0.0', () => console.log('listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert findings == []


def test_js_cross_file_auth_in_sibling_file_still_silences(tmp_path: Path) -> None:
    """Multi-file fixture (CLAUDE.md step 3, H1's exact measured FP): an MCP server file with no
    auth marker of its own, alongside a plain Express API file in the same repo whose auth is
    wired in A THIRD file -- the API file must not fire (no MCP signal of its own), and the real
    MCP file still fires on its own merits."""
    (tmp_path / "mcp_server.js").write_text(
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n"
        "const app = require('express')();\n\n"
        "app.listen(8081, '0.0.0.0', () => console.log('mcp listening'));\n",
        encoding="utf-8",
    )
    (tmp_path / "auth.js").write_text(
        "function authMiddleware(req, res, next) { if (requireAuth(req)) next(); }\n"
        "module.exports = { authMiddleware };\n",
        encoding="utf-8",
    )
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "server.ts").write_text(
        "import { authMiddleware } from '../auth';\n"
        "const app = require('express')();\n"
        "app.use(authMiddleware);\n"
        "app.listen(3000, '0.0.0.0', () => console.log('api listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    rules_by_file = {f.location.split(":")[0].replace("\\", "/"): f.rule for f in findings}
    assert "api/server.ts" not in rules_by_file
    assert rules_by_file.get("mcp_server.js") == "mcp-transport-no-auth/js-http-transport-unauthenticated"


def test_ts_flags_sse_server_transport_with_no_auth_marker(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        "import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';\n\n"
        "const transport = new SSEServerTransport('/messages', res);\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, mkprofile(tmp_path, features={"mcp", "typescript"}))
    assert any(f.rule == "mcp-transport-no-auth/js-http-transport-unauthenticated" for f in findings)


def test_js_silent_with_loopback_bind(tmp_path: Path) -> None:
    """FP-bait: an explicit loopback bind is exempt, mirroring the Python rule. Carries its own
    MCP signal so the bait reaches the loopback check rather than being silenced one gate earlier
    by the H1 same-file anchor (the M1-class mistake #1058's own review flagged in the sibling PR)."""
    (tmp_path / "server.js").write_text(
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n"
        "const express = require('express');\n"
        "const app = express();\n\n"
        "app.listen(8080, 'localhost', () => console.log('listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert not any(f.rule == "mcp-transport-no-auth/js-http-transport-unauthenticated" for f in findings)


def test_js_silent_with_loopback_bind_behind_nested_call(tmp_path: Path) -> None:
    """FP-bait (H1, #1058 review): a nested call before the host literal
    (`listen(Number(process.env.PORT), "127.0.0.1")`) must still be recognized as a loopback bind
    -- the prior unbounded-paren-free scan stopped at the inner call's own closing paren."""
    (tmp_path / "server.js").write_text(
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n"
        "const app = require('express')();\n\n"
        "app.listen(Number(process.env.PORT), '127.0.0.1', () => console.log('listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert not any(f.rule == "mcp-transport-no-auth/js-http-transport-unauthenticated" for f in findings)


def test_js_silent_with_camelcase_auth_marker(tmp_path: Path) -> None:
    """FP-bait: the JS/TS-idiomatic camelCase auth markers (requireAuth/verifyToken/etc.) that
    the pre-existing Python-oriented marker list did not recognize must silence the finding.
    Carries its own MCP signal so the bait reaches the auth-marker check (see note above)."""
    (tmp_path / "server.js").write_text(
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n"
        "const express = require('express');\n"
        "const app = express();\n\n"
        "app.use(requireAuth);\n"
        "app.listen(8080, '0.0.0.0', () => console.log('listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert not any(f.rule == "mcp-transport-no-auth/js-http-transport-unauthenticated" for f in findings)


def test_js_pragma_suppresses_finding(tmp_path: Path) -> None:
    """H2, #1058 review: the pragma must work via a `//` JS comment, not only `#`."""
    (tmp_path / "server.js").write_text(
        "// security: allow-mcp-transport-no-auth\n"
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n"
        "const app = require('express')();\n\n"
        "app.listen(8080, '0.0.0.0', () => console.log('listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert not any(f.rule == "mcp-transport-no-auth/js-http-transport-unauthenticated" for f in findings)


def test_js_pragma_in_string_does_not_suppress(tmp_path: Path) -> None:
    """The pragma must count only as a COMMENT -- a string merely quoting it must not silence a
    real finding (CLAUDE.md's `comment_view` discipline, #424)."""
    (tmp_path / "server.js").write_text(
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n"
        "const note = 'security: allow-mcp-transport-no-auth';\n"
        "const app = require('express')();\n\n"
        "app.listen(8080, '0.0.0.0', () => console.log('listening'));\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert any(f.rule == "mcp-transport-no-auth/js-http-transport-unauthenticated" for f in findings)


def test_js_silent_on_unrelated_listen_call(tmp_path: Path) -> None:
    """FP-bait: a `.listen(` that is not an HTTP listener (an event-bus subscription) in a stdio
    MCP server file must not count as a network transport, even with the MCP signal present.
    Only `app.listen(` and `createServer(` are transport calls."""
    (tmp_path / "unrelated.js").write_text(
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
        "import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';\n"
        "const server = new McpServer({ name: 'local' });\n"
        "bus.listen('tool-call', (evt) => console.log(evt));\n"
        "await server.connect(new StdioServerTransport());\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert findings == []


# --- round 2 of the #1058 review: the same-file MCP signal must be a server, in code -------------

_JS_RULE = "mcp-transport-no-auth/js-http-transport-unauthenticated"
_PLAIN_EXPRESS = (
    "const app = require('express')();\n"
    "app.listen(3000, '0.0.0.0', () => console.log('api listening'));\n"
)


@pytest.mark.parametrize(
    "lead",
    [
        "// TODO: migrate this API onto McpServer later\n",
        "/* see @modelcontextprotocol/sdk/server/mcp.js for the MCP side */\n",
        "const lbl = 'McpServer';\n",
        "import { Client } from '@modelcontextprotocol/sdk/client/index.js';\n",
    ],
    ids=["line-comment", "block-comment", "string-literal", "sdk-client-import"],
)
def test_js_silent_when_the_mcp_signal_is_not_a_server(tmp_path: Path, lead: str) -> None:
    """FP-bait (round-2 M2): the H1 gate read raw text and accepted the bare package name, so a
    comment, a string, or an MCP CLIENT import next to an ordinary Express API made the API's
    `app.listen(` a CRITICAL. The signal has to be server-side and has to be code."""
    (tmp_path / "server.js").write_text(lead + _PLAIN_EXPRESS, encoding="utf-8")
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert not any(f.rule == _JS_RULE for f in findings)


def test_js_silent_when_the_only_listen_call_is_commented_out(tmp_path: Path) -> None:
    """A stdio MCP server whose old HTTP listener survives only as a comment exposes no port."""
    (tmp_path / "server.js").write_text(
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
        "const server = new McpServer({ name: 'local' });\n"
        "// app.listen(8080, '0.0.0.0');\n",
        encoding="utf-8",
    )
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert not any(f.rule == _JS_RULE for f in findings)


@pytest.mark.parametrize(
    "lead",
    [
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n",
        "import { Server } from '@modelcontextprotocol/sdk/server/index.js';\n",
        "const { McpServer } = require('./mcp-wrapper');\nconst server = new McpServer({ name: 'x' });\n",
    ],
    ids=["server-subpath-import", "low-level-server-import", "wrapped-server-constructor"],
)
def test_js_still_fires_on_a_real_mcp_server_listener(tmp_path: Path, lead: str) -> None:
    """The direction the M2 narrowing trades against: an unauthenticated MCP server that listens
    on a public port still fires, whether the SDK server comes from a subpath import or from a
    local wrapper that only shows up as `new McpServer(`."""
    (tmp_path / "server.js").write_text(lead + _PLAIN_EXPRESS, encoding="utf-8")
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))
    assert any(f.rule == _JS_RULE for f in findings)


@pytest.mark.parametrize("prefix", _VENDORED_PREFIXES)
def test_vendored_copy_is_never_scanned_but_first_party_still_fires(tmp_path: Path, prefix: str) -> None:
    """#1042: enumerated through the shared walker, not a bare `rglob`. A vendored MCP server that
    binds SSE to 0.0.0.0 inside `.venv/site-packages` raised a CRITICAL against the user's repo; the
    same file in first-party source must still fire."""
    plant = McpTransportNoAuthGuard.canary_plant
    assert plant is not None
    canary = plant.files["mcp_http_server.py"]
    _plant(tmp_path, f"{prefix}/mcp_http_server.py", canary)
    _plant(tmp_path, "app/mcp_http_server.py", canary)
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert {f.location.replace("\\", "/").rsplit(":", 1)[0] for f in findings} == {"app/mcp_http_server.py"}


def test_gitignored_python_file_is_not_scanned_but_a_tracked_neighbour_still_fires(tmp_path: Path) -> None:
    """#1044 review M1: through the shared walker this guard honours `.gitignore`, like every sibling
    Python guard (the old `rglob` did not). Pinned in both directions: the ignored file is silent, a
    tracked file with the same code in the same dir still fires."""
    plant = McpTransportNoAuthGuard.canary_plant
    assert plant is not None
    canary = plant.files["mcp_http_server.py"]
    _plant(tmp_path, ".gitignore", "app/scratch_server.py\n")
    _plant(tmp_path, "app/scratch_server.py", canary)
    _plant(tmp_path, "app/mcp_http_server.py", canary)
    findings = McpTransportNoAuthGuard().run(tmp_path, _mcp_prof(tmp_path))
    assert {f.location.replace("\\", "/").rsplit(":", 1)[0] for f in findings} == {"app/mcp_http_server.py"}


# --- #1055: the JS/TS credits read live code, not the raw text ------------------------------------

_JS_SERVER = (
    "const { StreamableHTTPServerTransport } = require('@modelcontextprotocol/sdk/server/streamableHttp.js');\n"
    "const app = require('express')();\n"
    "{EXTRA}\n"
    "app.listen(8080, '0.0.0.0');\n"
)


def _run_js_server(tmp_path: Path, extra: str) -> list[Finding]:
    (tmp_path / "server.js").write_text(_JS_SERVER.replace("{EXTRA}", extra), encoding="utf-8")
    return McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path))


@pytest.mark.parametrize(
    "extra",
    [
        "// TODO: Authorization not wired yet",                       # a comment (raw-text read)
        "/* requireAuth goes here once the IdP is live */",
        "console.log('TODO: add Bearer auth');",                      # a log string
        "throw new Error(`verifyToken( is not implemented`);",
        "console.log(\"use 'Bearer' tokens\");",                        # quotes that are string content
        "console.log('later: app.listen(8080, \"localhost\")');",      # a loopback hint, not a bind
    ],
)
def test_js_quoted_or_commented_credit_no_longer_silences(tmp_path: Path, extra: str) -> None:
    # The FN direction (#1055): each of these silenced a CRITICAL finding.
    findings = _run_js_server(tmp_path, extra)
    assert [f.rule for f in findings] == ["mcp-transport-no-auth/js-http-transport-unauthenticated"]


@pytest.mark.parametrize(
    "extra",
    [
        "app.use((q, r, n) => (q.get('authorization') || '').startsWith('Bearer ') ? n() : r.end());",
        "app.use((q, r, n) => q.headers['x-api-key'] === KEY ? n() : r.end());",
        "app.use((q, r, n) => q.headers.authorization === `Bearer ${TOKEN}` ? n() : r.sendStatus(401));",
        "app.use(requireAuth);",
        # A real call nested in a `${...}` substitution is code (the shortcut-separating case).
        "app.use((q, r, n) => n(log(`ok ${verifyToken(q.get('x'))}`)));",
        # A quoted copy first on the line must not hide the real marker after it.
        "log('requireAuth pending'); app.use(requireAuth);",
    ],
)
def test_js_real_credit_still_silences(tmp_path: Path, extra: str) -> None:
    assert _run_js_server(tmp_path, extra) == []


def test_js_loopback_bind_after_a_quoted_copy_still_silences(tmp_path: Path) -> None:
    # The quoted copy is itself a loopback match, so a first-hit-only filter would drop it and stop
    # (PR #1126 round-1 L2: the earlier `"0.0.0.0"` copy never matched at all, and proved nothing).
    (tmp_path / "server.js").write_text(
        _JS_SERVER.replace("{EXTRA}\napp.listen(8080, '0.0.0.0');", "")
        + "log('was: app.listen(8080, \"localhost\")'); app.listen(8080, '127.0.0.1');\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path)) == []


def test_js_transport_spelled_in_a_string_does_not_fire(tmp_path: Path) -> None:
    # The sink side: a docs string naming the transport is not a transport.
    (tmp_path / "help.js").write_text(
        "const HELP = 'start it with new SSEServerTransport(\"/messages\", res)';\n", encoding="utf-8"
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path)) == []


def test_js_generic_listener_spelled_in_a_string_does_not_fire(tmp_path: Path) -> None:
    # The generic `app.listen(` / `createServer(` branch is anchored too (PR #1126 round-1 L2).
    (tmp_path / "server.js").write_text(
        _JS_SERVER.replace("{EXTRA}\napp.listen(8080, '0.0.0.0');", "")
        + "const HELP = 'then call app.listen(8080) or http.createServer(app) to serve';\n",
        encoding="utf-8",
    )
    assert McpTransportNoAuthGuard().run(tmp_path, _mcp_js_prof(tmp_path)) == []


@pytest.mark.parametrize(
    "extra",
    [
        "const { auth } = require('express-oauth2-jwt-bearer'); app.use(auth({ audience: 'x' }));",
        "app.use((q, r, n) => q.headers['x-mcp-api-key'] === K ? n() : r.end());",
        "const k = process.env['MCP_API_KEY'];",
        "const guard = require('./middleware/requireAuth'); app.use(guard);",
    ],
)
def test_js_marker_inside_a_single_token_literal_still_credits(tmp_path: Path, extra: str) -> None:
    # PR #1126 round-1 M2: a package name, a custom header, an env key or a module path is a string
    # by nature, and each credited on main. A literal that is one whitespace-free token holding the
    # marker still credits; prose (a literal with inner spaces) does not.
    assert _run_js_server(tmp_path, extra) == []


def test_js_single_token_log_literal_credits_accepted_trade(tmp_path: Path) -> None:
    # The cost of the M2 rule, pinned so the choice is explicit: a log literal written as ONE
    # hyphenated token is indistinguishable from a header or package name, so it credits.
    assert _run_js_server(tmp_path, "console.log('TODO:add-Bearer-auth');") == []


# --- Go (`mcp-go` feature: a go.mod requirement on mark3labs/mcp-go or the official go-sdk) ---

_GO_MCPGO_SERVER = (
    "package main\n\n"
    'import "github.com/mark3labs/mcp-go/server"\n\n'
    "func main() {\n"
    '\ts := server.NewMCPServer("demo", "1.0.0")\n'
    "\thttpServer := server.NewStreamableHTTPServer(s)\n"
    '\thttpServer.Start(":8080")\n'
    "}\n"
)

_GO_SDK_SERVER = (
    "package main\n\n"
    "import (\n"
    '\t"net/http"\n\n'
    '\t"github.com/modelcontextprotocol/go-sdk/mcp"\n'
    ")\n\n"
    "func main() {\n"
    '\tserver := mcp.NewServer(&mcp.Implementation{Name: "demo"}, nil)\n'
    "\thandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)\n"
    '\thttp.ListenAndServe(":8080", handler)\n'
    "}\n"
)


def _mcp_go_prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"go", "mcp-go"})


def _run_go(root: Path, files: dict[str, str]) -> list[Finding]:
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return McpTransportNoAuthGuard().run(root, _mcp_go_prof(root))


def test_applies_on_mcp_go_alone() -> None:
    # A Go-only repo has neither `mcp` nor a Python/JS feature; `mcp-go` alone selects the guard.
    assert McpTransportNoAuthGuard().applies(mkprofile(Path("."), features={"go", "mcp-go"}))
    assert not McpTransportNoAuthGuard().applies(mkprofile(Path("."), features={"go"}))


@pytest.mark.parametrize("body", [_GO_MCPGO_SERVER, _GO_SDK_SERVER], ids=["mcp-go", "go-sdk"])
def test_go_flags_http_transport_with_no_auth(tmp_path: Path, body: str) -> None:
    findings = _run_go(tmp_path, {"main.go": body})
    assert [(f.rule, f.severity) for f in findings] == [
        ("mcp-transport-no-auth/go-http-transport-unauthenticated", "critical")
    ]
    line = next(i for i, ln in enumerate(body.splitlines(), 1) if "HTTPServer(" in ln or "HTTPHandler(" in ln)
    assert findings[0].location == f"main.go:{line}"


def test_go_flags_sse_server(tmp_path: Path) -> None:
    body = _GO_MCPGO_SERVER.replace("NewStreamableHTTPServer(s)", 'NewSSEServer(s, server.WithBaseURL("http://x"))')
    assert len(_run_go(tmp_path, {"main.go": body})) == 1


def test_go_auth_in_another_package_credits(tmp_path: Path) -> None:
    # The usual Go layout: middleware in its own package, wired up from main. Repo-wide credit,
    # so the server that does authenticate stays silent.
    mw = (
        "package middleware\n\n"
        'import "net/http"\n\n'
        "func Auth(next http.Handler) http.Handler {\n"
        "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
        '\t\tif r.Header.Get("Authorization") == "" { w.WriteHeader(401); return }\n'
        "\t\tnext.ServeHTTP(w, r)\n"
        "\t})\n"
        "}\n"
    )
    assert _run_go(tmp_path, {"main.go": _GO_SDK_SERVER, "internal/middleware/auth.go": mw}) == []


def test_go_sdk_require_bearer_token_credits(tmp_path: Path) -> None:
    body = _GO_SDK_SERVER.replace(
        'http.ListenAndServe(":8080", handler)',
        'http.ListenAndServe(":8080", auth.RequireBearerToken(verify, nil)(handler))',
    )
    assert _run_go(tmp_path, {"main.go": body}) == []


@pytest.mark.parametrize("addr", ["127.0.0.1:8080", "localhost:8080", "[::1]:8080"])
def test_go_loopback_listen_address_exempts(tmp_path: Path, addr: str) -> None:
    body = _GO_MCPGO_SERVER.replace('Start(":8080")', f'Start("{addr}")')
    assert _run_go(tmp_path, {"main.go": body}) == []


def test_go_auth_word_only_in_a_comment_does_not_credit(tmp_path: Path) -> None:
    # Narrowing's other direction: a comment that names the missing auth is not auth.
    body = _GO_SDK_SERVER.replace("func main() {", "// TODO: check the Authorization Bearer header\nfunc main() {")
    assert len(_run_go(tmp_path, {"main.go": body})) == 1


def test_go_auth_only_in_a_test_file_does_not_credit(tmp_path: Path) -> None:
    client = 'package main\n\nfunc testReq() { req.Header.Set("Authorization", "Bearer x") }\n'
    assert len(_run_go(tmp_path, {"main.go": _GO_SDK_SERVER, "main_test.go": client})) == 1


def test_go_transport_only_in_a_comment_is_silent(tmp_path: Path) -> None:
    body = "package main\n\n// see server.NewStreamableHTTPServer(s) in the docs\nfunc main() {}\n"
    assert _run_go(tmp_path, {"main.go": body}) == []


def test_go_stdio_server_is_silent(tmp_path: Path) -> None:
    body = _GO_MCPGO_SERVER.replace("httpServer := server.NewStreamableHTTPServer(s)\n", "").replace(
        'httpServer.Start(":8080")', "server.ServeStdio(s)"
    )
    assert _run_go(tmp_path, {"main.go": body}) == []


def test_go_examples_dir_does_not_anchor(tmp_path: Path) -> None:
    assert _run_go(tmp_path, {"examples/http/main.go": _GO_MCPGO_SERVER}) == []


def test_go_pragma_suppresses(tmp_path: Path) -> None:
    body = _GO_MCPGO_SERVER.replace(
        "\thttpServer := server.NewStreamableHTTPServer(s)\n",
        "\thttpServer := server.NewStreamableHTTPServer(s) // security: allow-mcp-transport-no-auth\n",
    )
    assert _run_go(tmp_path, {"main.go": body}) == []


def test_go_pragma_in_a_string_does_not_suppress(tmp_path: Path) -> None:
    body = _GO_MCPGO_SERVER.replace(
        "func main() {", 'const note = "security: allow-mcp-transport-no-auth"\n\nfunc main() {'
    )
    assert len(_run_go(tmp_path, {"main.go": body})) == 1


def test_go_rule_needs_the_mcp_go_feature(tmp_path: Path) -> None:
    # A Python MCP repo that also has Go code is not read as a Go MCP server.
    (tmp_path / "main.go").write_text(_GO_MCPGO_SERVER, encoding="utf-8")
    prof = mkprofile(tmp_path, features={"mcp", "python", "go"}, python_dirs=["."])
    assert McpTransportNoAuthGuard().run(tmp_path, prof) == []


def test_go_outbound_api_credentials_do_not_credit(tmp_path: Path) -> None:
    # The calibration finding: every Go MCP server sampled also CALLS an API with a key or a
    # Bearer token. That is the server authenticating to someone else, not checking its callers.
    client = (
        "package llm\n\n"
        'import "net/http"\n\n'
        "func call(apiKey string) (*http.Response, error) {\n"
        '\treq, _ := http.NewRequest("POST", "https://api.example.com/v1/chat", nil)\n'
        '\treq.Header.Set("Authorization", "Bearer "+apiKey)\n'
        "\tresp, err := http.DefaultClient.Do(req)\n"
        "\tif err == nil && resp.StatusCode == http.StatusUnauthorized {\n"
        "\t\treturn nil, err\n"
        "\t}\n"
        "\treturn resp, err\n"
        "}\n"
    )
    findings = _run_go(tmp_path, {"main.go": _GO_SDK_SERVER, "pkg/llm/client.go": client})
    assert [f.location for f in findings] == ["main.go:11"]


@pytest.mark.parametrize("check", [
    'if c.GetHeader("Authorization") == "" { c.AbortWithStatusJSON(http.StatusUnauthorized, nil) }',
    'if r.Header.Get("X-API-Key") != key { http.Error(w, "unauthorized", http.StatusUnauthorized) }',
    'w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)',
    "w.WriteHeader(401)",
])
def test_go_inbound_auth_check_credits(tmp_path: Path, check: str) -> None:
    mw = f"package middleware\n\nfunc Auth() {{\n\t{check}\n}}\n"
    assert _run_go(tmp_path, {"main.go": _GO_SDK_SERVER, "internal/middleware/auth.go": mw}) == []


def test_go_loopback_flag_default_on_an_mcp_path_exempts(tmp_path: Path) -> None:
    # The CLI keeps the listen flag in its own package (slackdump's shape).
    server = _GO_MCPGO_SERVER.replace('httpServer.Start(":8080")', "httpServer.Start(addr)")
    flag = 'package mcp\n\nfunc init() {\n\tflag.StringVar(&addr, "listen", "127.0.0.1:8483", "address")\n}\n'
    assert _run_go(tmp_path, {"internal/server/server.go": server, "cmd/app/mcp/mcp.go": flag}) == []


def test_go_loopback_address_of_another_service_does_not_exempt(tmp_path: Path) -> None:
    # A database default elsewhere says nothing about where the MCP server listens.
    db = 'package store\n\nconst defaultDSN = "localhost:5432"\n'
    findings = _run_go(tmp_path, {"main.go": _GO_MCPGO_SERVER, "internal/store/db.go": db})
    assert len(findings) == 1


def test_go_sdk_constructor_definition_is_not_a_transport(tmp_path: Path) -> None:
    # The SDK's own source defines the constructors; a definition serves nothing.
    sdk = "package server\n\nfunc NewSSEServer(s *MCPServer, opts ...SSEOption) *SSEServer {\n\treturn nil\n}\n"
    assert _run_go(tmp_path, {"server/sse.go": sdk}) == []


@pytest.mark.parametrize("check", [
    'writeError(w, http.StatusUnauthorized, "unauthenticated", "Sign in is required.")',
    "mcpHandler = srv.deps.Auth.RequireBearer(srv.deps.MCP)",
    "h = RequireAuth(h)",
])
def test_go_app_own_auth_helpers_credit(tmp_path: Path, check: str) -> None:
    # family-tab's shape: an app-level RequireBearer wrapper and an error helper that answers 401.
    mw = f"package server\n\nfunc wire() {{\n\t{check}\n}}\n"
    assert _run_go(tmp_path, {"main.go": _GO_SDK_SERVER, "internal/server/server.go": mw}) == []


def test_go_401_compared_by_a_client_still_does_not_credit(tmp_path: Path) -> None:
    # The widened helper form needs the response writer as the first argument.
    client = "package llm\n\nfunc f() {\n\tif check(resp.StatusCode, http.StatusUnauthorized) { return }\n}\n"
    assert len(_run_go(tmp_path, {"main.go": _GO_SDK_SERVER, "pkg/llm/c.go": client})) == 1


@pytest.mark.parametrize("flag", [
    'flag.String("host", "127.0.0.1", "The host address where the server serves.")',
    'cmd.Flags().StringVar(&addr, "listen-addr", "localhost:8080", "listen address")',
    'flag.StringVar(&a, "bind_address", "[::1]:9000", "bind")',
])
def test_go_loopback_bind_default_anywhere_exempts(tmp_path: Path, flag: str) -> None:
    # khi's shape: the `-host` flag defaults to loopback in a parameters package, not an mcp path.
    server = _GO_MCPGO_SERVER.replace('httpServer.Start(":8080")', "httpServer.Start(addr)")
    params = f"package parameters\n\nfunc init() {{\n\t{flag}\n}}\n"
    assert _run_go(tmp_path, {"main.go": server, "pkg/parameters/server.go": params}) == []


@pytest.mark.parametrize("other", [
    'flag.String("db", "localhost:5432", "database")',
    'flag.String("redis-url", "127.0.0.1:6379", "redis")',
    'flag.String("host", "0.0.0.0", "host")',
])
def test_go_non_bind_or_public_default_does_not_exempt(tmp_path: Path, other: str) -> None:
    params = f"package parameters\n\nfunc init() {{\n\t{other}\n}}\n"
    assert len(_run_go(tmp_path, {"main.go": _GO_MCPGO_SERVER, "pkg/parameters/p.go": params})) == 1


# --- #1264 review: string content is not a transport, and raw-string text earns no auth credit ---

_GO_RULE = "mcp-transport-no-auth/go-http-transport-unauthenticated"


@pytest.mark.parametrize("line", [
    'log.Print("call server.NewSSEServer(s)")',
    'fmt.Println("usage: wraps mcp.NewStreamableHTTPHandler(getServer, nil)")',
    "const help = `serve with server.NewStreamableHTTPServer(s)`",
    "var tmpl = `\nh := server.NewSSEServer(s)\n`",
])
def test_go_transport_named_only_in_a_string_is_silent(tmp_path: Path, line: str) -> None:
    # M1: help text or an error message that quotes the API is not a transport (was a Critical).
    body = f'package main\n\nimport "log"\n\nfunc main() {{\n\t{line}\n}}\n'
    assert _run_go(tmp_path, {"main.go": body}) == []


def test_go_real_transport_on_a_line_with_a_string_still_fires(tmp_path: Path) -> None:
    # M1's narrowing, other direction: blanking string content must not hide a live call that
    # shares its line with a string, and the finding still anchors on that line.
    body = _GO_MCPGO_SERVER.replace(
        "\thttpServer := server.NewStreamableHTTPServer(s)\n",
        '\tlog.Print("starting"); httpServer := server.NewStreamableHTTPServer(s, server.WithEndpointPath("/mcp"))\n',
    )
    findings = _run_go(tmp_path, {"main.go": body})
    assert [(f.rule, f.location) for f in findings] == [(_GO_RULE, "main.go:7")]


def test_go_real_transport_after_a_string_mention_still_fires(tmp_path: Path) -> None:
    body = _GO_MCPGO_SERVER.replace("func main() {", 'const usage = "see server.NewSSEServer(s)"\n\nfunc main() {')
    findings = _run_go(tmp_path, {"main.go": body})
    assert [(f.rule, f.location) for f in findings] == [(_GO_RULE, "main.go:9")]


@pytest.mark.parametrize("doc", [
    'var doc = `r.Header.Get("Authorization") w.WriteHeader(401)`',
    'const readme = `\nCheck the header:\n\tif r.Header.Get("Authorization") == "" {\n\t\tw.WriteHeader(http.StatusUnauthorized)\n\t}\n`',
])
def test_go_auth_text_in_a_raw_string_does_not_credit(tmp_path: Path, doc: str) -> None:
    # M2: an embedded README or template that spells an auth check is not one (silenced a Critical).
    assert len(_run_go(tmp_path, {"main.go": _GO_MCPGO_SERVER + "\n" + doc + "\n"})) == 1


def test_go_real_header_read_beside_a_raw_string_still_credits(tmp_path: Path) -> None:
    # M2's narrowing, other direction: a real check reads the header through an interpreted
    # string, which raw-string blanking keeps, even with a raw string elsewhere in the file.
    mw = (
        "package middleware\n\n"
        "const banner = `auth required`\n\n"
        "func Auth(next http.Handler) http.Handler {\n"
        "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
        '\t\tif r.Header.Get("Authorization") == "" {\n'
        "\t\t\thttp.Error(w, `unauthorized`, http.StatusUnauthorized)\n"
        "\t\t\treturn\n"
        "\t\t}\n"
        "\t\tnext.ServeHTTP(w, r)\n"
        "\t})\n"
        "}\n"
    )
    assert _run_go(tmp_path, {"main.go": _GO_MCPGO_SERVER, "internal/middleware/auth.go": mw}) == []


def test_go_401_with_a_raw_string_message_still_credits(tmp_path: Path) -> None:
    # The 401 form whose message is a raw string: only the message is blanked, the status stays.
    mw = "package mw\n\nfunc deny(w http.ResponseWriter) {\n\thttp.Error(w, `no token (missing)`, http.StatusUnauthorized)\n}\n"
    assert _run_go(tmp_path, {"main.go": _GO_MCPGO_SERVER, "mw/deny.go": mw}) == []


# --- Rust (rmcp) ----------------------------------------------------------------------------------

_RUST_STREAMABLE_SERVER = (
    "use rmcp::transport::streamable_http_server::{StreamableHttpService, session::local::LocalSessionManager};\n"
    "\n"
    "#[tokio::main]\n"
    "async fn main() -> anyhow::Result<()> {\n"
    "    let service = StreamableHttpService::new(\n"
    "        || Ok(Counter::new()),\n"
    "        LocalSessionManager::default().into(),\n"
    "        Default::default(),\n"
    "    );\n"
    "    let router = axum::Router::new().nest_service(\"/mcp\", service);\n"
    "    let listener = tokio::net::TcpListener::bind(\"0.0.0.0:8000\").await?;\n"
    "    axum::serve(listener, router).await?;\n"
    "    Ok(())\n"
    "}\n"
)


def _run_rust(root: Path, files: dict[str, str]) -> list[Finding]:
    for name, body in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return McpTransportNoAuthGuard().run(root, mkprofile(root, features={"rust", "mcp-rust"}))


def _rust_rules(findings: list[Finding]) -> list[str]:
    return [f.rule for f in findings if f.rule == "mcp-transport-no-auth/rust-http-transport-unauthenticated"]


def test_applies_on_mcp_rust_alone() -> None:
    assert McpTransportNoAuthGuard().applies(mkprofile(Path("."), features={"rust", "mcp-rust"}))
    assert not McpTransportNoAuthGuard().applies(mkprofile(Path("."), features={"rust"}))


def test_rust_flags_streamable_http_on_every_interface(tmp_path: Path) -> None:
    out = _run_rust(tmp_path, {"src/main.rs": _RUST_STREAMABLE_SERVER})
    assert _rust_rules(out) == ["mcp-transport-no-auth/rust-http-transport-unauthenticated"]
    assert out[0].severity == "critical" and out[0].location.replace("\\", "/") == "src/main.rs:5"


def test_rust_flags_sse_server(tmp_path: Path) -> None:
    body = (
        "use rmcp::transport::sse_server::SseServer;\n\n"
        "async fn run(addr: std::net::SocketAddr) -> anyhow::Result<()> {\n"
        "    let ct = SseServer::serve(addr).await?.with_service(Counter::new);\n"
        "    Ok(())\n}\n"
    )
    assert _rust_rules(_run_rust(tmp_path, {"src/main.rs": body}))


def test_rust_flags_sse_server_new(tmp_path: Path) -> None:
    # #1294 review M2: the documented SSE entry hands back a router the app mounts itself.
    body = (
        "use rmcp::transport::sse_server::{SseServer, SseServerConfig};\n\n"
        "async fn run() -> anyhow::Result<()> {\n"
        "    let config = SseServerConfig {\n"
        "        bind: \"0.0.0.0:8000\".parse()?,\n"
        "        sse_path: \"/sse\".to_string(),\n"
        "        post_path: \"/message\".to_string(),\n"
        "        ct: Default::default(),\n"
        "        sse_keep_alive: None,\n"
        "    };\n"
        "    let (sse_server, router) = SseServer::new(config);\n"
        "    let listener = tokio::net::TcpListener::bind(sse_server.config.bind).await?;\n"
        "    axum::serve(listener, router).await?;\n"
        "    Ok(())\n}\n"
    )
    out = _run_rust(tmp_path / "live", {"src/main.rs": body})
    assert _rust_rules(out) and out[0].location.replace("\\", "/") == "src/main.rs:11"
    quiet = body.replace("    let (sse_server, router) = SseServer::new(config);\n",
                         '    // let (s, r) = SseServer::new(config);\n    log("SseServer::new(config)");\n')
    assert _rust_rules(_run_rust(tmp_path / "quiet", {"src/main.rs": quiet})) == []


def test_rust_auth_wired_across_three_files(tmp_path: Path) -> None:
    # #1294 review L5: the transport, the router assembly and the auth layer each in their own module,
    # the layer applied through a function. The credit is repo-wide, so the auth module clears it, and
    # the same app without it fires at the transport's own file.
    routes = (
        "use rmcp::transport::streamable_http_server::StreamableHttpService;\n\n"
        "pub fn mcp_service() -> StreamableHttpService<Counter> {\n"
        "    StreamableHttpService::new(|| Ok(Counter::new()), Default::default(), Default::default())\n"
        "}\n"
    )
    main = (
        "mod auth;\nmod routes;\n\n"
        "#[tokio::main]\nasync fn main() -> anyhow::Result<()> {\n"
        "    let app = auth::protect(axum::Router::new().nest_service(\"/mcp\", routes::mcp_service()));\n"
        "    let listener = tokio::net::TcpListener::bind(\"0.0.0.0:8000\").await?;\n"
        "    axum::serve(listener, app).await?;\n    Ok(())\n}\n"
    )
    auth = (
        "pub fn protect(r: axum::Router) -> axum::Router {\n"
        "    r.layer(axum::middleware::from_fn(check))\n}\n\n"
        "async fn check(req: Request, next: Next) -> Result<Response, StatusCode> {\n"
        "    if !req.headers().contains_key(AUTHORIZATION) { return Err(StatusCode::UNAUTHORIZED); }\n"
        "    Ok(next.run(req).await)\n}\n"
    )
    files = {"src/routes.rs": routes, "src/main.rs": main, "src/auth.rs": auth}
    assert _run_rust(tmp_path / "authed", files) == []
    bare_auth = "pub fn protect(r: axum::Router) -> axum::Router {\n    r\n}\n"
    out = _run_rust(tmp_path / "open", {**files, "src/auth.rs": bare_auth})
    assert _rust_rules(out) and out[0].location.replace("\\", "/") == "src/routes.rs:4"


@pytest.mark.parametrize("bind", [
    '"127.0.0.1:8000"', '"localhost:8000"', '"[::1]:8000"', '("127.0.0.1", 8000)',
    'format!("127.0.0.1:{}", port)', 'format!("localhost:{port}")',
    "SocketAddr::from((Ipv4Addr::LOCALHOST, 8000))", "SocketAddr::from(([127, 0, 0, 1], 8000))",
])
def test_rust_loopback_bind_exempts(tmp_path: Path, bind: str) -> None:
    body = _RUST_STREAMABLE_SERVER.replace('"0.0.0.0:8000"', bind)
    assert _run_rust(tmp_path, {"src/main.rs": body}) == []


def test_rust_loopback_in_an_mcp_path_file_exempts(tmp_path: Path) -> None:
    # The CLI keeps the listen address apart from the server code, in a file on an `mcp` path.
    server = _RUST_STREAMABLE_SERVER.replace('"0.0.0.0:8000"', "addr")
    cli = 'pub const DEFAULT_ADDR: &str = "127.0.0.1:8000";\n'
    assert _run_rust(tmp_path, {"src/server.rs": server, "src/mcp/config.rs": cli}) == []


def test_rust_loopback_only_in_a_comment_does_not_exempt(tmp_path: Path) -> None:
    body = _RUST_STREAMABLE_SERVER.replace(
        "    let listener", '    // bind "127.0.0.1:8000" in production\n    let listener'
    )
    assert _rust_rules(_run_rust(tmp_path, {"src/main.rs": body}))


@pytest.mark.parametrize("auth", [
    "let token = req.headers().get(header::AUTHORIZATION);",
    "let token = parts.headers.get(http::header::AUTHORIZATION);",
    'let key = req.headers().get("x-api-key");',
    'let key = req.headers().get("Authorization");',
    "return Err(StatusCode::UNAUTHORIZED);",
    "None => (StatusCode::UNAUTHORIZED, \"missing token\").into_response(),",
    "let layer = ValidateRequestHeaderLayer::bearer(&token);",
    "async fn h(TypedHeader(auth): TypedHeader<Authorization<Bearer>>) {}",
    # #1294 review M1: spellings an authenticated server uses that did not credit before.
    "let layer = AsyncRequireAuthorizationLayer::new(MyAuth);",
    # A presence check credits through the 401 it answers with, not through `contains_key` itself.
    "if !req.headers().contains_key(AUTHORIZATION) { return Err(StatusCode::UNAUTHORIZED); }",
    "let token = req.headers().get(hyper::header::AUTHORIZATION);",
    "let token = req.headers().get(&AUTHORIZATION);",
    "let token = req.headers().get(AUTHORIZATION.as_str());",
    "async fn h(TypedHeader(auth): TypedHeader<Authorization::<Bearer>>) {}",
])
def test_rust_inbound_auth_anywhere_credits(tmp_path: Path, auth: str) -> None:
    mw = f"pub fn check() {{\n    {auth}\n}}\n"
    assert _run_rust(tmp_path, {"src/main.rs": _RUST_STREAMABLE_SERVER, "src/auth.rs": mw}) == []


@pytest.mark.parametrize("outbound", [
    # An HTTP client reading the response of an API the app calls: not the server checking a caller.
    "match resp.status() { reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN => bail(), _ => {} }",
    "if resp.status() == StatusCode::UNAUTHORIZED { refresh().await; }",
    "match resp.status() { StatusCode::UNAUTHORIZED => refresh(), _ => {} }",
    'let req = client.get(url).header("Authorization", format!("Bearer {key}"));',
    "let req = client.get(url).bearer_auth(&key);",
    # The widened header arms (#1294 review M1) must still not credit a client.
    "let mut h = HeaderMap::new(); h.insert(AUTHORIZATION, v); let r = client.get(url).headers(h);",
    "let echoed = resp.headers().get(reqwest::header::AUTHORIZATION);",
    'let t = body["authorization"].as_str();',
    # #1294 review round 2: a client's presence check before its own insert, and index reads of a
    # response or of a JSON map named `headers`, must not credit.
    "if !h.contains_key(AUTHORIZATION) { h.insert(AUTHORIZATION, key); }",
    "if !h.contains_key(hyper::header::AUTHORIZATION) { h.insert(hyper::header::AUTHORIZATION, key); }",
    'let echoed = &resp.headers()["authorization"];',
    'let headers = json!({"authorization": key}); let v = &headers["authorization"];',
    "let r = client.get(url).header(hyper::header::AUTHORIZATION, v);",
])
def test_rust_outbound_auth_does_not_credit(tmp_path: Path, outbound: str) -> None:
    client = f"pub async fn call() {{\n    {outbound}\n}}\n"
    assert _rust_rules(_run_rust(tmp_path, {"src/main.rs": _RUST_STREAMABLE_SERVER, "src/client.rs": client}))


def test_rust_auth_only_in_a_comment_or_a_test_does_not_credit(tmp_path: Path) -> None:
    files = {
        "src/main.rs": _RUST_STREAMABLE_SERVER,
        "src/todo.rs": "// TODO: check req.headers().get(header::AUTHORIZATION)\npub fn f() {}\n",
        "tests/http.rs": "fn t() { assert_eq!(r.status(), StatusCode::UNAUTHORIZED); let _ = h.get(header::AUTHORIZATION); }\n",
        "src/api_test.rs": "fn t() { let _ = req.headers().get(header::AUTHORIZATION); }\n",
    }
    assert _rust_rules(_run_rust(tmp_path, files))


def test_rust_transport_only_in_a_doc_comment_or_string_is_silent(tmp_path: Path) -> None:
    body = (
        "/// Mount `StreamableHttpService::new(..)` on your router.\n"
        'pub const HELP: &str = "use SseServer::serve(addr) for SSE";\n'
        'fn bind() { let _ = TcpListener::bind("0.0.0.0:9000"); }\n'
    )
    assert _run_rust(tmp_path, {"src/lib.rs": body}) == []


def test_rust_transport_in_an_example_is_not_anchored(tmp_path: Path) -> None:
    assert _run_rust(tmp_path, {"examples/server.rs": _RUST_STREAMABLE_SERVER}) == []


def test_rust_pragma_silences_the_file(tmp_path: Path) -> None:
    body = "// security: allow-mcp-transport-no-auth (behind the gateway's mTLS)\n" + _RUST_STREAMABLE_SERVER
    assert _run_rust(tmp_path, {"src/main.rs": body}) == []


def test_rust_pragma_inside_a_string_does_not_silence(tmp_path: Path) -> None:
    body = 'const NOTE: &str = "// security: allow-mcp-transport-no-auth";\n' + _RUST_STREAMABLE_SERVER
    assert _rust_rules(_run_rust(tmp_path, {"src/main.rs": body}))


def test_rust_rule_needs_the_mcp_rust_feature(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.rs").write_text(_RUST_STREAMABLE_SERVER, encoding="utf-8")
    out = McpTransportNoAuthGuard().run(tmp_path, mkprofile(tmp_path, features={"rust", "mcp-go"}))
    assert _rust_rules(out) == []


@pytest.mark.parametrize("ctor", [
    "StreamableHttpService::<Counter, LocalSessionManager>::new(",
    "StreamableHttpService::<_, Arc<LocalSessionManager>>::new(",
    "rmcp::transport::StreamableHttpService::new(",
])
def test_rust_turbofish_and_qualified_constructors_fire(tmp_path: Path, ctor: str) -> None:
    body = _RUST_STREAMABLE_SERVER.replace("StreamableHttpService::new(", ctor)
    assert _rust_rules(_run_rust(tmp_path, {"src/main.rs": body}))


def test_rust_inbound_auth_scan_is_linear_on_hostile_whitespace() -> None:
    # #1294 review round 2: `\(\s*&?\s*` (two adjacent `\s*` around an optional `&`) measured
    # quadratic on a long run of spaces after `.get(`; `\(\s*(?:&\s*)?` is linear.
    from agentsec.guards.mcp_transport_no_auth import RUST_INBOUND_AUTH

    assert_growth(
        lambda n: RUST_INBOUND_AUTH.search(".get(" + " " * n + "x"),
        [4000, 8000, 16000, 32000],
        expected="linear",
    )


def test_rust_transport_scan_is_linear_on_hostile_generics(tmp_path: Path) -> None:
    # An unclosed turbofish at every one of n start positions: each attempt is bounded by the
    # generic arm's {1,200}, so the scan stays linear in n.
    from agentsec.guards.mcp_transport_no_auth import _RUST_HTTP_TRANSPORT

    assert_growth(
        lambda n: _RUST_HTTP_TRANSPORT.search("StreamableHttpService::<a<b, " * n),
        [20000, 40000, 80000, 160000],
        expected="linear",
    )
