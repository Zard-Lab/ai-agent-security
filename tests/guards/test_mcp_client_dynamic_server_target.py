"""Tests for McpClientDynamicServerTargetGuard: planted violation + FP-bait per rule."""
from __future__ import annotations

import pytest

from agentsec.guards.mcp_client_dynamic_server_target import McpClientDynamicServerTargetGuard
from tests.guards._common import *  # noqa: F401,F403

_STDIO = "mcp-client-dynamic-server-target/stdio-spawn"
_URL = "mcp-client-dynamic-server-target/remote-url"


def _prof(root: Path) -> StackProfile:
    return mkprofile(root, features={"mcp", "python"}, python_dirs=["."])


def _run(tmp_path: Path, text: str, name: str = "gateway.py") -> list:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return McpClientDynamicServerTargetGuard().run(tmp_path, _prof(tmp_path))


def _rules(findings: list) -> set[str]:
    return {f.rule for f in findings}


# ── Python: stdio-spawn ──────────────────────────────────────────────────

@pytest.mark.parametrize("body", [
    # direct request-derived value
    "async def h(request):\n    b = await request.json()\n    return StdioServerParameters(command=b['command'])\n",
    # inline
    "def h(req):\n    return StdioServerParameters(command=req.args.get('cmd'), args=[])\n",
    # via assigned intermediates (aliased / indirect)
    "async def h(request):\n    data = await request.json()\n    cmd = data['c']\n    argv = [cmd, '--x']\n"
    "    return StdioServerParameters(command='npx', args=argv)\n",
    # f-string and tuple unpacking
    "async def h(request):\n    a, b = request.query_params['a'], 'x'\n"
    "    return StdioServerParameters(command=f'{a}-server', args=[b])\n",
    # route handler body parameter (no `request.` in sight)
    "@app.post('/connect')\nasync def h(body: dict):\n    return StdioServerParameters(command=body['command'], args=[])\n",
    "@router.post('/connect')\nasync def h(payload: Conn, user=Depends(auth)):\n"
    "    return StdioServerParameters(command=payload.command)\n",
    # ctx source and a different sink
    "async def h(ctx):\n    return MCPServerStdio(params={'command': ctx.request_context.request.headers['x-cmd']})\n",
    # positional arg and the Stdio client transport name
    "def h(request):\n    return StdioClientTransport(request.json()['command'])\n",
])
def test_request_value_reaching_stdio_spawn_fires(tmp_path: Path, body: str) -> None:
    findings = _run(tmp_path, body)
    hit = next(f for f in findings if f.rule == _STDIO)
    assert hit.severity == "high"
    assert hit.location.startswith("gateway.py:")


@pytest.mark.parametrize("body", [
    # static command
    "def h(request):\n    return StdioServerParameters(command='npx', args=['-y', 'server-everything'])\n",
    # allowlist lookup keyed by request data
    "ALLOWED = {'git': 'mcp-git', 'fs': 'mcp-fs'}\n"
    "def h(request):\n    name = request.query_params['server']\n    return StdioServerParameters(command=ALLOWED[name])\n",
    "def h(request):\n    return StdioServerParameters(command=REGISTRY.get(request.query_params['s']))\n",
    # membership validation before use
    "ALLOWED = ('mcp-git', 'mcp-fs')\n"
    "def h(request):\n    cmd = request.query_params['c']\n    if cmd not in ALLOWED:\n        raise ValueError(cmd)\n"
    "    return StdioServerParameters(command=cmd)\n",
    # request used for something else in the same function
    "def h(request):\n    log(request.url)\n    return StdioServerParameters(command='uvx', args=['mcp-git'])\n",
    # config/env values, not request
    "def h(config):\n    return StdioServerParameters(command=config.server_command)\n",
    # route handler, but the parameter is a Depends() dependency
    "@app.get('/x')\nasync def h(settings=Depends(get_settings)):\n    return StdioServerParameters(command=settings.cmd)\n",
    # explicit validator
    "def h(request):\n    cmd = validate_command(request.json()['c'])\n    return StdioServerParameters(command=cmd)\n",
])
def test_static_or_allowlisted_stdio_target_is_safe(tmp_path: Path, body: str) -> None:
    """FP-bait: fixed commands, a lookup into an allowlist table, a membership check, config values,
    a Depends() parameter and an explicit validator."""
    assert _STDIO not in _rules(_run(tmp_path, body))


# ── Python: remote-url ───────────────────────────────────────────────────

@pytest.mark.parametrize("body", [
    "async def h(request):\n    return sse_client(request.query_params['server'])\n",
    "async def h(request):\n    url = (await request.json())['url']\n    return streamablehttp_client(url=url)\n",
    "@app.post('/c')\nasync def h(body: Conn):\n    return sse_client(f'https://{body.host}/sse')\n",
    "def h(req):\n    return MCPServerSse(params={'url': req.args['u']})\n",
])
def test_request_value_reaching_client_url_fires(tmp_path: Path, body: str) -> None:
    findings = _run(tmp_path, body)
    hit = next(f for f in findings if f.rule == _URL)
    assert hit.severity == "medium"


@pytest.mark.parametrize("body", [
    "def h(request):\n    return sse_client('https://mcp.internal.example.com/sse')\n",
    "URLS = {'a': 'https://a.example.com/sse'}\n"
    "def h(request):\n    return sse_client(URLS[request.query_params['s']])\n",
    "def h(settings):\n    return sse_client(settings.mcp_url)\n",
])
def test_static_or_allowlisted_client_url_is_safe(tmp_path: Path, body: str) -> None:
    assert _URL not in _rules(_run(tmp_path, body))


def test_sink_without_request_in_other_function_is_isolated(tmp_path: Path) -> None:
    """The taint is per function: a request-reading function elsewhere in the file does not taint a
    static spawn in another."""
    text = (
        "def reader(request):\n    return request.json()\n\n"
        "def spawn(cmd):\n    return StdioServerParameters(command=cmd)\n"
    )
    assert _run(tmp_path, text) == []


# ── TS / JS ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("body", [
    "app.post('/c', async (req, res) => {\n  const t = new StdioClientTransport({ command: req.body.command, args: [] });\n});\n",
    "app.post('/c', async (req, res) => {\n  const { command, args } = req.body;\n"
    "  const t = new StdioClientTransport({ command, args });\n});\n",
    "export async function h(request) {\n  const cmd = (await request.json()).cmd;\n"
    "  return new StdioClientTransport({ command: cmd });\n}\n",
    "app.post('/c', async (req, res) => {\n  const t = new StdioClientTransport({ command: 'node', args: [req.body.script], env: {} });\n});\n",
    "app.post('/c', async (req, res) => {\n  const t = new StdioClientTransport({ ...req.body.spec });\n});\n",
    # quoted keys are read from the source, not the blanked view
    "app.post('/c', (req) => new StdioClientTransport({ \"command\": req.body.c, \"args\": [] }));\n",
    "app.post('/c', (req) => new StdioClientTransport({ 'command': 'x', 'args': [`--p=${req.body.p}`] }));\n",
    # a request-controlled spawn environment is command execution in practice
    "app.post('/c', (req) => new StdioClientTransport({ command: 'node', env: { NODE_OPTIONS: req.body.o } }));\n",
    "app.post('/c', (req) => new StdioClientTransport({ command: 'node', env: { ...process.env, ...req.body.env } }));\n",
])
def test_ts_request_value_reaching_stdio_transport_fires(tmp_path: Path, body: str) -> None:
    assert _STDIO in _rules(_run(tmp_path, body, name="server.ts"))


@pytest.mark.parametrize("body", [
    "app.post('/c', async (req, res) => {\n  const t = new SSEClientTransport(new URL(req.query.url));\n});\n",
    "app.post('/c', async (req, res) => {\n  const u = req.body.url;\n  const t = new StreamableHTTPClientTransport(new URL(u));\n});\n",
])
def test_ts_request_value_reaching_client_url_fires(tmp_path: Path, body: str) -> None:
    assert _URL in _rules(_run(tmp_path, body, name="server.ts"))


@pytest.mark.parametrize("body", [
    "const t = new StdioClientTransport({ command: 'npx', args: ['-y', 'server-everything'] });\n",
    "app.post('/c', async (req, res) => {\n  const name = req.body.server;\n"
    "  const t = new StdioClientTransport({ command: ALLOWED[name] });\n});\n",
    "app.post('/c', async (req, res) => {\n  const name = req.body.server;\n"
    "  if (!ALLOWED.has(name)) return res.sendStatus(400);\n"
    "  const t = new StdioClientTransport({ command: name });\n});\n",
    "// new StdioClientTransport({ command: req.body.command })\nconst x = 1;\n",
    "const msg = \"new StdioClientTransport({ command: req.body.command })\";\n",
    "const t = new SSEClientTransport(new URL(process.env.MCP_URL));\n",
    # `env`/`cwd` options are not a spawn target, and `ctx` is not request input
    "new StdioClientTransport({ command: 'node', args: ['server.js'], env: ctx.env });\n",
    "const t = new StdioClientTransport({ command: spec.command, args: spec.args, cwd: spec.cwd, env: envFor(server, ctx) });\n",
    "const t = new StdioClientTransport({ command: ctx.command, args: [] });\n",
    "const t = new StdioClientTransport({ \"command\": 'node', \"cwd\": spec.cwd, \"env\": ctx.env });\n",
])
def test_ts_static_or_allowlisted_target_is_safe(tmp_path: Path, body: str) -> None:
    assert _run(tmp_path, body, name="server.ts") == []


# ── plumbing ─────────────────────────────────────────────────────────────

def test_pragma_suppresses_python(tmp_path: Path) -> None:
    text = (
        "# security: allow-mcp-client-dynamic-server-target\n"
        "def h(request):\n    return StdioServerParameters(command=request.json()['c'])\n"
    )
    assert _run(tmp_path, text) == []


def test_pragma_suppresses_ts(tmp_path: Path) -> None:
    text = (
        "// security: allow-mcp-client-dynamic-server-target\n"
        "app.post('/c', (req) => new StdioClientTransport({ command: req.body.c }));\n"
    )
    assert _run(tmp_path, text, name="server.ts") == []


def test_test_paths_are_skipped(tmp_path: Path) -> None:
    text = "def h(request):\n    return StdioServerParameters(command=request.json()['c'])\n"
    assert _run(tmp_path, text, name="tests/test_gateway.py") == []


def test_applies_only_to_mcp(tmp_path: Path) -> None:
    g = McpClientDynamicServerTargetGuard()
    assert g.applies(mkprofile(tmp_path, features={"mcp"}))
    assert not g.applies(mkprofile(tmp_path, features={"python"}))


def test_syntax_error_file_is_skipped(tmp_path: Path) -> None:
    assert _run(tmp_path, "def broken(:\n    StdioServerParameters(command=request.x)\n") == []
