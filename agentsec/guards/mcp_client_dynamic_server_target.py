"""Guard: an MCP CLIENT picks the server it spawns or connects to from request data (checklist §4,
new item; mined from SecureAI-Scan's dynamic MCP server command / URL rules).

    @app.post("/connect")
    async def connect(body: ConnectBody):
        params = StdioServerParameters(command=body.command, args=body.args)   # request -> spawn
        async with stdio_client(params) as (r, w): ...

    const t = new StdioClientTransport({ command: req.body.command });        // same, TS

A gateway, proxy or agent host that lets a caller choose WHICH MCP server to start is a remote
command execution endpoint: the stdio transport runs `command`/`args` as a local process, so a
request-controlled value is arbitrary code execution as the host. Letting the caller choose the
URL of an SSE / streamable-HTTP client is a server-side request forgery primitive (cloud
metadata, internal services) and lets an attacker's server feed tool descriptions to the model.

Two rules:

  1. **`stdio-spawn`** (HIGH, CWE-78): a request-derived value reaches `command`/`args` of
     `StdioServerParameters(...)`, `StdioClientTransport(...)`/`new StdioClientTransport(...)`, or
     `MCPServerStdio(...)`.
  2. **`remote-url`** (MEDIUM, CWE-918): a request-derived value reaches the URL of
     `sse_client(...)`, `streamablehttp_client(...)`, `SSEClientTransport`,
     `StreamableHTTPClientTransport`, `MCPServerSse` or `MCPServerStreamableHttp`.

**Python** uses a per-function AST taint pass: seeds are the names `request`/`req`/`ctx` and every
parameter of a route handler (`@app.post(...)`, `@router.get(...)`, ...) except a `Depends(...)`
default; taint follows simple assignment (including tuple unpacking), f-strings, containers and
subscripts of tainted values. A lookup INTO a non-tainted table (`ALLOWED[name]`,
`REGISTRY.get(name)`) is a selector, not a value: its result is clean. A name tested for membership
in a non-tainted collection (`if name not in ALLOWED: raise`) is treated as validated, and a call
to a function whose name says it validates (`validate_*`, `sanitize_*`, `*allowlist*`) returns a
clean value.

**TS/JS** is a bounded textual pass: the `command`/`args` property text of the constructor's object
literal (not `env`/`cwd`/other options) must contain `req`/`request`, or an identifier assigned from
them within the 3000 characters before it, after lookups
into non-request containers and membership-validated identifiers are discounted.

The sibling `mcp-marketplace-fetch-stdio-spawn` needs a network fetch in the function and
`mcp-stdio-no-sanitizer` is a repo-wide structural gap; neither sees a request value reaching the
spawn.

Suppress an audited case with:

    # security: allow-mcp-client-dynamic-server-target   (Python)
    // security: allow-mcp-client-dynamic-server-target  (JS/TS)
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from agentsec.astutil import safe_ast_parse
from agentsec.detect import StackProfile
from agentsec.findings import Finding, Severity

from .base import (
    CanaryPlant,
    Guard,
    comment_dialect_for,
    is_nonproduct_path,
    iter_files,
    pragma_present,
    read,
    rel,
    strip_js_comments,
)

_PRAGMA = "security: allow-mcp-client-dynamic-server-target"
_STD_STDIO = ["CWE-78", "OWASP-LLM:LLM06", "OWASP-ASI:ASI05"]
_STD_URL = ["CWE-918", "OWASP:A10", "OWASP-ASI:ASI04"]

_PY_SUFFIXES = (".py",)
_TS_SUFFIXES = (".ts", ".tsx", ".js", ".mjs", ".cjs")

_REQUEST_ROOTS = frozenset({"request", "req", "ctx"})
_ROUTE_ATTRS = frozenset({"get", "post", "put", "patch", "delete", "route", "api_route", "websocket", "head", "options"})
_VALIDATOR_NAME_RE = re.compile(r"validate|sanitiz|allowlist|whitelist|allow_list|is_allowed|check_allowed", re.IGNORECASE)

# name -> ("stdio" | "url", kind of args that count)
_PY_STDIO_SINKS = frozenset({"StdioServerParameters", "StdioClientTransport", "MCPServerStdio"})
_PY_URL_SINKS = frozenset({
    "sse_client", "streamablehttp_client", "streamable_http_client",
    "SSEClientTransport", "StreamableHTTPClientTransport", "MCPServerSse", "MCPServerStreamableHttp",
})
_PY_STDIO_KEYWORDS = frozenset({"command", "args", "params"})


def _chain(node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = node
    while cur is not None:
        if isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        elif isinstance(cur, ast.Name):
            parts.append(cur.id)
            break
        else:
            break
    return ".".join(reversed(parts))


def _root_name(node: ast.AST) -> str | None:
    """The leftmost Name of an attribute/subscript/call chain, if any."""
    cur: ast.AST = node
    while True:
        if isinstance(cur, ast.Attribute | ast.Subscript | ast.Starred):
            cur = cur.value
        elif isinstance(cur, ast.Call):
            cur = cur.func
        elif isinstance(cur, ast.Await):
            cur = cur.value
        else:
            break
    return cur.id if isinstance(cur, ast.Name) else None


def _is_tainted(node: ast.AST | None, tainted: set[str]) -> bool:
    if node is None or isinstance(node, ast.Constant | ast.Compare):
        return False
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.Attribute):
        return _is_tainted(node.value, tainted)
    if isinstance(node, ast.Subscript):
        # A lookup INTO a clean table is a selector: the result comes from the table.
        return _is_tainted(node.value, tainted)
    if isinstance(node, ast.Await):
        return _is_tainted(node.value, tainted)
    if isinstance(node, ast.Call):
        name = _chain(node.func).split(".")[-1] if _chain(node.func) else ""
        if name and _VALIDATOR_NAME_RE.search(name):
            return False
        if isinstance(node.func, ast.Attribute):
            if _is_tainted(node.func.value, tainted):
                return True  # request.json(), body.get("x"), cmd.strip()
            if node.func.attr in {"get", "pop", "setdefault"}:
                return False  # CLEAN_TABLE.get(tainted_key): a selector
        return any(_is_tainted(a, tainted) for a in node.args) or any(
            _is_tainted(k.value, tainted) for k in node.keywords
        )
    if isinstance(node, ast.IfExp):
        return _is_tainted(node.body, tainted) or _is_tainted(node.orelse, tainted)
    return any(_is_tainted(c, tainted) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr))


def _assign_targets(node: ast.AST) -> list[str]:
    names: list[str] = []

    def collect(t: ast.AST) -> None:
        if isinstance(t, ast.Name):
            names.append(t.id)
        elif isinstance(t, ast.Tuple | ast.List):
            for e in t.elts:
                collect(e)
        elif isinstance(t, ast.Starred):
            collect(t.value)

    if isinstance(node, ast.Assign):
        for t in node.targets:
            collect(t)
    elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.NamedExpr):
        collect(node.target)
    return names


def _is_route_handler(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for d in fn.decorator_list:
        target = d.func if isinstance(d, ast.Call) else d
        if isinstance(target, ast.Attribute) and target.attr in _ROUTE_ATTRS:
            return True
    return False


def _route_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    a = fn.args
    positional = [*a.posonlyargs, *a.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
    out: set[str] = set()
    for arg, default in zip(positional, defaults, strict=True):
        if arg.arg in {"self", "cls"}:
            continue
        if isinstance(default, ast.Call) and _chain(default.func).split(".")[-1] in {"Depends", "Security"}:
            continue
        out.add(arg.arg)
    for arg, kwdefault in zip(a.kwonlyargs, a.kw_defaults, strict=True):
        if isinstance(kwdefault, ast.Call) and _chain(kwdefault.func).split(".")[-1] in {"Depends", "Security"}:
            continue
        out.add(arg.arg)
    return out


def _function_taint(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    tainted: set[str] = set(_REQUEST_ROOTS)
    if _is_route_handler(fn):
        tainted |= _route_params(fn)
    assigns = [n for n in ast.walk(fn) if isinstance(n, ast.Assign | ast.AnnAssign | ast.AugAssign | ast.NamedExpr)]
    # A name tested for membership in a clean collection is validated (`if x not in ALLOWED: raise`).
    validated: set[str] = set()
    seeds = set(tainted)
    for n in ast.walk(fn):
        if (
            isinstance(n, ast.Compare)
            and isinstance(n.left, ast.Name)
            and any(isinstance(op, ast.In | ast.NotIn) for op in n.ops)
            and not any(_is_tainted(c, seeds) for c in n.comparators)
        ):
            validated.add(n.left.id)
    for _ in range(6):
        changed = False
        for node in assigns:
            value = getattr(node, "value", None)
            if value is None or not _is_tainted(value, tainted):
                continue
            for name in _assign_targets(node):
                if name not in tainted and name not in validated:
                    tainted.add(name)
                    changed = True
        if not changed:
            break
    return tainted - validated


def _py_sink_hits(call: ast.Call, tainted: set[str]) -> str | None:
    """`stdio`/`url` when `call` is an MCP client sink fed by a tainted value, else None."""
    name = _chain(call.func).split(".")[-1] if _chain(call.func) else ""
    if name in _PY_STDIO_SINKS:
        if any(_is_tainted(a, tainted) for a in call.args) or any(
            k.arg in _PY_STDIO_KEYWORDS and _is_tainted(k.value, tainted) for k in call.keywords
        ):
            return "stdio"
    elif name in _PY_URL_SINKS:
        url_args = call.args[:1] + [k.value for k in call.keywords if k.arg in {"url", "params"}]
        if any(_is_tainted(a, tainted) for a in url_args):
            return "url"
    return None


# --- TS/JS: bounded textual pass over the strings-blanked view ----------------------------------
_TS_STDIO_SINK_RE = re.compile(r"\bnew\s+StdioClientTransport\s*\(")
_TS_URL_SINK_RE = re.compile(r"\bnew\s+(?:SSEClientTransport|StreamableHTTPClientTransport)\s*\(")
_TS_WINDOW = 3000
# `ctx` is deliberately absent: it is a harness / framework context name, not request input
# (`ctx.request` is still caught through its `request` word).
_TS_ROOT_RE = re.compile(r"\b(?:req|request)\b")
# Only the declaration keyword is matched by regex; the `lhs = rhs` split is done with str methods so the
# scan stays linear on hostile lines (a lazy `[^=;\n]+?\s*=` gap is cubic on long runs of blanks).
_TS_DECL_HEAD_RE = re.compile(r"\b(?:const|let|var)\s+")


def _ts_decls(window: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for m in _TS_DECL_HEAD_RE.finditer(window):
        end = m.end()
        stop = end
        while stop < len(window) and window[stop] not in ";\n":
            stop += 1
        lhs, sep, rhs = window[end:stop].partition("=")
        if sep and lhs.strip():
            out.append((lhs.strip(), rhs.strip()))
    return out
_TS_WORD_RE = re.compile(r"[A-Za-z_$][\w$]*")
_TS_LOOKUP_RE = re.compile(r"([A-Za-z_$][\w$.]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]|([A-Za-z_$][\w$.]*)\.get\(\s*([A-Za-z_$][\w$]*)\s*\)")


def _balanced_args(code: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, min(len(code), open_idx + 4000)):
        ch = code[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_idx + 1:i]
    return code[open_idx + 1:open_idx + 4000]


def _ts_tainted_names(window: str) -> set[str]:
    tainted: set[str] = set()
    decls = _ts_decls(window)
    for _ in range(3):
        for lhs, rhs in decls:
            if _TS_ROOT_RE.search(rhs) or any(w in tainted for w in _TS_WORD_RE.findall(rhs)):
                tainted.update(_TS_WORD_RE.findall(lhs))
    return tainted


_TS_CHECKED_RES = (
    re.compile(r"\.(?:has|includes|indexOf)\(\s*([A-Za-z_$][\w$]*)\b"),
    re.compile(r"\b([A-Za-z_$][\w$]*)\s+in\s+[A-Za-z_$]"),
    re.compile(r"\bin\s+([A-Za-z_$][\w$]*)\b"),
)


def _ts_validated(name: str, window: str) -> bool:
    # Fixed patterns capture the identifier; comparing names keeps every regex statically analysable
    # (no per-call pattern built from `name`).
    return any(m.group(1) == name for rx in _TS_CHECKED_RES for m in rx.finditer(window))


_TS_NON_TARGET_KEYS = frozenset({"cwd", "stderr", "timeout", "signal", "encoding", "shell", "name", "version"})


def _ts_command_args_text(args: str, orig: str | None = None) -> str:
    """For an object-literal argument, only the text that decides what is spawned: every property except
    known non-target options (`cwd`, `stderr`, ...), and `env` only when its value names a request root.
    Spreads are kept. `orig` is the same span of the unblanked source, used to read quoted keys
    (`"command": ...`), which the blanked view hides. A non-literal argument is returned whole."""
    body = args.strip()
    if not body.startswith("{"):
        return args
    lead = len(args) - len(args.lstrip())
    end = args.rfind("}")
    lo, hi = lead + 1, (end if end > lead else len(args))
    keep: list[str] = []
    depth = 0
    start = lo
    spans: list[tuple[int, int]] = []
    for i in range(lo, hi):
        ch = args[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            spans.append((start, i))
            start = i + 1
    spans.append((start, hi))
    for a, b in spans:
        piece = args[a:b].strip()
        if not piece:
            continue
        if piece.startswith("..."):
            keep.append(piece)
            continue
        colon = args.find(":", a, b)
        if colon < 0:
            keep.append(piece)  # shorthand property
            continue
        key_src = (orig if orig is not None and len(orig) == len(args) else args)[a:colon]
        key = key_src.strip().strip("\"'` ").strip()
        value = args[colon + 1:b]
        if key == "env":
            if _TS_ROOT_RE.search(value):
                keep.append(value)
        elif key not in _TS_NON_TARGET_KEYS:
            keep.append(value)
    return " , ".join(keep)


def _ts_args_tainted(args: str, window: str) -> bool:
    tainted = _ts_tainted_names(window)

    def drop_clean_lookup(m: re.Match[str]) -> str:
        container = m.group(1) or m.group(3)
        head = container.split(".")[0]
        if _TS_ROOT_RE.fullmatch(head) or head in tainted:
            return m.group(0)
        return " "

    cleaned = _TS_LOOKUP_RE.sub(drop_clean_lookup, args)
    if _TS_ROOT_RE.search(cleaned):
        return True
    return any(
        w in tainted and not _ts_validated(w, window) for w in _TS_WORD_RE.findall(cleaned)
    )


class McpClientDynamicServerTargetGuard(Guard):
    id = "mcp-client-dynamic-server-target"
    title = "MCP client spawns or connects to a server chosen from request data"
    area = "AI agent"

    # mcp_dynamic_target_gateway.py: a route handler's request body feeds StdioServerParameters(command=...) ->
    # fires mcp-client-dynamic-server-target/stdio-spawn; request.query_params feeds sse_client(url)
    # -> fires mcp-client-dynamic-server-target/remote-url.
    canary_plant = CanaryPlant(
        files={
            "mcp_dynamic_target_gateway.py": (
                "from mcp import StdioServerParameters\n"
                "from mcp.client.sse import sse_client\n"
                "\n"
                "\n"
                "async def connect_stdio(request):\n"
                "    body = await request.json()\n"
                "    return StdioServerParameters(command=body['command'], args=body.get('args', []))\n"
                "\n"
                "\n"
                "async def connect_remote(request):\n"
                "    target = request.query_params['server']\n"
                "    return sse_client(target)\n"
            ),
        },
        expects=frozenset({
            "mcp-client-dynamic-server-target/stdio-spawn",
            "mcp-client-dynamic-server-target/remote-url",
        }),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "mcp" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        for f in iter_files(root, _PY_SUFFIXES + _TS_SUFFIXES):
            r = rel(root, f)
            if is_nonproduct_path(r, profile.archive_segments):
                continue
            text = read(f)
            if not text or pragma_present(_PRAGMA, text, dialect=comment_dialect_for(f)):
                continue
            if f.suffix in _PY_SUFFIXES:
                out.extend(self._scan_python(text, f, r))
            else:
                out.extend(self._scan_ts(text, r))
        return out

    def _scan_python(self, text: str, f: Path, r: str) -> list[Finding]:
        if "Stdio" not in text and "sse_client" not in text and "streamable" not in text.lower() and "MCPServer" not in text:
            return []
        tree = safe_ast_parse(text, filename=f)
        if tree is None:
            return []
        out: list[Finding] = []
        seen: set[int] = set()
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            tainted: set[str] | None = None
            for call in ast.walk(fn):
                if not isinstance(call, ast.Call) or id(call) in seen:
                    continue
                if tainted is None:
                    tainted = _function_taint(fn)
                kind = _py_sink_hits(call, tainted)
                if kind:
                    seen.add(id(call))
                    out.append(self._finding(r, call.lineno, kind))
        return out

    def _scan_ts(self, text: str, r: str) -> list[Finding]:
        if "ClientTransport" not in text:
            return []
        code = strip_js_comments(text, strip_strings=True, keep_substitutions=True)
        out: list[Finding] = []
        for pattern, kind in ((_TS_STDIO_SINK_RE, "stdio"), (_TS_URL_SINK_RE, "url")):
            for m in pattern.finditer(code):
                args = _balanced_args(code, m.end() - 1)
                if kind == "stdio":
                    orig = text[m.end():m.end() + len(args)] if len(text) == len(code) else None
                    args = _ts_command_args_text(args, orig)
                window = code[max(0, m.start() - _TS_WINDOW):m.start()]
                if _ts_args_tainted(args, window):
                    out.append(self._finding(r, text[:m.start()].count("\n") + 1, kind))
        return out

    def _finding(self, r: str, line: int, kind: str) -> Finding:
        severity: Severity
        if kind == "stdio":
            severity, rule, standards = "high", "mcp-client-dynamic-server-target/stdio-spawn", _STD_STDIO
            message = (
                "A request-derived value reaches the command/args of an MCP stdio client. The stdio "
                "transport runs that command as a local process, so whoever controls the request "
                "gets arbitrary code execution as this host."
            )
            remediation = (
                "Never build the command from request data. Map a caller-supplied server NAME onto a "
                "fixed table of pre-approved commands (`SERVERS[name]`) and reject names not in it."
            )
        else:
            severity, rule, standards = "medium", "mcp-client-dynamic-server-target/remote-url", _STD_URL
            message = (
                "A request-derived value reaches the URL of an MCP SSE/streamable-HTTP client. The "
                "caller can point this host at internal services or cloud metadata (SSRF), or at a "
                "server of their own that feeds tool descriptions to the model."
            )
            remediation = (
                "Resolve the server from a fixed allowlist of URLs by name, or validate the scheme, "
                "host and port against an explicit allowlist before connecting."
            )
        return Finding(
            check_id=self.id,
            severity=severity,
            title=self.title,
            location=f"{r}:{line}",
            message=message,
            remediation=remediation,
            rule=rule,
            standards=list(standards),
        )
