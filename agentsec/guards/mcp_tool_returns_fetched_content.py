"""Guard: an MCP tool returns the body of a page it fetched from a caller-chosen URL (§4).

    @mcp.tool()
    async def read_page(url: str) -> str:
        async with httpx.AsyncClient() as client:
            r = await client.get(url)
        return r.text            # whatever the page says, the model now reads as tool output

A tool result is text the model reads and acts on. When a tool fetches a page or document from a
URL the caller (the model, steered by whatever it read before) chooses, and returns the body as is,
any instruction written into that page reaches the model with the tool's authority: indirect prompt
injection, the "tool poisoning at call time" class. Mined from antgroup/MCPScan, whose LLM stage
rates exactly this flow HIGH (a `call_tool` argument reaches a read of external content whose body
flows back out of `call_tool`) and LOW when only a status comes back.

Fires MEDIUM (a review signal: whether the body is safe depends on what the tool is for) once per
`return` in a Python MCP tool handler, when:

1. the function is an MCP tool: decorated `@<x>.tool(...)` (FastMCP, `mcp.server.fastmcp`) or
   `@<x>.call_tool()` (the low-level server);
2. it calls an HTTP fetch (`requests`/`httpx` `get`/`post`/`request`/`stream`, a
   `<client>.get(...)` on a name bound from `httpx.Client`/`httpx.AsyncClient`/`requests.Session`/
   `aiohttp.ClientSession`, `urllib.request.urlopen`) whose URL is the CALLER'S: a handler
   parameter, a local copied from one (`url = arguments["url"]`), or an f-string that STARTS with
   one. A fixed host with a parameter in the path or query (`f"https://api.example.com/q={city}"`)
   returns that service's structured data and is not read;
3. a `return` carries the response body (`.text`, `.content`, `.json()`, `.read()`, `await r.text()`)
   directly or through locals derived from it (`soup = BeautifulSoup(r.text)`, `md = to_md(html)`);
4. no call on that path is named for marking or cleaning untrusted content (`sanitize`, `escape`,
   `spotlight`, `delimit`, `untrusted`, `quarantine`, `redact`, `wrap_external`).

Returning a status code, a length or a hash does not fire. Test and non-product paths are skipped.

**Suppress:** `# security: allow-mcp-tool-returns-fetched-content` on the handler's `def` line, on
the flagged `return` line, or on the line above either (a tool whose whole purpose is to fetch,
with the risk accepted).
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from agentsec.astutil import safe_ast_parse
from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    CanaryPlant,
    Guard,
    is_nonproduct_path,
    iter_files,
    pragma_line_set,
    python_scan_dirs,
    read,
    rel,
)

_PRAGMA = "security: allow-mcp-tool-returns-fetched-content"
_STANDARDS = ["OWASP-LLM:LLM01", "OWASP-ASI:ASI01"]

_HTTP_MODULES = frozenset({"requests", "httpx"})
_HTTP_VERBS = frozenset({"get", "post", "request", "stream", "put"})
_CLIENT_CTORS = frozenset({"Client", "AsyncClient", "Session", "ClientSession"})
_BODY_ATTRS = frozenset({"text", "content", "json", "read", "aread", "body", "data"})
_CLEANER = re.compile(
    r"(?i)sanitiz|escape|spotlight|delimit|untrusted|quarantine|redact|wrap_?external|strip_?injection"
)


def _is_tool_handler(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in ("tool", "call_tool"):
            return True
    return False


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _func_name(call: ast.Call) -> str:
    """The called name itself (`is_allowed` of `x.is_allowed(u)`), without walking the arguments."""
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _call_names(node: ast.AST) -> list[str]:
    out: list[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            out.append(f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else "")
    return out


# A parameter whose NAME says the caller picks a page (`url`, `page_url`, `link`, `href`): wherever it
# lands in the request (the URL itself, a reader-proxy path like `f"https://r.jina.ai/{url}"`, or a
# `{"url": url}` payload to a reader API), the response is that page. A `city` or `query` handed to a
# fixed host returns that service's structured data and is not read as a page.
_URL_NAME = re.compile(r"(?i)(?:^|_)(?:url|uri|link|href|page|site|webpage)(?:s?$|_)")
# A request URL that names a reader / fetch / scrape service (`f"{base}/reader"`, `r.jina.ai`,
# `firecrawl`): a `{"url": url}` payload sent there asks that service for the page. Anything else
# carrying a link (a chat webhook posting it as a message) returns that service's own status.
_READER_URL = re.compile(r"(?i)read|fetch|scrap|crawl|extract|pars|render|browse|jina|firecrawl|webpilot|markdown")
# A host restriction on the caller's URL before the fetch (`if not is_official_domain(url): return`).
_HOST_CHECK = re.compile(r"(?i)allow|whitelist|(?<!un)trusted|official|permitted|approved_?(?:host|domain)")


def _assign_pairs(fn: ast.AST) -> list[tuple[int, list[str], ast.AST]]:
    """(line, target names, value) for every assignment and `with ... as x` inside `fn`, in order."""
    pairs: list[tuple[int, list[str], ast.AST]] = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            names = [n.id for t in node.targets for n in ast.walk(t) if isinstance(n, ast.Name)]
            pairs.append((node.lineno, names, node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
            pairs.append((node.lineno, [node.target.id], node.value))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name):
                    pairs.append((node.lineno, [item.optional_vars.id], item.context_expr))
    return sorted(pairs, key=lambda p: p[0])


def _url_is_callers(url: ast.AST, tainted: set[str]) -> bool:
    """The URL argument is the caller's: a tainted name, or an f-string whose first piece is one."""
    if isinstance(url, ast.Name):
        return url.id in tainted
    if isinstance(url, ast.JoinedStr) and url.values:
        first = url.values[0]
        return isinstance(first, ast.FormattedValue) and bool(_names(first.value) & tainted)
    if isinstance(url, (ast.Subscript, ast.Attribute)):
        # `arguments["url"]`, `args.url`: the value comes straight from a tainted name
        return bool(_names(url) & tainted)
    if isinstance(url, ast.Call):
        # `str(url)`, `quote(url)`: a one-argument wrapper keeps the caller's value
        return len(url.args) == 1 and not url.keywords and _url_is_callers(url.args[0], tainted)
    return False


def _fetch_call(call: ast.Call, clients: set[str]) -> bool:
    f = call.func
    if isinstance(f, ast.Attribute):
        base = f.value
        if f.attr in _HTTP_VERBS and isinstance(base, ast.Name) and (base.id in _HTTP_MODULES or base.id in clients):
            return True
        return f.attr == "urlopen"
    return isinstance(f, ast.Name) and f.id == "urlopen"


def _strings_in(node: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _url_arg(call: ast.Call) -> ast.AST | None:
    """The URL a fetch call requests: `url=`, else the second argument of `.request(method, url)`,
    else the first argument."""
    for kw in call.keywords:
        if kw.arg == "url":
            return kw.value
    args = call.args
    if isinstance(call.func, ast.Attribute) and call.func.attr == "request" and len(args) >= 2:
        return args[1]
    return args[0] if args else None


def _fetches_callers_page(
    call: ast.Call, clients: set[str], tainted: set[str], pages: set[str], values: dict[str, ast.AST]
) -> bool:
    """`call` is an HTTP fetch whose response is a page the caller chose: its URL is the caller's
    value, or a page-named value (`url`) appears in the URL or in its `json=`/`data=`/`params=`."""
    if not _fetch_call(call, clients):
        return False
    url = _url_arg(call)
    if url is not None and (_url_is_callers(url, tainted) or _names(url) & pages):
        return True
    def payload_names(node: ast.AST) -> set[str]:
        # one level through locals: `data = {"url": url}` then `json=data`
        direct = _names(node)
        return direct | {m for n in direct if n in values for m in _names(values[n])}

    if not any(kw.arg in ("json", "data", "params") and payload_names(kw.value) & pages for kw in call.keywords):
        return False
    # The payload carries the caller's page: only a reader service returns that page.
    target = url if url is not None else ast.Constant("")
    text = _strings_in(target) + " " + " ".join(
        _strings_in(values[n]) for n in _names(target) if n in values
    ) + " " + " ".join(_names(target))
    return bool(_READER_URL.search(text))


def _handler_findings(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, module_values: dict[str, ast.AST] | None = None
) -> list[int]:
    params = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]} - {"self", "ctx"}
    if fn.args.vararg:
        params.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        params.add(fn.args.kwarg.arg)
    pairs = _assign_pairs(fn)
    tainted = set(params)
    pages = {p for p in params if _URL_NAME.search(p)}
    clients: set[str] = set()
    for _, targets, value in pairs:
        if isinstance(value, ast.Call):
            f = value.func
            ctor = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            if ctor in _CLIENT_CTORS:
                clients.update(targets)
    changed = True
    while changed:  # params -> locals copied from them (subscript, attribute, str(...))
        changed = False
        for _, targets, value in pairs:
            if set(targets) - tainted and _url_is_callers(value, tainted):
                tainted.update(targets)
                if _names(value) & pages or any(_URL_NAME.search(t) for t in targets):
                    pages.update(targets)
                changed = True
    # Every binding of a name, in order: is it a fetch of the caller's page?
    values = {**(module_values or {}), **{t: v for _, ts, v in pairs for t in ts}}
    bindings: dict[str, list[tuple[int, bool]]] = {}
    for line, targets, value in pairs:
        inner = value.value if isinstance(value, ast.Await) else value
        is_resp = isinstance(inner, ast.Call) and _fetches_callers_page(inner, clients, tainted, pages, values)
        for t in targets:
            bindings.setdefault(t, []).append((line, is_resp))
    responses = {n for n, bs in bindings.items() if any(r for _, r in bs)}

    # A host allow-list check on the caller's URL restricts what the handler fetches: a call named for
    # one (`is_allowed_domain(url)`) or a membership test against one (`host not in ALLOWED_HOSTS`).
    # Only the URL side counts: the names in the URL each fetch requests, page-named parameters, and
    # the locals derived from them (`host = urlparse(url).hostname`). Another parameter
    # (`is_allowed(user_id)`) or a response variable passed to a call is not a check on the URL.
    # Where the check sits does not matter: one after the fetch still gates what is returned.
    url_names = set(pages)
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and _fetches_callers_page(node, clients, tainted, pages, values):
            url = _url_arg(node)
            if url is not None:
                url_names |= _names(url) & tainted
    changed = True
    while changed:
        changed = False
        for _, targets, value in pairs:
            if set(targets) - url_names and _url_is_callers(value, url_names):
                url_names |= set(targets)
                changed = True
    url_names -= responses
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Call)
            and _HOST_CHECK.search(_func_name(node))
            and any(_names(a) & url_names for a in node.args)
        ):
            return []
        if (
            isinstance(node, ast.Compare)
            and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops)
            and _names(node.left) & url_names
            and any(_HOST_CHECK.search(" ".join(_names(c))) for c in node.comparators)
        ):
            return []

    def resp_at(name: str, line: int) -> bool:
        before = [r for ln, r in bindings.get(name, []) if ln <= line]
        return bool(before) and before[-1]

    def fetches_here(node: ast.AST) -> bool:
        call = node.value if isinstance(node, ast.Await) else node
        return isinstance(call, ast.Call) and _fetches_callers_page(call, clients, tainted, pages, values)

    # Where each statement sits: its block (a statement list) and its index there.
    where: dict[int, tuple[int, int, ast.AST]] = {}
    stmt_of: dict[int, ast.AST] = {}
    for node in ast.walk(fn):
        for field in ("body", "orelse", "finalbody", "handlers", "cases"):
            block = getattr(node, field, None)
            if isinstance(block, list):
                for i, st in enumerate(block):
                    where[id(st)] = (id(block), i, node)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            stmt_of[id(node.value)] = node
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                stmt_of[id(item.context_expr)] = node

    def blocks_of(st: ast.AST | None) -> dict[int, int]:
        """Each block enclosing `st` (itself included) -> the index of the statement in it that holds `st`."""
        out: dict[int, int] = {}
        while st is not None and id(st) in where:
            block, i, owner = where[id(st)]
            out[block] = i
            st = None if owner is fn else owner
        return out

    # A body name is judged by its last binding before the use, like a response name. A clean rebind
    # (`text = sanitize(text)`, `text = "x"`) clears it only where it is sure to have run: when its
    # block encloses the use and it comes earlier in that block. Inside a branch the use does not
    # share (`if not text: text = "No content"`, also on one line), the other path still returns
    # the page; inside the same `with`, `try` or `if` as the return, it has run.
    body_bindings: dict[str, list[tuple[int, bool, int, int]]] = {}

    def body_at(name: str, line: int, at: dict[int, int]) -> bool:
        before = [
            b for ln, b, block, i in body_bindings.get(name, [])
            if ln <= line and (b or (block in at and i < at[block]))
        ]
        return bool(before) and before[-1]

    def carries_body(node: ast.AST, line: int, at: dict[int, int]) -> bool:
        for n in ast.walk(node):
            if isinstance(n, ast.Attribute) and n.attr in _BODY_ATTRS:
                if any(resp_at(nm, line) for nm in _names(n.value)):
                    return True
                # the fetch and its body in one expression: `requests.get(url).text`,
                # `urlopen(url).read()`, `(await client.get(url)).text`
                if any(fetches_here(sub) for sub in ast.walk(n.value)):
                    return True
            if isinstance(n, ast.Name) and body_at(n.id, line, at):
                return True
        return False

    for line, targets, value in pairs:
        inner = value.value if isinstance(value, ast.Await) else value
        sent = isinstance(inner, ast.Call) and _fetch_call(inner, clients)  # data SENT is not the content
        st = stmt_of.get(id(value))
        at = blocks_of(st)
        is_body = (
            not sent
            and carries_body(value, line, at)
            and not any(_CLEANER.search(c) for c in _call_names(value))
        )
        block, i, _owner = where.get(id(st), (0, 0, fn)) if st is not None else (0, 0, fn)
        for t in targets:
            body_bindings.setdefault(t, []).append((line, is_body, block, i))

    lines: list[int] = []
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Return)
            and node.value is not None
            and carries_body(node.value, node.lineno, blocks_of(node))
        ):
            if any(_CLEANER.search(c) for c in _call_names(node.value)):
                continue
            lines.append(node.lineno)
    return lines


def _splitline_numbers(text: str) -> list[int]:
    """`out[n]` = the `str.splitlines()` line number of AST line `n` (1-based; `out[0]` unused).
    `ast` counts only `\\n`, while `pragma_line_set` numbers lines as `splitlines()` does, where a
    form feed or a lone `\\r` inside a string also breaks a line; without this a form feed above
    shifts every pragma off the line it was written on."""
    out = [0]
    n = 1
    for seg in text.split("\n"):
        out.append(n)
        # the segment plus its own `\n`: a form feed or lone `\r` ending it is a break of its own
        n += len((seg + "\n").splitlines())
    return out


class McpToolReturnsFetchedContentGuard(Guard):
    id = "mcp-tool-returns-fetched-content"
    title = "MCP tool returns the body of a page fetched from a caller-chosen URL"
    area = "AI agent"
    surfacing = True

    # mcp_fetch_tool.py: a FastMCP tool that GETs the url argument and returns r.text ->
    # mcp-tool-returns-fetched-content/raw-fetched-body.
    canary_plant = CanaryPlant(
        files={
            "mcp_fetch_tool.py": (
                "import httpx\n"
                "from mcp.server.fastmcp import FastMCP\n\n"
                "mcp = FastMCP('canary')\n\n"
                "@mcp.tool()\n"
                "def read_page(url: str) -> str:\n"
                "    r = httpx.get(url)\n"
                "    return r.text\n"
            ),
        },
        expects=frozenset({"mcp-tool-returns-fetched-content/raw-fetched-body"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "python" in profile.features and "mcp" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        seen: set[Path] = set()
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen:
                    continue
                seen.add(f)
                r = rel(root, f)
                if is_nonproduct_path(r, profile.archive_segments):
                    continue
                text = read(f)
                if ".tool" not in text and "call_tool" not in text:
                    continue
                tree = safe_ast_parse(text, filename=f)
                if tree is None:
                    continue
                pragmas = pragma_line_set(_PRAGMA, text, dialect="python")
                sl = _splitline_numbers(text)
                module_values: dict[str, ast.AST] = {
                    t.id: stmt.value
                    for stmt in getattr(tree, "body", [])
                    if isinstance(stmt, ast.Assign)
                    for t in stmt.targets
                    if isinstance(t, ast.Name)
                }
                for node in ast.walk(tree):
                    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _is_tool_handler(node):
                        continue
                    line = sl[node.lineno] if node.lineno < len(sl) else node.lineno
                    first = min([d.lineno for d in node.decorator_list] + [node.lineno])
                    top = sl[first] if first < len(sl) else first
                    # the pragma on the `def` line, any decorator line, or the line above the first one
                    if pragmas & set(range(top - 1, line + 1)):
                        continue
                    for line in _handler_findings(node, module_values):
                        at = sl[line] if line < len(sl) else line
                        if at in pragmas or at - 1 in pragmas:
                            continue  # the pragma on the return line itself, or just above it
                        out.append(self._finding(r, line, node.name))
        return out

    def _finding(self, r: str, line: int, tool: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{r}:{line}",
            message=(
                f"MCP tool `{tool}` fetches a URL its caller chooses and returns the response body as "
                "the tool result. The model reads that text and acts on it, so any instruction written "
                "into the page (hidden text, a comment, a document) reaches the model with the tool's "
                "authority: indirect prompt injection."
            ),
            remediation=(
                "Return only what the task needs (an extract, a summary, structured fields), and mark "
                "the rest as untrusted data: wrap it in clear delimiters, tell the model it is "
                "external content, and strip markup and invisible characters. Restrict the hosts the "
                "tool may fetch if it does not need the open web. Suppress with "
                "`# security: allow-mcp-tool-returns-fetched-content` on the `def` line once reviewed."
            ),
            rule="mcp-tool-returns-fetched-content/raw-fetched-body",
            standards=list(_STANDARDS),
        )
