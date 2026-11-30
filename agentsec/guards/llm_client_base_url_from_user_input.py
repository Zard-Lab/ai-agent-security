"""Guard: an LLM SDK client is pointed at a base URL taken from request input (§3a, SSRF).

`OpenAI(api_key=KEY, base_url=body["base_url"])` makes the server send the provider API key, as
`Authorization: Bearer`, to whatever host the caller names, and lets the caller reach internal
addresses through the server's network position (SSRF plus credential theft). A "custom OpenAI
endpoint" field on a node or settings form is the usual way this ships. Mined from the Flowise
`ChatOpenAICustom` advisory (GHSA-hx55-h48h-7rw9), whose fix added a deny-list check on the base
path before constructing the client.

Neither `ssrf-general` nor `js-ssrf` sees this: the sink is not `requests.get`/`fetch`, it is a
constructor keyword (`base_url`, `baseURL`, `api_base`, `azure_endpoint`, ...) on an LLM client.

Fires HIGH when, in ONE function, an LLM client constructor/call gets such a keyword and the value
derives from request input:

  * Python: the function is a route handler (decorated `@app.post`/`@router.get`/...) or takes a
    `request`/`req`/`body`/`payload` parameter, and the value is rooted at one of those parameters or
    at a name assigned from them (AST, one function at a time).
  * JS/TS: the value is `req.`/`request.`/`body.`/`nodeData.inputs` data or a name assigned from it
    earlier in the file.

Silent when a URL validator (`checkDenyList`, `validate_url`, `is_safe_url`, `is_allowed_url`) guards
the value that reaches the client (Python: called on it before the client on every path, or
`url = validate_url(x)` as the last binding of the name passed; JS/TS: in the call's window), an
`allowlist`/`ALLOWED_*` membership test on the hostname, when
the value comes from settings/config/env or is a literal, or with the pragma
`# security: allow-llm-client-base-url-from-user-input` (`//` in JS/TS).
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
    matching_close_paren,
    pragma_present,
    python_scan_dirs,
    read,
    rel,
    strip_js_comments,
)

_PRAGMA = "security: allow-llm-client-base-url-from-user-input"
_STANDARDS = ["OWASP:A10", "CWE-918"]
_RULE = "llm-client-base-url-from-user-input/user-controlled-base-url"

_CLIENTS = (
    "OpenAI", "AsyncOpenAI", "AzureOpenAI", "AsyncAzureOpenAI", "Anthropic", "AsyncAnthropic",
    "AnthropicBedrock", "ChatOpenAI", "AzureChatOpenAI", "OpenAIEmbeddings", "ChatAnthropic",
    "ChatOllama", "OllamaEmbeddings", "ChatLiteLLM", "ChatMistralAI", "ChatGroq", "ChatCohere",
    "completion", "acompletion", "embedding", "aembedding",
)
_PY_KEYWORDS = frozenset({
    "base_url", "api_base", "openai_api_base", "azure_endpoint", "openai_base_url", "anthropic_api_url",
    "anthropic_api_base",
})
_PY_REQUEST_PARAMS = frozenset({"request", "req", "body", "payload"})
_ROUTE_ATTRS = frozenset({"get", "post", "put", "patch", "delete", "route", "api_route", "websocket"})

# A URL validator called anywhere in the function.
_VALIDATOR = re.compile(
    r"(?:check|validate|verify|assert|ensure|is|sanitize)_?(?:deny_?list|allow_?list|url|uri|host|"
    r"endpoint|base_?url|public|safe)\w*|\bis_?safe_?url\b|\bssrf\w*|\ballow(?:ed)?_?(?:hosts?|urls?|list)\b",
    re.IGNORECASE,
)

# The `url = validate_url(x)` form names its validator exactly: `validate_url_format`, `not_validate_url`
# and `get_this_url` contain a validator-shaped substring but say nothing about the value they return.
_VALIDATOR_EXACT = re.compile(
    r"(?:check|validate|verify|assert|ensure|is|sanitize)_?(?:deny_?list|allow_?list|url|uri|host|endpoint|"
    r"base_?url|public|safe)(?:_?(?:url|uri|host|endpoint))?(?:_or_(?:raise|reject|fail|abort))?"
    r"|is_?safe_?url|ssrf_?\w*",
    re.IGNORECASE,
)
_TRY_NODES: tuple[type[ast.AST], ...] = tuple(
    t for t in (getattr(ast, "Try", None), getattr(ast, "TryStar", None)) if t is not None
)

_JS_SUFFIXES = (".js", ".jsx", ".ts", ".tsx")
_JS_CLIENT_NEW = re.compile(r"\bnew\s+(?:" + "|".join(_CLIENTS[:15]) + r")\s*\(")
_JS_KEY = re.compile(
    r"\b(?:baseURL|baseUrl|basePath|openAIApiBase|azureOpenAIBasePath|azureOpenAIEndpoint|endpoint|"
    r"anthropicApiUrl)\b\s*(?::\s*(?P<expr>[^,}\n]+)|(?P<short>[,}\n]))"
)
_JS_REQUEST = re.compile(r"\b(?:req|request|body|nodeData\.inputs|inputs|params|query)\b\s*[?.\[]")
_JS_ASSIGN = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*(?P<rhs>[^;\n]+)")
_JS_WINDOW_BEFORE = 80
_JS_WINDOW_AFTER = 25


_WORD = re.compile(r"[\w$]+")


def _has_word(name: str, text: str) -> bool:
    """`name` appears in `text` as a whole identifier (no per-name regex is compiled)."""
    return name in _WORD.findall(text)


def _callee_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _is_route(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for d in fn.decorator_list:
        target = d.func if isinstance(d, ast.Call) else d
        if isinstance(target, ast.Attribute) and target.attr in _ROUTE_ATTRS:
            return True
    return False


def _request_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    a = fn.args
    params = [*a.posonlyargs, *a.args, *a.kwonlyargs]
    out: set[str] = set()
    route = _is_route(fn)
    for p in params:
        if p.arg in ("self", "cls"):
            continue
        ann = ast.unparse(p.annotation) if p.annotation is not None else ""
        if "Depends" in ann or p.arg in ("db", "session", "user", "current_user"):
            continue
        if p.arg in _PY_REQUEST_PARAMS or "Request" in ann or route:
            out.add(p.arg)
    return out


def _consts(node: ast.AST) -> set[str]:
    return {n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def _assigned_names(n: ast.AST) -> set[str]:
    """Names a statement or expression (re)binds: assignment targets, loop and `with ... as` targets, walrus."""
    if isinstance(n, ast.Assign):
        tgts: list[ast.AST] = list(n.targets)
    elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.For, ast.AsyncFor)):
        tgts = [n.target]
    elif isinstance(n, (ast.With, ast.AsyncWith)):
        tgts = [i.optional_vars for i in n.items if i.optional_vars is not None]
    else:
        return set()
    return {x.id for t in tgts for x in ast.walk(t) if isinstance(x, ast.Name)}


def _block_of(parent: ast.AST, child: ast.AST) -> str:
    """The field of `parent` (`body`, `orelse`, `handlers`, ...) that holds `child`."""
    for field, val in ast.iter_fields(parent):
        if val is child or (isinstance(val, list) and any(v is child for v in val)):
            return field
    return ""


_EXIT_CALLS = frozenset({"abort", "exit", "_exit"})  # Flask `abort(400)`, `sys.exit(2)`, `os._exit(1)`


def _exits(block: list[ast.stmt]) -> bool:
    """The block leaves the function: its last statement is a `raise`, a `return`, or an `abort()`/`exit()`."""
    if not block:
        return False
    last = block[-1]
    if isinstance(last, (ast.Raise, ast.Return)):
        return True
    if not (isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)):
        return False
    func = last.value.func
    if isinstance(func, ast.Name):
        return func.id in _EXIT_CALLS
    # `sys.exit()`, `os._exit()`, `flask.abort()`; not any object's `.exit()` (`stack.exit()`, `tx.abort()`)
    return (
        isinstance(func, ast.Attribute) and func.attr in _EXIT_CALLS
        and isinstance(func.value, ast.Name) and func.value.id in ("sys", "os", "flask")
    )


def _value_vars(fn: ast.AST, value: ast.AST) -> set[str]:
    """The variables a value reads. A name used only as the root of a called function (`str(url)`,
    `urljoin(url, "/v1")`, `urllib` in `urllib.parse.urljoin(...)`) is not a variable unless the function
    itself binds it (a parameter or an assignment), as in `fmt = body["f"]; fmt(url)`, or it is a
    request-shaped name (Flask's global `request` in `request.args.get("p")` is request data)."""
    bound = {n for s in ast.walk(fn) for n in _assigned_names(s)}
    args = getattr(fn, "args", None)
    if isinstance(args, ast.arguments):
        bound |= {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]}
    callee_roots: set[str] = set()
    for c in ast.walk(value):
        if isinstance(c, ast.Call):
            f = c.func
            while isinstance(f, ast.Attribute):
                f = f.value
            if isinstance(f, ast.Name):
                callee_roots.add(f.id)
    return {n for n in _names(value) if n not in callee_roots or n in bound or n in _PY_REQUEST_PARAMS}


def _suppresses(w: ast.With | ast.AsyncWith) -> bool:
    """`with contextlib.suppress(...)`: an exception in the body is swallowed, so the body may stop early."""
    return any(isinstance(i.context_expr, ast.Call) and _callee_name(i.context_expr) == "suppress" for i in w.items)


def _runs_before(assign: ast.AST, sink: ast.AST, fn: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    """`assign` executes on every path that reaches `sink`: walking up from it, every block it leaves is
    a `with` body (not `suppress`) or a `try` body whose every handler re-raises or returns (or a
    `finally`), until a block that also holds the sink. An `if`, a loop, an `except` handler, or a
    handler that swallows the failure on the way makes it conditional."""
    def stmt_of(x: ast.AST) -> ast.AST:
        while not isinstance(x, ast.stmt) and x in parents:
            x = parents[x]
        return x

    assign, sink = stmt_of(assign), stmt_of(sink)
    sink_path: dict[ast.AST, ast.AST] = {}  # ancestor -> its child on the way down to the sink
    node = sink
    while node is not fn and node in parents:
        sink_path[parents[node]] = node
        node = parents[node]
    node = assign
    while node is not fn and node in parents:
        parent = parents[node]
        if parent in sink_path:
            return _block_of(parent, node) == _block_of(parent, sink_path[parent])
        field = _block_of(parent, node)
        unconditional = (
            isinstance(parent, (ast.With, ast.AsyncWith)) and field == "body" and not _suppresses(parent)
        ) or (
            isinstance(parent, _TRY_NODES)
            and (field == "finalbody" or (field == "body" and all(_exits(h.body) for h in getattr(parent, "handlers", []))))
        )
        if not unconditional:
            return False
        node = parent
    return True


def _validated_name_reaches(fn: ast.AST, value: ast.expr) -> bool:
    """`url = validate_url(x)` then `Client(base_url=url)`: the value reaching the sink is the validator's
    return value, alone or reshaped with literals and functions (`f"{url}/v1"`, `url.rstrip("/")`,
    `urljoin(url, "/v1")`): the value reads exactly one variable (`_value_vars`); the last binding of it
    before the sink is an assignment from an exactly-named validator (awaited or not); and that assignment
    runs on every path to the sink."""
    names = _value_vars(fn, value)
    if len(names) != 1:
        return False
    name = next(iter(names))
    parents = {c: p for p in ast.walk(fn) for c in ast.iter_child_nodes(p)}
    bindings = [
        n for n in ast.walk(fn)
        if isinstance(n, (ast.stmt, ast.NamedExpr)) and name in _assigned_names(n)
        and n.lineno < value.lineno
    ]
    if not bindings:
        return False
    last = max(bindings, key=lambda n: (n.lineno, n.col_offset))
    if not isinstance(last, (ast.Assign, ast.AnnAssign)) or last.value is None:
        return False
    call = last.value.value if isinstance(last.value, ast.Await) else last.value
    return (
        isinstance(call, ast.Call)
        and bool(_VALIDATOR_EXACT.fullmatch(_callee_name(call).lstrip("_")))
        and _runs_before(last, value, fn, parents)
    )


def _validator_covers(fn: ast.AST, value: ast.expr, roots: set[str]) -> bool:
    """A URL validator is called on the same value that reaches the client: the call's argument shares a
    derived variable (not just the request root), the same source text, or the same lookup key; or the
    value is a name holding a validator's return value (`_validated_name_reaches`)."""
    if _validated_name_reaches(fn, value):
        return True
    value_names = _names(value) - roots
    value_src = ast.unparse(value)
    value_consts = _consts(value)
    parents = {c: p for p in ast.walk(fn) for c in ast.iter_child_nodes(p)}
    inside_value = {id(x) for x in ast.walk(value)}
    for n in ast.walk(fn):
        if not (isinstance(n, ast.Call) and _VALIDATOR.search(_callee_name(n))):
            continue
        # The check must run before the client is built, on every path to it (or wrap the value itself):
        # a validator inside an `if`, a loop or after the sink protects nothing.
        if id(n) not in inside_value and not (n.lineno < value.lineno and _runs_before(n, value, fn, parents)):
            continue
        for arg in [*n.args, *(k.value for k in n.keywords)]:
            if (
                _names(arg) & value_names
                or ast.unparse(arg) == value_src
                or _consts(arg) & value_consts
            ):
                return True
    return False


def _function_has_host_check(fn: ast.AST) -> bool:
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops):
            src = ast.unparse(n)
            if re.search(r"hostname|netloc|host\b", src) and re.search(r"allow|trusted|whitelist", src, re.I):
                return True
    return False


class LlmClientBaseUrlFromUserInputGuard(Guard):
    id = "llm-client-base-url-from-user-input"
    title = "LLM SDK client base URL taken from request input (SSRF + API-key theft)"
    area = "Network requests"

    canary_plant = CanaryPlant(
        files={
            "llm_base_url_route.py": (
                "from openai import OpenAI\n"
                "\n"
                "\n"
                "@router.post('/chat')\n"
                "def chat(body: dict):\n"
                "    return OpenAI(api_key=KEY, base_url=body['base_url'])\n"
            ),
        },
        expects=frozenset({_RULE}),
    )

    def applies(self, profile: StackProfile) -> bool:
        feats = profile.features
        return "python" in feats or "javascript" in feats or "typescript" in feats

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        seen: set[Path] = set()
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen or is_nonproduct_path(rel(root, f), profile.archive_segments):
                    continue
                seen.add(f)
                out.extend(self._scan_py(root, f))
        for f in iter_files(root, _JS_SUFFIXES):
            if is_nonproduct_path(rel(root, f), profile.archive_segments):
                continue
            out.extend(self._scan_js(root, f))
        return out

    # -- Python ---------------------------------------------------------------------------------
    def _scan_py(self, root: Path, f: Path) -> list[Finding]:
        text = read(f)
        if not any(c in text for c in ("base_url", "api_base", "azure_endpoint", "api_url")):
            return []
        if pragma_present(_PRAGMA, text, dialect="python"):
            return []
        tree = safe_ast_parse(text, filename=f)
        if tree is None:
            return []
        out: list[Finding] = []
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            tainted = _request_params(fn)
            if not tainted:
                continue
            roots = set(tainted)
            for _ in range(3):  # propagate through `url = body["x"]`, `cfg = url.strip()`
                for n in ast.walk(fn):
                    if (
                        isinstance(n, (ast.Assign, ast.AnnAssign))
                        and n.value is not None
                        and _names(n.value) & tainted
                    ):
                        targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                        for t in targets:
                            tainted |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
            if _function_has_host_check(fn):
                continue
            for call in ast.walk(fn):
                if not isinstance(call, ast.Call) or _callee_name(call) not in _CLIENTS:
                    continue
                for kw in call.keywords:
                    if kw.arg in _PY_KEYWORDS and _names(kw.value) & tainted:
                        if _validator_covers(fn, kw.value, roots):
                            continue
                        out.append(self._finding(root, f, kw.value.lineno, kw.arg or "base_url"))
        return out

    # -- JS / TS --------------------------------------------------------------------------------
    def _scan_js(self, root: Path, f: Path) -> list[Finding]:
        text = read(f)
        if not _JS_CLIENT_NEW.search(text):
            return []
        if pragma_present(_PRAGMA, text, dialect="js"):
            return []
        code = strip_js_comments(text)
        lines = code.splitlines()
        names: set[str] = set()
        for _ in range(3):
            for m in _JS_ASSIGN.finditer(code):
                rhs = m.group("rhs")
                if _JS_REQUEST.search(rhs) or any(_has_word(n, rhs) for n in names):
                    names.add(m.group(1))
        out: list[Finding] = []
        for m in _JS_CLIENT_NEW.finditer(code):
            open_idx = m.end() - 1
            close_idx = matching_close_paren(code, open_idx)
            if close_idx is None:
                continue
            args = code[open_idx + 1 : close_idx]
            for km in _JS_KEY.finditer(args):
                expr = km.group("expr")
                key = km.group(0).split(":")[0].strip().rstrip(",}")
                if expr is None:
                    expr = key  # shorthand `{ baseURL }`
                if not (
                    _JS_REQUEST.search(expr)
                    or any(_has_word(n, expr) for n in names)
                ):
                    continue
                line_no = code.count("\n", 0, open_idx) + 1
                lo = max(0, line_no - 1 - _JS_WINDOW_BEFORE)
                window = "\n".join(lines[lo : line_no + _JS_WINDOW_AFTER])
                if _VALIDATOR.search(window):
                    break
                out.append(self._finding(root, f, line_no, key))
                break
        return out

    def _finding(self, root: Path, f: Path, line: int, key: str) -> Finding:
        return Finding(
            check_id=self.id,
            severity="high",
            title=self.title,
            location=f"{rel(root, f)}:{line}",
            message=(
                f"An LLM SDK client is constructed with `{key}` taken from request input. The server "
                "sends the provider API key (as a bearer token) to whatever host the caller names and "
                "can be pointed at internal addresses (SSRF)."
            ),
            remediation=(
                "Take the base URL from server-side settings, or validate a user-supplied one against "
                "an allow-list of hosts / a private-address deny-list before constructing the client "
                "(for example a `validate_url()` or `checkDenyList()` call in the same function). "
                "Suppress an audited case with `# security: allow-llm-client-base-url-from-user-input`."
            ),
            rule=_RULE,
            standards=list(_STANDARDS),
        )
