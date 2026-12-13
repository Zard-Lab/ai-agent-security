"""Guard: a token any signed-in user can mint passes a JWT verifier (OWASP:A07, CWE-290).

Cross-JWT confusion (RFC 8725 section 2.8): two kinds of token signed with a shared key and carrying
the same `aud`/`iss` cannot be told apart by the verifier, so one is accepted as the other. The shape
this guard surfaces came out of a production audit: a FastAPI route that a signed-in user can call
mints a token whose `aud` (and `iss`) are exactly what a `jwt.decode` elsewhere in the repo pins,
nothing in the token says what kind of token it is, and that verifier serves more than one consumer.
Every consumer then trusts a token the caller minted for themselves. ASVS 5.0 9.2.2 is the control: a service validates a
token's TYPE and PURPOSE before accepting its contents.

**What it covers:** the minting call in the route handler or in a helper the route reaches within
four calls through uniquely named functions; a payload written as a dict literal or `dict(...)`,
with literal edits before the call; an audience that is a literal or a repo-wide string constant;
PyJWT or python-jose, imported under any name (`import jwt as _j`, `from jwt import encode`).

**Detection (one rule, `jwt-token-kind-confusion/user-mintable-token-accepted`):**

1. Pass 1, every `.py` file under the python scan dirs, product paths only: module-level string
   constants (`NAME = "..."`, `NAME: str = "..."`), resolved by bare name repo-wide (a name bound to
   two different values resolves to nothing); and every JWT `decode` call (PyJWT or python-jose,
   recognised by what the file imports, see `_jwt_call`) that pins an `audience=` (a literal, a
   resolved constant, or a list/tuple of them), with its `issuer=` and `algorithms=`.
2. Pass 2: every JWT `encode` call a route handler (a function decorated with
   `<receiver>.get/post/put/patch/delete/api_route(...)`) reaches when it requires an existing
   session: a parameter whose annotation or default carries the shared `AUTH_CALL_NAMED` signal
   (`Depends(<auth-ish>)`, `Security(...)`, an auth-ish `...Dep` alias). The call sits in the
   handler's body or in a helper it calls, followed by bare name at most four calls deep, only
   through names defined once in the product code and never into another route. A helper mint
   that a login or sign-up route also reaches (an `OAuth2PasswordRequestForm`, or the word in its
   name or path) is the token those hand out, re-issued, and is skipped, unless the signed-in
   route passes a value from the request (a body, path, query, header, cookie or form parameter)
   as an argument all the way into the function holding the mint: that mints a token for whoever
   the caller names, not the caller's own token. Its payload is a dict literal or `dict(...)`, passed inline or
   bound to a name earlier in the same function and then edited before the call
   (`name["k"] = v`, `del name["k"]`, `.update`, `.setdefault`, `.pop`, `.clear`, `|=`). A `**`
   spread, a computed key, a rebinding to anything else or an edit it cannot read makes the claims
   unknown, and an unknown payload claims nothing (a kind marker may hide there).
3. A verifier only counts when it is SHARED: walking up the callers of the function the decode sits
   in (at most four levels, by bare name, over product paths), some level has two or more distinct
   callers. Two routes reaching it through different chains always meet that at the level where
   the chains split. A decode inside its own route handler, or behind
   a helper with one caller, is that consumer's own verifier: a token minted for it is the RFC's
   "distinct `aud` per kind" done right, so it is not confused with anything.
4. It fires when the payload's `aud` is a value some verifier pins; the verifier's `issuer`, when it
   pins one, equals the payload's `iss`; the verifier's `algorithms`, when they resolve, include the
   minting `algorithm=` (PyJWT's default `HS256` when none is passed); and the token carries no kind
   marker (no `typ`/`type`/`token_type`/`token_use`/`purpose`/`kind` key in the payload, no `typ`
   other than `JWT` in `headers=`).

**Not flagged, on purpose:**

- A login route. A credential-form dependency (`OAuth2PasswordRequestForm`, `HTTPBasic...`) is what
  a login takes, and minting the session token there is the point.
- A refresh route (`refresh` in the handler name or the route path). Re-minting the same kind of
  token is its job.
- A verifier whose `issuer=` is pinned to something this guard cannot resolve (`self._issuer`): it
  may differ from the minted `iss`, so nothing is claimed.
- A minter that marks the token's kind. The guard does not check that the verifier then rejects the
  wrong kind, so a marker the verifier ignores is a known false negative.

It is a SURFACING finding: the guard cannot resolve which key a verifier trusts, so a minter whose
key the verifier would reject is reported anyway, and a self-minted token reaching a verifier that
serves the same purpose is benign. What it points at is the place to check.

**Suppress** one site with `# security: allow-jwt-token-kind-confusion`, written as a comment on any
line of the `jwt.encode` call (in the helper, when the mint is in one: that is where the finding
anchors).
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from agentsec.astutil import safe_ast_parse
from agentsec.detect import StackProfile
from agentsec.findings import Finding

from .base import (
    AUTH_CALL_NAMED,
    CanaryPlant,
    Guard,
    comment_view,
    is_nonproduct_path,
    iter_files,
    python_scan_dirs,
    read,
    rel,
)

_PRAGMA = "security: allow-jwt-token-kind-confusion"
_RULE = "jwt-token-kind-confusion/user-mintable-token-accepted"
_STANDARDS = ["OWASP:A07", "CWE-290"]

_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "api_route"})
# Payload keys that say what kind of token this is (RFC 8725 section 3.11 explicit typing, and the
# claim names the common stacks use for it: Cognito `token_use`, a `purpose` / `type` claim).
_KIND_KEYS = frozenset({"typ", "type", "token_type", "token_use", "purpose", "kind"})
# Dependencies a LOGIN route takes. `AUTH_CALL_NAMED` reads `Depends(OAuth2PasswordRequestForm)` as
# auth (the `OAuth` stem), which would make every explicit login form look like a signed-in route.
_LOGIN_FORMS = ("PasswordRequestForm", "HTTPBasic")
# The credential form that marks a route as one handing a user their token. `HTTPBasic` is not
# here: it authenticates every request, so an HTTPBasic route is an admin or API route as often as
# a login, and it says nothing about which token a helper mints.
_ISSUER_FORMS = ("PasswordRequestForm",)
# Name/path words of a route that hands a user their token, compared with `-` and `_` removed.
# `refresh` is not one: a token's own refresh route (`/api/widget-token/refresh`) re-mints that
# token, so it says nothing about whether the helper's token is the session token.
_ISSUER_WORDS = ("login", "signin", "signup", "register")
# The claim naming whose token it is: `sub`, else the first of the others a payload sets.
_SUBJECT_CLAIMS = ("sub", "user_id", "uid", "userId", "id")
# Annotation names of a parameter the framework injects rather than the caller sending it.
_FRAMEWORK_TYPES = frozenset({"Request", "Response", "WebSocket", "BackgroundTasks", "HTTPConnection"})
# Calls that make a parameter an injected dependency rather than a value the caller sends.
_DEPENDENCY_FUNCS = frozenset({"Depends", "Security"})
# Annotation names of a dependency alias (`SessionDep = Annotated[Session, Depends(get_db)]`).
_DEPENDENCY_ALIAS_SUFFIXES = ("Dep", "Deps", "Dependency")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_DEFAULT_ALGORITHM = "HS256"  # PyJWT's `jwt.encode` default

# An `issuer=` the verifier pins to an expression this guard cannot resolve.
_UNRESOLVED = object()
# How many caller levels `_shared` walks up from a verifier function looking for a second consumer.
_CALLER_DEPTH = 4


@dataclass(frozen=True)
class _Verifier:
    location: str
    audiences: frozenset[str]
    issuer: str | None  # None: the verifier pins no issuer
    algorithms: frozenset[str] | None  # None: not resolvable, so no constraint
    # The function the decode sits in, None at module level. A decode inside a route handler needs no
    # special case: nothing calls a route handler by name, so `_shared` finds no second consumer.
    owner: str | None


def _dotted(node: ast.expr) -> str:
    parts: list[str] = []
    cur: ast.expr = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


# The modules whose `encode`/`decode` this guard reads: PyJWT and python-jose.
_JWT_MODULES = frozenset({"jwt", "jwt.api_jwt", "jose.jwt"})
_JWT_METHODS = frozenset({"encode", "decode"})


@dataclass(frozen=True)
class _JwtNames:
    """What one file's imports bind to a JWT library: module aliases (`import jwt as _j`,
    `from jose import jwt as J`) and bare function names (`from jwt import encode as enc`)."""

    modules: frozenset[str]
    functions: dict[str, str]  # local name -> "encode" / "decode"


def _jwt_names(tree: ast.AST) -> _JwtNames:
    modules: set[str] = set()
    functions: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname for a in node.names if a.asname and a.name in _JWT_MODULES)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for a in node.names:
                local = a.asname or a.name
                if f"{node.module}.{a.name}" in _JWT_MODULES:
                    modules.add(local)
                elif node.module in _JWT_MODULES and a.name in _JWT_METHODS:
                    functions[local] = a.name
    return _JwtNames(frozenset(modules), functions)


_NO_JWT_NAMES = _JwtNames(frozenset(), {})


def _jwt_call(node: ast.AST, method: str, names: _JwtNames) -> ast.Call | None:
    """`node` as a JWT `<method>(...)` call, else None: `<...jwt>.<method>(...)` (`jwt.decode`,
    `jose.jwt.encode`), a call through a module alias the file imports, or a bare call of a name the
    file imports from the library. A name is read by its binding in this file, so `_j.encode` with
    `import base64 as _j`, or a bare `encode` from `codecs`, is not a JWT call."""
    if not isinstance(node, ast.Call):
        return None
    if isinstance(node.func, ast.Name):
        return node if names.functions.get(node.func.id) == method else None
    if not isinstance(node.func, ast.Attribute) or node.func.attr != method:
        return None
    receiver = _dotted(node.func.value)
    if receiver.lower().endswith("jwt") or receiver in names.modules:
        return node
    return None


def _kwarg(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _resolve(node: ast.expr | None, consts: dict[str, str | None]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    if isinstance(node, ast.Attribute):
        return consts.get(node.attr)
    return None


def _resolve_all(node: ast.expr | None, consts: dict[str, str | None]) -> frozenset[str]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        values = (_resolve(e, consts) for e in node.elts)
        return frozenset(v for v in values if v is not None)
    one = _resolve(node, consts)
    return frozenset({one}) if one is not None else frozenset()


def _module_constants(tree: ast.AST, consts: dict[str, str | None]) -> None:
    """Fold this module's top-level string constants into `consts`; a clash resolves to None."""
    if not isinstance(tree, ast.Module):
        return
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, value = stmt.target, stmt.value
        else:
            continue
        if not isinstance(target, ast.Name):
            continue
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            continue
        if target.id in consts and consts[target.id] != value.value:
            consts[target.id] = None
        else:
            consts.setdefault(target.id, value.value)


_Func = ast.FunctionDef | ast.AsyncFunctionDef


def _calls_by_owner(tree: ast.AST, method: str, names: _JwtNames) -> list[tuple[ast.Call, _Func | None]]:
    """Every JWT `<method>(...)` call with its innermost enclosing function (None at module level)."""
    out: list[tuple[ast.Call, _Func | None]] = []
    stack: list[tuple[ast.AST, _Func | None]] = [(tree, None)]
    while stack:
        node, owner = stack.pop()
        call = _jwt_call(node, method, names)
        if call is not None:
            out.append((call, owner))
        inner = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else owner
        stack.extend((child, inner) for child in ast.iter_child_nodes(node))
    return out


def _verifiers(
    tree: ast.AST, location_prefix: str, consts: dict[str, str | None], names: _JwtNames
) -> list[_Verifier]:
    out: list[_Verifier] = []
    for call, owner in _calls_by_owner(tree, "decode", names):
        audiences = _resolve_all(_kwarg(call, "audience"), consts)
        if not audiences:
            continue
        issuer_node = _kwarg(call, "issuer")
        issuer: object = None
        if issuer_node is not None:
            resolved = _resolve(issuer_node, consts)
            issuer = resolved if resolved is not None else _UNRESOLVED
        if issuer is _UNRESOLVED:
            continue
        algorithms_node = _kwarg(call, "algorithms")
        algorithms = _resolve_all(algorithms_node, consts) if algorithms_node is not None else None
        out.append(_Verifier(
            location=f"{location_prefix}:{call.lineno}",
            audiences=audiences,
            issuer=issuer if isinstance(issuer, str) else None,
            algorithms=algorithms or None,
            owner=None if owner is None else owner.name,
        ))
    return out


def _references(tree: ast.AST, location_prefix: str, refs: dict[str, set[str]], routes: set[str]) -> None:
    """Fold into `refs` which functions reference each name (a call, a `Depends(name)`, an import
    use): `refs[name]` holds `<file>:<line>:<function>` keys, and `routes` the keys that are route
    handlers. Read by bare name, so two functions sharing a name are one node to `_shared`."""
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        key = f"{location_prefix}:{func.lineno}:{func.name}"
        if _route_path(func) is not None:
            routes.add(key)
        for node in ast.walk(func):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                name = node.id
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                name = node.attr
            else:
                continue
            if name != func.name:
                refs.setdefault(name, set()).add(key)


def _shared(owner: str, refs: dict[str, set[str]], routes: set[str]) -> bool:
    """True when the verifier function `owner` has more than one consumer: walking up its callers
    (at most `_CALLER_DEPTH` levels), some level has two or more distinct callers. The walk stops at
    a route handler, so a single chain of callers ending in one route is one consumer. A verifier
    with one consumer is that consumer's own; the confusion needs a second one that trusts the same
    token."""
    frontier = {owner}
    seen = {owner}
    for _ in range(_CALLER_DEPTH):
        callers = {key for name in frontier for key in refs.get(name, ())}
        if len(callers) >= 2:
            return True
        frontier = {key.rsplit(":", 1)[1] for key in callers - routes} - seen
        if not frontier:
            return False
        seen |= frontier
    return False


def _route_path(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """The route path if `func` is a route handler, "" for a route with no literal path, else None."""
    for dec in func.decorator_list:
        if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
            continue
        if dec.func.attr not in _ROUTE_METHODS:
            continue
        first = dec.args[0] if dec.args else _kwarg(dec, "path")
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
        return ""
    return None


def _requires_session(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True when a parameter injects an existing session and none is a login credential form."""
    args = func.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    defaults: list[ast.expr | None] = [None] * (len(args.posonlyargs) + len(args.args) - len(args.defaults))
    defaults += [*args.defaults, *args.kw_defaults]
    authed = False
    for param, default in zip(params, defaults, strict=True):
        text = " ".join(ast.unparse(n) for n in (param.annotation, default) if n is not None)
        if any(form in text for form in _LOGIN_FORMS):
            return False
        if AUTH_CALL_NAMED.search(text):
            authed = True
    return authed


def _literal_items(d: ast.Dict, consts: dict[str, str | None]) -> dict[str, ast.expr] | None:
    """A dict literal's values by key; None when a key is a `**` spread or does not resolve."""
    out: dict[str, ast.expr] = {}
    for k, v in zip(d.keys, d.values, strict=True):
        key = _resolve(k, consts)
        if key is None:
            return None
        out[key] = v
    return out


def _is_name(node: ast.expr, name: str) -> bool:
    return isinstance(node, ast.Name) and node.id == name


def _claims_dict(node: ast.expr | None, consts: dict[str, str | None]) -> dict[str, ast.expr] | None:
    """A dict literal's values by key, or a `dict(...)` call's: named keywords, optionally after one
    dict literal (`dict({...}, k=v)`). None when the keys cannot be known: a `**` spread, a
    positional that is not a literal, more than one positional, or anything else."""
    if isinstance(node, ast.Dict):
        return _literal_items(node, consts)
    if not (isinstance(node, ast.Call) and _is_name(node.func, "dict")) or len(node.args) > 1:
        return None
    out: dict[str, ast.expr] = {}
    if node.args:
        first = node.args[0]
        items = _literal_items(first, consts) if isinstance(first, ast.Dict) else None
        if items is None:
            return None
        out.update(items)
    for kw in node.keywords:
        if kw.arg is None:
            return None
        out[kw.arg] = kw.value
    return out


def _touches(node: ast.expr, name: str) -> bool:
    """`node` is the name itself or a subscript of it."""
    return _is_name(node, name) or (isinstance(node, ast.Subscript) and _is_name(node.value, name))


def _apply_edit(node: ast.AST, name: str, items: dict[str, ast.expr], consts: dict[str, str | None]) -> bool:
    """Fold one statement's edit of the payload `name` into `items`; False when it cannot be read."""
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, (ast.Tuple, ast.List)) and any(_touches(e, name) for e in target.elts):
                return False
            if isinstance(target, ast.Subscript) and _is_name(target.value, name):
                key = _resolve(target.slice, consts)
                if key is None:
                    return False
                items[key] = node.value
        return True
    if isinstance(node, ast.NamedExpr):
        return not _is_name(node.target, name)
    if isinstance(node, ast.Delete):
        for target in node.targets:
            if _is_name(target, name):
                return False
            if isinstance(target, ast.Subscript) and _is_name(target.value, name):
                key = _resolve(target.slice, consts)
                if key is None:
                    return False
                items.pop(key, None)
        return True
    if isinstance(node, ast.AugAssign):
        if not _is_name(node.target, name):
            return True
        more = _claims_dict(node.value, consts)
        if not isinstance(node.op, ast.BitOr) or more is None:
            return False
        items.update(more)
        return True
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and _is_name(node.func.value, name)):
        return True
    if node.func.attr == "update":
        for arg in node.args:
            more = _claims_dict(arg, consts)
            if more is None:
                return False
            items.update(more)
        for kw in node.keywords:
            if kw.arg is None:
                return False
            items[kw.arg] = kw.value
    elif node.func.attr in ("setdefault", "pop"):
        key = _resolve(node.args[0], consts) if node.args else None
        if key is None:
            return False
        if node.func.attr == "pop":
            items.pop(key, None)
        else:
            items.setdefault(key, node.args[1] if len(node.args) > 1 else ast.Constant(value=None))
    elif node.func.attr == "clear":
        items.clear()
    elif node.func.attr == "popitem":
        return False
    return True


def _payload_items(
    call: ast.Call, func: ast.FunctionDef | ast.AsyncFunctionDef, consts: dict[str, str | None]
) -> dict[str, ast.expr] | None:
    """The claims the `jwt.encode` call signs, by key; None when they cannot be known.

    The payload is a dict literal or `dict(...)` (`_claims_dict`), inline or bound (`=` or an
    annotated `:`) to a name earlier in `func` and then edited between the binding and the call:
    `name["k"] = v`, `del name["k"]`, `name.update(...)`, `name.setdefault("k", v)`,
    `name.pop("k")`, `name.clear()`, `name |= {...}`. Statements are ordered by line and column, so an edit sharing the binding's or
    the call's line counts only on the right side of it. A spread, a computed key, a rebinding to
    anything but a literal (a walrus or tuple target included), or an edit this cannot read leaves
    the claims unknown: a kind marker may be among them."""
    payload = call.args[0] if call.args else _kwarg(call, "payload")
    if not isinstance(payload, ast.Name):
        return _claims_dict(payload, consts)
    at_call = (call.lineno, call.col_offset)
    bound: ast.Assign | ast.AnnAssign | None = None
    for node in ast.walk(func):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        else:
            continue
        if (
            (node.lineno, node.col_offset) < at_call
            and any(_is_name(t, payload.id) for t in targets)
            and (bound is None or (node.lineno, node.col_offset) > (bound.lineno, bound.col_offset))
        ):
            bound = node
    if bound is None:
        return None
    items = _claims_dict(bound.value, consts)
    if items is None:
        return None
    after_bound = (bound.end_lineno or bound.lineno, bound.end_col_offset or 0)
    edit_types = (ast.Assign, ast.AugAssign, ast.Call, ast.NamedExpr, ast.Delete)
    edits = sorted(
        (
            n for n in ast.walk(func)
            if isinstance(n, edit_types) and after_bound <= (n.lineno, n.col_offset) < at_call
        ),
        key=lambda n: (n.lineno, n.col_offset),
    )
    for node in edits:
        if not _apply_edit(node, payload.id, items, consts):
            return None
    return items


def _dict_items(d: ast.Dict) -> dict[str, ast.expr]:
    return {
        k.value: v
        for k, v in zip(d.keys, d.values, strict=True)
        if isinstance(k, ast.Constant) and isinstance(k.value, str)
    }


def _marks_kind(call: ast.Call, items: dict[str, ast.expr], consts: dict[str, str | None]) -> bool:
    if _KIND_KEYS & items.keys():
        return True
    typ = _header_typ(_kwarg(call, "headers"))
    return typ is not None and (_resolve(typ, consts) or "").upper() != "JWT"


def _header_typ(headers: ast.expr | None) -> ast.expr | None:
    """The `typ` a `headers=` literal sets: `{"typ": ...}`, or `dict(typ=...)` / `dict({"typ": ...})`
    where a keyword overrides the positional literal, as `dict` does."""
    if isinstance(headers, ast.Dict):
        return _dict_items(headers).get("typ")
    if not (isinstance(headers, ast.Call) and _is_name(headers.func, "dict")):
        return None
    typ = next((kw.value for kw in headers.keywords if kw.arg == "typ"), None)
    if typ is None and len(headers.args) == 1 and isinstance(headers.args[0], ast.Dict):
        typ = _dict_items(headers.args[0]).get("typ")
    return typ



def _match(
    call: ast.Call, func: _Func, consts: dict[str, str | None], verifiers: list[_Verifier]
) -> tuple[list[str], str | None, list[_Verifier]] | None:
    """The minted token's audiences and issuer, and the shared verifiers that accept it; None when
    its claims are unknown, it marks its kind, or no verifier accepts it."""
    items = _payload_items(call, func, consts)
    if items is None or _marks_kind(call, items, consts):
        return None
    audiences = _resolve_all(items.get("aud"), consts)
    if not audiences:
        return None
    issuer = _resolve(items.get("iss"), consts)
    algorithm = _resolve(_kwarg(call, "algorithm"), consts) or _DEFAULT_ALGORITHM
    matched = [
        v for v in verifiers
        if v.audiences & audiences
        and (v.issuer is None or v.issuer == issuer)
        and (v.algorithms is None or algorithm in v.algorithms)
    ]
    return (sorted(audiences), issuer, matched) if matched else None

def _pragma_lines(text: str) -> frozenset[int]:
    """Lines whose COMMENT carries the pragma, numbered the way the AST numbers them.

    `pragma_line_set` numbers by `str.splitlines()`, which also breaks on a form feed or U+2028 that
    the parser reads as ordinary characters, so its numbers drift from `call.lineno` below any such
    character. The comment view is length-preserving, so splitting it on newline matches the tree."""
    view = comment_view(text, "python")
    return frozenset(i for i, line in enumerate(view.split("\n"), 1) if _PRAGMA in line)



def _function_defs(tree: ast.AST) -> list[_Func]:
    """Every function defined in `tree`, nested ones included. A `def` is a statement, so only
    statement bodies are walked, not expressions: a fraction of `ast.walk`'s nodes."""
    out: list[_Func] = []
    stack: list[ast.AST] = list(getattr(tree, "body", []))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append(node)
        for field in ("body", "orelse", "finalbody", "handlers", "cases"):
            stack.extend(getattr(node, field, ()))
    return out

def _mints_for_a_session(func: _Func) -> bool:
    """`func` is a route handler that requires a signed-in user and is not a refresh route."""
    route = _route_path(func)
    if route is None or "refresh" in route.lower() or "refresh" in func.name.lower():
        return False
    return _requires_session(func)


def _hands_out_tokens(func: _Func) -> bool:
    """`func` is a route handler that hands a user their token: it takes an
    `OAuth2PasswordRequestForm`, or its name or path says login, sign-in, sign-up or register
    (`-`/`_` ignored). Only such a route makes a helper's token one a signed-in route merely
    re-issues. Any other route without a visible session (router-level auth this guard cannot see,
    a public page, an HTTPBasic admin route, a refresh route) says nothing about the token's kind."""
    route = _route_path(func)
    if route is None:
        return False
    if any(form in ast.unparse(func.args) for form in _ISSUER_FORMS):
        return True
    text = f"{func.name} {route}".lower().replace("-", "").replace("_", "")
    return any(word in text for word in _ISSUER_WORDS)


def _call_name(call: ast.Call) -> str:
    """The bare name a call is made by (`name(...)`, `obj.name(...)`), else ""."""
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _annotation_names(annotation: ast.expr | None) -> list[ast.AST]:
    """The nodes of a parameter annotation. A quoted one (`"Request"`) yields a name per identifier
    in it, enough for the type-name checks (a call inside the quotes is not read)."""
    if annotation is None:
        return []
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        return [ast.Name(id=word) for word in _IDENTIFIER.findall(annotation.value)]
    return list(ast.walk(annotation))


def _request_params(func: _Func) -> frozenset[str]:
    """The names of `func`'s parameters whose value the caller sends: a body, path, query, header,
    cookie or form value, including one constrained by a pydantic `Field(...)`. Not request data: a
    parameter with a dependency (`Depends(...)`, `Security(...)` or the shared auth signal, in its
    default or in an `Annotated[...]`), one whose annotation is a dependency alias (`SessionDep`,
    any name ending in `Dep`, `Deps` or `Dependency`) or a framework type (`Request`, `Response`,
    ...; a quoted annotation is read too), and `self`/`cls`. An alias that hides a dependency under
    another name (`CurrentUser`) still reads as request data."""
    args = func.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    defaults: list[ast.expr | None] = [None] * (len(args.posonlyargs) + len(args.args) - len(args.defaults))
    defaults += [*args.defaults, *args.kw_defaults]
    out: set[str] = set()
    for param, default in zip(params, defaults, strict=True):
        if param.arg in ("self", "cls"):
            continue
        nodes = [*_annotation_names(param.annotation), *(ast.walk(default) if default is not None else ())]
        if any(isinstance(n, ast.Call) and _call_name(n) in _DEPENDENCY_FUNCS for n in nodes):
            continue
        if any(isinstance(n, ast.Call) and AUTH_CALL_NAMED.search(ast.unparse(n)) for n in nodes):
            continue
        typed = {n.id if isinstance(n, ast.Name) else n.attr for n in nodes if isinstance(n, (ast.Name, ast.Attribute))}
        if typed & _FRAMEWORK_TYPES or any(t.endswith(_DEPENDENCY_ALIAS_SUFFIXES) for t in typed):
            continue
        out.add(param.arg)
    return frozenset(out)


def _bound_params(call: ast.Call, callee: _Func, values: frozenset[str]) -> frozenset[str]:
    """The parameters of `callee` that receive an argument of `call` reading a name in `values`.
    Positional arguments bind in order (past a leading `self`/`cls` when the call is `obj.name(...)`),
    keywords by name; a `*`/`**` argument carrying one binds every parameter."""
    a = callee.args
    positional = [p.arg for p in (*a.posonlyargs, *a.args)]
    if isinstance(call.func, ast.Attribute) and positional[:1] in (["self"], ["cls"]):
        positional = positional[1:]
    named = [*positional, *(p.arg for p in a.kwonlyargs)]
    every = frozenset([*named, *(v.arg for v in (a.vararg, a.kwarg) if v is not None)])

    def reads(expr: ast.expr) -> bool:
        return any(isinstance(n, ast.Name) and n.id in values for n in ast.walk(expr))

    out: set[str] = set()
    for i, arg in enumerate(call.args):
        if not reads(arg):
            continue
        if isinstance(arg, ast.Starred):
            return every
        if i < len(positional):
            out.add(positional[i])
        elif a.vararg is not None:
            out.add(a.vararg.arg)
    for kw in call.keywords:
        if not reads(kw.value):
            continue
        if kw.arg is None:
            return every
        if kw.arg in named:
            out.add(kw.arg)
        elif a.kwarg is not None:
            out.add(a.kwarg.arg)
    return frozenset(out)


def _request_fed(
    route: _Func, defs: dict[str, list[tuple[int, _Func]]]
) -> list[tuple[int, _Func, frozenset[str]]]:
    """The functions `route` passes one of its request values to as an argument, each with the
    parameters that receive it, followed through those parameters at most `_CALLER_DEPTH` calls deep,
    by the same unique-name rule as `_reached_helpers`. Only argument passing is traced: a request
    value bound to a local first is not, and a function that receives a request value without
    passing it on (`change_password(user, body.new_password)` then `issue_token(user)`) stops the
    trace. A function reached twice through different parameters is listed once per set."""
    out: list[tuple[int, _Func, frozenset[str]]] = []
    seen: set[tuple[int, frozenset[str]]] = set()
    frontier: list[tuple[_Func, frozenset[str]]] = [(route, _request_params(route))]
    for _ in range(_CALLER_DEPTH):
        reached: list[tuple[_Func, frozenset[str]]] = []
        for func, values in frontier:
            if not values:
                continue
            for stmt in func.body:
                for node in ast.walk(stmt):
                    if not isinstance(node, ast.Call):
                        continue
                    found = defs.get(_call_name(node), [])
                    if len(found) != 1 or _route_path(found[0][1]) is not None:
                        continue
                    j, callee = found[0]
                    got = _bound_params(node, callee, values)
                    if got and (id(callee), got) not in seen:
                        seen.add((id(callee), got))
                        out.append((j, callee, got))
                        reached.append((callee, got))
        frontier = reached
        if not frontier:
            break
    return out


def _subject_reads(
    call: ast.Call, func: _Func, consts: dict[str, str | None], params: frozenset[str]
) -> bool:
    """The subject the `jwt.encode` call signs reads one of `func`'s parameters in `params`: its
    `sub` claim, or when it has none the first of `_SUBJECT_CLAIMS` it sets. Read by name, with no
    data flow: a subject computed into a local from the parameter first is not seen. Unknown claims
    (`_payload_items` gives None) read as no."""
    items = _payload_items(call, func, consts)
    if items is None:
        return False
    subject = next((items[k] for k in _SUBJECT_CLAIMS if k in items), None)
    return subject is not None and any(isinstance(n, ast.Name) and n.id in params for n in ast.walk(subject))


def _callees(func: _Func, cache: dict[int, frozenset[str]]) -> frozenset[str]:
    """The bare names `func`'s body calls (`name(...)`, `obj.name(...)`). The decorators and the
    parameter defaults are not the body, so a route's `@router.post` or `Depends(...)` is not a call."""
    key = id(func)
    if key not in cache:
        names: set[str] = set()
        for stmt in func.body:
            for node in ast.walk(stmt):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        names.add(node.func.id)
                    elif isinstance(node.func, ast.Attribute):
                        names.add(node.func.attr)
        cache[key] = frozenset(names)
    return cache[key]


def _reached_helpers(
    route: _Func, defs: dict[str, list[tuple[int, _Func]]], cache: dict[int, frozenset[str]]
) -> list[tuple[int, _Func]]:
    """The functions `route` reaches by calling them, at most `_CALLER_DEPTH` calls deep, with the
    index of the file each sits in. Resolved by bare name like `_shared`, but only a name defined
    exactly once in the product code is followed: two definitions could be either, and guessing
    could only invent a finding. A route handler is never followed; it is its own minter."""
    out: list[tuple[int, _Func]] = []
    seen: set[str] = set()
    frontier = set(_callees(route, cache))
    for _ in range(_CALLER_DEPTH):
        reached: set[str] = set()
        for name in sorted(frontier - seen):
            seen.add(name)
            found = defs.get(name, [])
            if len(found) != 1 or _route_path(found[0][1]) is not None:
                continue
            out.append(found[0])
            reached |= _callees(found[0][1], cache)
        frontier = reached - seen
        if not frontier:
            break
    return out


@dataclass
class _Mint:
    """One JWT `encode` call a session-gated route reaches: in its own body (`routes` empty, `func`
    is the route) or in a helper (`func`), with the names of the routes that reach it."""

    file: int
    func: _Func
    call: ast.Call
    routes: list[str]

class JwtTokenKindConfusionGuard(Guard):
    id = "jwt-token-kind-confusion"
    title = "A token any signed-in user can mint is accepted by a JWT verifier (cross-JWT confusion)"
    area = "Login & access"
    surfacing = True

    # FIRE-strings: a session-gated `@router.post` route that mints an HS256 token with
    # aud "canary-widget" and iss "canary-host" and no kind claim, a verifier in another file pinning
    # that audience and issuer, and two routes calling that verifier (so it is shared). Must NOT
    # contain this guard's pragma.
    canary_plant = CanaryPlant(
        files={
            "widget_mint_route.py": (
                "from fastapi import APIRouter, Depends\n"
                "import jwt\n"
                "\n"
                "from widget_verifier import WIDGET_KEY\n"
                "\n"
                "router = APIRouter()\n"
                "\n"
                "\n"
                "def get_current_user() -> dict:\n"
                "    return {\"id\": \"u1\"}\n"
                "\n"
                "\n"
                "@router.post(\"/api/widget-token\")\n"
                "async def widget_token(user: dict = Depends(get_current_user)) -> dict:\n"
                "    payload = {\"sub\": user[\"id\"], \"aud\": \"canary-widget\", \"iss\": \"canary-host\"}\n"
                "    return {\"token\": jwt.encode(payload, WIDGET_KEY, algorithm=\"HS256\")}\n"
            ),
            "widget_verifier.py": (
                "import os\n"
                "\n"
                "import jwt\n"
                "\n"
                "WIDGET_KEY = os.environ.get(\"WIDGET_KEY\", \"\")\n"
                "\n"
                "\n"
                "def read_widget_identity(token: str) -> dict:\n"
                "    return jwt.decode(\n"
                "        token, WIDGET_KEY, algorithms=[\"HS256\"], audience=\"canary-widget\", issuer=\"canary-host\"\n"
                "    )\n"
            ),
            "widget_consumers.py": (
                "from fastapi import APIRouter\n"
                "\n"
                "from widget_verifier import read_widget_identity\n"
                "\n"
                "router = APIRouter()\n"
                "\n"
                "\n"
                "@router.post(\"/api/widget/exchange\")\n"
                "async def widget_exchange(body: dict) -> dict:\n"
                "    return read_widget_identity(body[\"token\"])\n"
                "\n"
                "\n"
                "@router.post(\"/sso/complete\")\n"
                "async def sso_complete(body: dict) -> dict:\n"
                "    return read_widget_identity(body[\"token\"])\n"
            ),
        },
        expects=frozenset({_RULE}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "python" in profile.features and "fastapi" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        files: list[tuple[Path, str, ast.AST]] = []
        seen: set[Path] = set()
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen:
                    continue
                seen.add(f)
                text = read(f)
                tree = safe_ast_parse(text, filename=f)
                if tree is not None:
                    files.append((f, text, tree))

        product = [
            (f, text, tree) for f, text, tree in files
            if not is_nonproduct_path(rel(root, f).replace("\\", "/"), profile.archive_segments)
        ]
        consts: dict[str, str | None] = {}
        for _, _, tree in product:
            _module_constants(tree, consts)
        # Every import of either library spells `jwt` (`import jwt`, `from jose import jwt`), so a
        # file without it binds no JWT name and its tree need not be walked.
        names = [_jwt_names(tree) if "jwt" in text else _NO_JWT_NAMES for _, text, tree in product]
        verifiers: list[_Verifier] = []
        for i, (f, text, tree) in enumerate(product):
            if "decode" in text:
                verifiers.extend(_verifiers(tree, rel(root, f), consts, names[i]))
        if not any(v.owner for v in verifiers):
            return []
        refs: dict[str, set[str]] = {}
        routes: set[str] = set()
        for f, _, tree in product:
            _references(tree, rel(root, f), refs, routes)
        verifiers = [v for v in verifiers if v.owner is not None and _shared(v.owner, refs, routes)]
        if not verifiers:
            return []

        out: list[Finding] = []
        pragmas: dict[int, frozenset[int]] = {}
        for mint in self._mints(product, names, consts):
            f, text, _ = product[mint.file]
            match = _match(mint.call, mint.func, consts, verifiers)
            if match is None:
                continue
            if mint.file not in pragmas:
                pragmas[mint.file] = _pragma_lines(text)
            end = mint.call.end_lineno or mint.call.lineno
            if any(n in pragmas[mint.file] for n in range(mint.call.lineno, end + 1)):
                continue
            out.append(self._finding(root, f, mint, *match))
        return out

    @staticmethod
    def _mints(
        product: list[tuple[Path, str, ast.AST]], names: list[_JwtNames], consts: dict[str, str | None]
    ) -> list[_Mint]:
        """Every JWT `encode` call a session-gated route reaches, once per call: those in the
        route's own body, then those in a helper it reaches (`_reached_helpers`).

        A helper mint that a route handing out tokens also reaches (a login, a sign-up:
        `_hands_out_tokens`) is dropped: it is the token those routes hand out, so a signed-in
        route that calls it re-issues the caller's own token of the same kind (a password change
        rotating the session), and there is no second kind to confuse it with. Any other route
        without a visible session does not count. Nor does the drop hold when a signed-in route
        passes a request value, as an argument, all the way into the function holding the mint
        (`_request_fed`) and into the parameter the token's subject reads (`_subject_reads`): that
        mints the token for a user the caller names (`make_token(body["user_id"])`), not a
        re-issue. A request value reaching any other parameter (`make_token(user, body["ttl"])`)
        leaves the drop in place."""
        defs: dict[str, list[tuple[int, _Func]]] = {}
        route_funcs: list[tuple[int, _Func]] = []
        for i, (_, _, tree) in enumerate(product):
            for node in _function_defs(tree):
                defs.setdefault(node.name, []).append((i, node))
                if _route_path(node) is not None:
                    route_funcs.append((i, node))
        route_funcs.sort(key=lambda r: (r[0], r[1].lineno, r[1].col_offset))
        cache: dict[int, frozenset[str]] = {}
        owned: dict[int, list[ast.Call]] = {}

        def helper_encodes(j: int, helper: _Func) -> list[ast.Call]:
            """The JWT `encode` calls whose innermost enclosing function is `helper`."""
            if id(helper) not in owned:
                owned[id(helper)] = [
                    call for call, owner in _calls_by_owner(helper, "encode", names[j]) if owner is helper
                ] if "encode" in product[j][1] else []
            return owned[id(helper)]

        mints: dict[tuple[int, int, int], _Mint] = {}
        issued: set[tuple[int, int, int]] = set()  # helper mints a token-issuing route reaches
        chosen: set[tuple[int, int, int]] = set()  # helper mints whose subject a signed-in route's request names
        for i, func in route_funcs:
            if not _mints_for_a_session(func):
                if _hands_out_tokens(func):
                    for j, helper in _reached_helpers(func, defs, cache):
                        issued.update((j, call.lineno, call.col_offset) for call in helper_encodes(j, helper))
                continue
            if "encode" in product[i][1]:
                for sub in ast.walk(func):
                    call = _jwt_call(sub, "encode", names[i])
                    if call is not None:
                        mints.setdefault((i, call.lineno, call.col_offset), _Mint(i, func, call, []))
            for j, helper in _reached_helpers(func, defs, cache):
                for call in helper_encodes(j, helper):
                    mint = mints.setdefault((j, call.lineno, call.col_offset), _Mint(j, helper, call, []))
                    if mint.func is helper:
                        mint.routes.append(func.name)
            for j, helper, fed in _request_fed(func, defs):
                chosen.update(
                    (j, call.lineno, call.col_offset)
                    for call in helper_encodes(j, helper)
                    if _subject_reads(call, helper, consts, fed)
                )
        return [m for key, m in mints.items() if not (m.routes and key in issued and key not in chosen)]

    def _finding(
        self,
        root: Path,
        path: Path,
        mint: _Mint,
        audiences: list[str],
        issuer: str | None,
        matched: list[_Verifier],
    ) -> Finding:
        shown = ", ".join(f"`{v.location}`" for v in matched[:3])
        more = f" (and {len(matched) - 3} more)" if len(matched) > 3 else ""
        claims = f"`aud={'/'.join(audiences)}`" + (f", `iss={issuer}`" if issuer else "")
        if mint.routes:
            others = len(mint.routes) - 1
            also = f" (and {others} other route handler{'s' if others > 1 else ''})" if others else ""
            who = (
                f"Route handler `{mint.routes[0]}`{also} requires a signed-in user and calls "
                f"`{mint.func.name}`, which mints"
            )
        else:
            who = f"Route handler `{mint.func.name}` requires a signed-in user and mints"
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{rel(root, path)}:{mint.call.lineno}",
            message=(
                f"{who} a JWT with "
                f"{claims} and no claim saying what kind of token it is. The `jwt.decode` verifier "
                f"at {shown}{more} pins exactly those claims, so it cannot tell this self-minted "
                "token from the tokens it exists to accept: a signed-in user can mint one and present it "
                "wherever that verifier is trusted (cross-JWT confusion, RFC 8725 section 2.8). "
                "Confirm which routes rely on that verifier and whether its key is the one this "
                "route signs with."
            ),
            remediation=(
                "Give each kind of token mutually exclusive validation rules (RFC 8725 sections "
                "3.11 and 3.12, ASVS 5.0 9.2.2): mint this one with its own `aud` (or `iss`, or "
                "key), or with an explicit kind claim (`typ`, `token_use`, `purpose`) that every "
                "verifier checks and rejects when it is the wrong kind. If this route is meant "
                "to mint tokens for that verifier, record why with "
                "`# security: allow-jwt-token-kind-confusion` on the `jwt.encode` line."
            ),
            rule=_RULE,
            standards=list(_STANDARDS),
        )
