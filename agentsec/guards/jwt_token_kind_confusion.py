"""Guard: a token any signed-in user can mint passes a JWT verifier (OWASP:A07, CWE-290).

Cross-JWT confusion (RFC 8725 section 2.8): two kinds of token signed with a shared key and carrying
the same `aud`/`iss` cannot be told apart by the verifier, so one is accepted as the other. The shape
this guard surfaces came out of a production audit: a FastAPI route that a signed-in user can call
mints a token whose `aud` (and `iss`) are exactly what a `jwt.decode` elsewhere in the repo pins,
nothing in the token says what kind of token it is, and that verifier serves more than one consumer.
Every consumer then trusts a token the caller minted for themselves. ASVS 5.0 9.2.2 is the control: a service validates a
token's TYPE and PURPOSE before accepting its contents.

**Detection (one rule, `jwt-token-kind-confusion/user-mintable-token-accepted`):**

1. Pass 1, every `.py` file under the python scan dirs, product paths only: module-level string
   constants (`NAME = "..."`, `NAME: str = "..."`), resolved by bare name repo-wide (a name bound to
   two different values resolves to nothing); and every `jwt.decode` call (PyJWT or python-jose)
   that pins an `audience=` (a literal, a resolved constant, or a list/tuple of them), with its
   `issuer=` and `algorithms=`.
2. Pass 2: every `jwt.encode` call inside a route handler (a function decorated with
   `<receiver>.get/post/put/patch/delete/api_route(...)`) that requires an existing session: a
   parameter whose annotation or default carries the shared `AUTH_CALL_NAMED` signal
   (`Depends(<auth-ish>)`, `Security(...)`, an auth-ish `...Dep` alias). Its payload is a dict
   literal, passed inline or bound to a name earlier in the same function and then edited before
   the call (`name["k"] = v`, `del name["k"]`, `.update`, `.setdefault`, `.pop`, `.clear`, `|=`).
   A `**` spread, a computed key, a rebinding to anything else or an edit it cannot read makes
   the claims unknown, and an unknown payload claims nothing (a kind marker may hide there).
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
line of the `jwt.encode` call.
"""
from __future__ import annotations

import ast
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


def _jwt_call(node: ast.AST, method: str) -> ast.Call | None:
    """`node` as a `<...jwt>.<method>(...)` call (`jwt.decode`, `jose.jwt.encode`), else None."""
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return None
    if node.func.attr != method or not _dotted(node.func.value).lower().endswith("jwt"):
        return None
    return node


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


def _calls_by_owner(tree: ast.AST, method: str) -> list[tuple[ast.Call, _Func | None]]:
    """Every `<...jwt>.<method>(...)` call with its innermost enclosing function (None at module level)."""
    out: list[tuple[ast.Call, _Func | None]] = []
    stack: list[tuple[ast.AST, _Func | None]] = [(tree, None)]
    while stack:
        node, owner = stack.pop()
        call = _jwt_call(node, method)
        if call is not None:
            out.append((call, owner))
        inner = node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else owner
        stack.extend((child, inner) for child in ast.iter_child_nodes(node))
    return out


def _verifiers(tree: ast.AST, location_prefix: str, consts: dict[str, str | None]) -> list[_Verifier]:
    out: list[_Verifier] = []
    for call, owner in _calls_by_owner(tree, "decode"):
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
        more = _literal_items(node.value, consts) if isinstance(node.value, ast.Dict) else None
        if not isinstance(node.op, ast.BitOr) or more is None:
            return False
        items.update(more)
        return True
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and _is_name(node.func.value, name)):
        return True
    if node.func.attr == "update":
        for arg in node.args:
            more = _literal_items(arg, consts) if isinstance(arg, ast.Dict) else None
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

    The payload is a dict literal, inline or bound (`=` or an annotated `:`) to a name earlier in
    `func` and then edited between the binding and the call: `name["k"] = v`, `del name["k"]`,
    `name.update(...)`, `name.setdefault("k", v)`, `name.pop("k")`, `name.clear()`,
    `name |= {...}`. Statements are ordered by line and column, so an edit sharing the binding's or
    the call's line counts only on the right side of it. A spread, a computed key, a rebinding to
    anything but a literal (a walrus or tuple target included), or an edit this cannot read leaves
    the claims unknown: a kind marker may be among them."""
    payload = call.args[0] if call.args else _kwarg(call, "payload")
    if isinstance(payload, ast.Dict):
        return _literal_items(payload, consts)
    if not isinstance(payload, ast.Name):
        return None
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
    if bound is None or not isinstance(bound.value, ast.Dict):
        return None
    items = _literal_items(bound.value, consts)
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
    headers = _kwarg(call, "headers")
    if isinstance(headers, ast.Dict):
        typ = _dict_items(headers).get("typ")
        if typ is not None and (_resolve(typ, consts) or "").upper() != "JWT":
            return True
    return False


def _pragma_lines(text: str) -> frozenset[int]:
    """Lines whose COMMENT carries the pragma, numbered the way the AST numbers them.

    `pragma_line_set` numbers by `str.splitlines()`, which also breaks on a form feed or U+2028 that
    the parser reads as ordinary characters, so its numbers drift from `call.lineno` below any such
    character. The comment view is length-preserving, so splitting it on newline matches the tree."""
    view = comment_view(text, "python")
    return frozenset(i for i, line in enumerate(view.split("\n"), 1) if _PRAGMA in line)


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
        verifiers: list[_Verifier] = []
        for f, text, tree in product:
            if "decode" in text:
                verifiers.extend(_verifiers(tree, rel(root, f), consts))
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
        for f, text, tree in product:
            if "encode" in text:
                out.extend(self._scan(root, f, text, tree, consts, verifiers))
        return out

    def _scan(
        self,
        root: Path,
        path: Path,
        text: str,
        tree: ast.AST,
        consts: dict[str, str | None],
        verifiers: list[_Verifier],
    ) -> list[Finding]:
        out: list[Finding] = []
        pragma_lines: frozenset[int] | None = None
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            route = _route_path(func)
            if route is None or "refresh" in route.lower() or "refresh" in func.name.lower():
                continue
            if not _requires_session(func):
                continue
            for node in ast.walk(func):
                call = _jwt_call(node, "encode")
                if call is None:
                    continue
                items = _payload_items(call, func, consts)
                if items is None:
                    continue
                if _marks_kind(call, items, consts):
                    continue
                audiences = _resolve_all(items.get("aud"), consts)
                if not audiences:
                    continue
                issuer = _resolve(items.get("iss"), consts)
                algorithm = _resolve(_kwarg(call, "algorithm"), consts) or _DEFAULT_ALGORITHM
                matched = [
                    v for v in verifiers
                    if v.audiences & audiences
                    and (v.issuer is None or v.issuer == issuer)
                    and (v.algorithms is None or algorithm in v.algorithms)
                ]
                if not matched:
                    continue
                if pragma_lines is None:
                    pragma_lines = _pragma_lines(text)
                end = call.end_lineno or call.lineno
                if any(n in pragma_lines for n in range(call.lineno, end + 1)):
                    continue
                out.append(self._finding(root, path, func, call, sorted(audiences), issuer, matched))
        return out

    def _finding(
        self,
        root: Path,
        path: Path,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        call: ast.Call,
        audiences: list[str],
        issuer: str | None,
        matched: list[_Verifier],
    ) -> Finding:
        shown = ", ".join(f"`{v.location}`" for v in matched[:3])
        more = f" (and {len(matched) - 3} more)" if len(matched) > 3 else ""
        claims = f"`aud={'/'.join(audiences)}`" + (f", `iss={issuer}`" if issuer else "")
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{rel(root, path)}:{call.lineno}",
            message=(
                f"Route handler `{func.name}` requires a signed-in user and mints a JWT with "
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
