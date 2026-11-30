"""Guard: an approve / reject / request-revision route trusts an approver identity the CLIENT sent.

A human-in-the-loop gate is only as good as the answer to "who approved this?". When the route
that records an approval takes the approver's identity from the request body
(`decided_by_user_id`, `approved_by`, `approver_id`, `approver_email`, `human_approver`) instead of
from the authenticated session, any caller who can reach the endpoint can approve an agent's
action while naming someone else (a manager, an admin) as the approver. The audit trail then
attributes a self-approved action to a human who never saw it. Mined from the ATR rule for a
client-supplied approver identity (the Paperclip `decidedByUserId` issue).

**What fires (MEDIUM, `client-supplied-approver-identity/approver-from-request-body`).** A Python
(FastAPI / Starlette / Flask) route whose path ends in `/approve`, `/reject` or
`/request-revision` (`_`/`-` spellings, trailing slash allowed) and whose handler READS an
identity field from the request body and uses it. Three body shapes are recognised:

  1. a pydantic / dataclass model parameter whose class (resolved by name across the scanned
     tree, including inherited fields) declares an identity field, and the handler reads
     `body.<field>`;
  2. a `dict`-typed body parameter read as `body["approved_by"]` / `body.get("approver_id")`;
  3. Flask/Starlette request access: `request.json["approved_by"]`,
     `request.get_json().get("approver_id")`, `request.form[...]`, `(await request.json())[...]`,
     or a local variable assigned from one of those.

**What stays silent.** The model has no identity field; the handler never reads it (an audit model
that is only echoed or ignored); every read sits inside a comparison (`if body.approved_by !=
current_user.id: raise`), which is the validation that makes a client-supplied claim safe; the
identity comes from `current_user` / the auth dependency; the class cannot be resolved.

**Known irreducible false positive.** A trusted bridge integration (a chat-bot or a workflow
engine acting on behalf of a human, authenticated by a service credential) legitimately names the
human in the body. The guard cannot tell that from an end-user client, which is why it is MEDIUM
and a review signal. Suppress a reviewed case with `# security: allow-client-supplied-approver-identity`.

Standards: OWASP-LLM:LLM06 (excessive agency, the gate is spoofable), OWASP:A01 (broken access
control / identity), OWASP-ASI:ASI03 (identity and privilege abuse), CWE-639.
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
    pragma_present,
    python_scan_dirs,
    read,
    rel,
)

_PRAGMA = "security: allow-client-supplied-approver-identity"
_STANDARDS = ["OWASP-LLM:LLM06", "OWASP:A01", "OWASP-ASI:ASI03", "CWE-639"]

# Normalised (lowercase, no `_`/`-`) so `decided_by_user_id` and `decidedByUserId` both match.
_IDENTITY_FIELDS = frozenset({
    "decidedbyuserid", "approvedby", "approverid", "approveremail", "humanapprover",
})
_ROUTE_METHODS = frozenset({"post", "put", "patch", "route", "api_route"})
_ROUTE_SUFFIX = re.compile(r"/(?:approve|reject|request[-_]revision)/?$", re.IGNORECASE)
_DICT_ANNOTATIONS = frozenset({"dict", "Dict", "Mapping", "MutableMapping"})
_REQUEST_BODY_ATTRS = frozenset({"json", "form", "values", "args", "data"})


def _norm(name: str) -> str:
    return name.replace("_", "").replace("-", "").lower()


def _is_identity(name: object) -> bool:
    return isinstance(name, str) and _norm(name) in _IDENTITY_FIELDS


def _route_path(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """The approve/reject/request-revision route path this handler is registered on, if any."""
    for dec in func.decorator_list:
        if (
            not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute)
            or dec.func.attr not in _ROUTE_METHODS
        ):
            continue
        candidates: list[ast.expr] = list(dec.args[:1])
        candidates += [kw.value for kw in dec.keywords if kw.arg in ("path", "rule")]
        for c in candidates:
            if isinstance(c, ast.Constant) and isinstance(c.value, str) and _ROUTE_SUFFIX.search(c.value):
                return c.value
    return None


def _class_fields(tree: ast.AST, out: dict[str, tuple[set[str], list[str]]]) -> None:
    """Collect `class X(Bases): field: T` -> ({normalised fields}, [base names]) into `out`."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        fields: set[str] = set()
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fields.add(_norm(stmt.target.id))
        bases = [b.id if isinstance(b, ast.Name) else b.attr for b in node.bases if isinstance(b, (ast.Name, ast.Attribute))]
        prev_fields, prev_bases = out.get(node.name, (set(), []))
        out[node.name] = (prev_fields | fields, prev_bases + bases)


def _model_has_identity(name: str, index: dict[str, tuple[set[str], list[str]]], depth: int = 0) -> set[str]:
    """Normalised identity fields the class (or a base resolved in the index) declares."""
    if depth > 6 or name not in index:
        return set()
    fields, bases = index[name]
    found = {f for f in fields if f in _IDENTITY_FIELDS}
    for b in bases:
        found |= _model_has_identity(b, index, depth + 1)
    return found


def _annotation_names(ann: ast.expr | None) -> list[str]:
    """Candidate class names in an annotation: `Decision`, `Annotated[Decision, Body()]`,
    `Optional[Decision]`, `"Decision"`, `models.Decision`."""
    if ann is None:
        return []
    if isinstance(ann, ast.Name):
        return [ann.id]
    if isinstance(ann, ast.Attribute):
        return [ann.attr]
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        return [ann.value.rsplit(".", 1)[-1].strip("'\" ")]
    if isinstance(ann, ast.Subscript):
        inner = ann.slice
        elts = inner.elts if isinstance(inner, ast.Tuple) else [inner]
        out: list[str] = []
        for e in elts[:2]:
            out += _annotation_names(e)
        return out
    if isinstance(ann, ast.BinOp):  # `Decision | None`
        return _annotation_names(ann.left) + _annotation_names(ann.right)
    return []


def _is_request_body_source(node: ast.expr, body_vars: set[str]) -> bool:
    """`request.json`, `request.get_json()`, `await request.json()`, `request.form`, or a local
    already known to hold one."""
    if isinstance(node, ast.Await):
        return _is_request_body_source(node.value, body_vars)
    if isinstance(node, ast.Name):
        return node.id in body_vars
    if isinstance(node, ast.Attribute):
        return (
            isinstance(node.value, ast.Name) and node.value.id == "request"
            and node.attr in _REQUEST_BODY_ATTRS
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        recv = node.func.value
        return (
            isinstance(recv, ast.Name) and recv.id == "request"
            and node.func.attr in ("get_json", "json", "get_data")
        )
    return False


def _handler_reads(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    model_params: dict[str, set[str]],
    dict_params: set[str],
) -> list[tuple[int, str]]:
    """(lineno, field) for each client-supplied identity read in `func` that is NOT confined to a
    comparison (the validation form `if body.approved_by != current_user.id`)."""
    body_vars: set[str] = set(dict_params)
    for stmt in ast.walk(func):
        if (
            isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and _is_request_body_source(stmt.value, body_vars)
        ):
            body_vars.add(stmt.targets[0].id)

    parents: dict[int, ast.AST] = {}
    for parent in ast.walk(func):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent

    def in_compare(n: ast.AST) -> bool:
        cur = parents.get(id(n))
        while cur is not None and cur is not func:
            if isinstance(cur, ast.Compare):
                return True
            cur = parents.get(id(cur))
        return False

    reads: list[tuple[int, str]] = []
    for node in ast.walk(func):
        field: str | None = None
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            if (
                isinstance(node.value, ast.Name) and node.value.id in model_params
                and _norm(node.attr) in model_params[node.value.id]
            ):
                field = node.attr
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            key = node.slice
            if isinstance(key, ast.Constant) and _is_identity(key.value) and _is_request_body_source(node.value, body_vars):
                field = str(key.value)
        elif (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get" and node.args
            and isinstance(node.args[0], ast.Constant) and _is_identity(node.args[0].value)
            and _is_request_body_source(node.func.value, body_vars)
        ):
            field = str(node.args[0].value)
        if field is not None and not in_compare(node):
            reads.append((getattr(node, "lineno", func.lineno), field))
    return reads


class ClientSuppliedApproverIdentityGuard(Guard):
    id = "client-supplied-approver-identity"
    title = "Approve/reject route records an approver identity taken from the request body"
    area = "AI agent"

    # approver_identity_canary/routes.py: POST /agent-actions/{id}/approve whose body model carries
    # `decided_by_user_id`, read straight into the response -> fires approver-from-request-body.
    canary_plant = CanaryPlant(
        files={
            "approver_identity_canary/routes.py": (
                "from fastapi import APIRouter\n"
                "from pydantic import BaseModel\n"
                "\n"
                "router = APIRouter()\n"
                "\n"
                "\n"
                "class Decision(BaseModel):\n"
                "    decided_by_user_id: str\n"
                "    note: str = \"\"\n"
                "\n"
                "\n"
                "@router.post(\"/agent-actions/{action_id}/approve\")\n"
                "async def approve_action(action_id: str, body: Decision):\n"
                "    return {\"id\": action_id, \"approved_by\": body.decided_by_user_id}\n"
            ),
        },
        expects=frozenset({"client-supplied-approver-identity/approver-from-request-body"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "python" in profile.languages

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        parsed: list[tuple[Path, str, ast.AST]] = []
        seen: set[Path] = set()
        index: dict[str, tuple[set[str], list[str]]] = {}
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen:
                    continue
                seen.add(f)
                r = rel(root, f)
                if is_nonproduct_path(r, profile.archive_segments):
                    continue
                text = read(f)
                if not text:
                    continue
                tree = safe_ast_parse(text, filename=f)
                if tree is None:
                    continue
                _class_fields(tree, index)
                if pragma_present(_PRAGMA, text, dialect="python"):
                    continue
                if "approve" in text or "reject" in text or "request-revision" in text or "request_revision" in text:
                    parsed.append((f, r, tree))

        out: list[Finding] = []
        for _f, r, tree in parsed:
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                path = _route_path(node)
                if path is None:
                    continue
                model_params: dict[str, set[str]] = {}
                dict_params: set[str] = set()
                for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                    names = _annotation_names(a.annotation)
                    if any(n in _DICT_ANNOTATIONS for n in names):
                        dict_params.add(a.arg)
                        continue
                    ident: set[str] = set()
                    for n in names:
                        ident |= _model_has_identity(n, index)
                    if ident:
                        model_params[a.arg] = ident
                reads = _handler_reads(node, model_params, dict_params)
                if not reads:
                    continue
                lineno, field = reads[0]
                out.append(Finding(
                    check_id=self.id,
                    severity="medium",
                    title=self.title,
                    location=f"{r}:{lineno}",
                    message=(
                        f"`{path}` takes the approver identity from the request body (`{field}`) "
                        "and uses it, instead of the authenticated user. Any caller who can reach "
                        "this route can approve or reject an agent action while naming a "
                        "different human as the approver, so the human-in-the-loop record is "
                        "spoofable and the audit trail misattributes the decision."
                    ),
                    remediation=(
                        "Drop the identity field from the request model and record the "
                        "authenticated principal (`current_user.id` from the auth dependency or "
                        "session). If a trusted integration must act on behalf of a human, "
                        "verify the claim against the caller's own identity or a signed "
                        "delegation, and compare it (`if body.approved_by != current_user.id: "
                        "raise`) rather than storing it. Reviewed? suppress with "
                        "`# security: allow-client-supplied-approver-identity`."
                    ),
                    rule="client-supplied-approver-identity/approver-from-request-body",
                    standards=list(_STANDARDS),
                ))
        return out
