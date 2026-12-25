"""Guard: code that checks for a debugger, a VM or a sandbox and exits when it finds one.

    if sys.gettrace() or "vbox" in platform.node().lower():
        sys.exit(0)          # analysis detected: stay dormant
    run_payload()

Malicious packages check whether they are being analysed before they act: a debugger attached, a
virtual machine or a malware sandbox underneath, a hardware model that says "VMware". Finding one,
they quit, so a scanner that runs them sees nothing. Mined from sleepingfolktales/package-scanner's
anti-analysis checks, narrowed to the shape with near-zero legitimate use in application code: an
`if` whose TEST contains an analysis indicator and whose BODY ends the process. A debugger check
that only changes a timeout (`if sys.gettrace(): timeout = None`, common in test tooling), or
infrastructure code that branches on virtualisation without exiting, stays silent.

Indicators, read from the `if` test expression only (Python AST, `safe_ast_parse`):

  * a debugger check: `sys.gettrace()`, `IsDebuggerPresent()`, `CheckRemoteDebuggerPresent(...)`;
  * a string constant naming a VM, hypervisor or analysis sandbox (`vbox`, `virtualbox`, `vmware`,
    `qemu`, `xen`, `kvm`, `parallels`, `hyper-v`, `cuckoo`, `any.run`, `joebox`, `sbiedll`), as a
    whole word, case-insensitive, that the test COMPARES something against (`"vbox" in name`,
    `model == "VMware"`, `name.startswith("QEMU")`, `any(v in name for v in [...])`). Where the
    value came from (`platform.node()`, `wmic`, `/sys/class/dmi/id/product_name`) does not matter;
    a constant only passed to a lookup (`shutil.which("VBoxManage")`, a prerequisite check) does
    not count, and neither does a bare `sandbox` (payment providers' sandbox mode).

Exits, anywhere in the `if` body (not in nested functions): `sys.exit(...)`, `exit(...)`,
`quit(...)`, `os._exit(...)`, `raise SystemExit`, `os.kill(os.getpid(), ...)`.

Fires HIGH once per such `if`, at its line. Test and non-product paths are not scanned.

**Suppress:** `# security: allow-sandbox-evasion-exit` as a comment on the `if` line or the line
above it.
"""
from __future__ import annotations

import ast
import bisect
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

_PRAGMA = "security: allow-sandbox-evasion-exit"
_STANDARDS = ["OWASP:A08", "CWE-506"]

_DEBUGGER_CALLS = frozenset({"gettrace", "IsDebuggerPresent", "CheckRemoteDebuggerPresent"})
# A VM, hypervisor or named analysis sandbox, as a whole word, so `xenial` and `vmwareplatform`
# stay out. A bare `sandbox` is not here (a payment provider's sandbox mode is the common use), and
# neither are the fingerprint tools (`dmidecode`, `wmic`): a prerequisite check that exits when the
# tool is MISSING has the same tokens.
_ARTIFACT = re.compile(
    r"(?<![a-z0-9])(?:vbox\w*|virtualbox|vmware|qemu|xen|kvm|parallels|hyper-v|cuckoo|any\.run|"
    r"joebox|sbiedll)(?![a-z0-9])",
    re.IGNORECASE,
)
_STR_METHODS = frozenset({"startswith", "endswith", "find", "index", "count", "__contains__"})


def _call_name(node: ast.Call) -> str:
    f = node.func
    if isinstance(f, ast.Attribute):
        return f.attr
    if isinstance(f, ast.Name):
        return f.id
    return ""


def _strings(node: ast.AST) -> list[str]:
    """String (or bytes, as latin-1) constants that ARE `node`, or are elements of a list/tuple/set
    literal `node` is."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        v = node.value
        return [v.decode("latin-1") if isinstance(v, bytes) else v]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [s for e in node.elts for s in _strings(e)]
    return []


def _compared_strings(test: ast.expr) -> list[str]:
    """String constants the test COMPARES something against: a `Compare` operand
    (`"vbox" in name`, `model == "VMware"`), an argument of a string-search method
    (`name.startswith("QEMU")`), or an element of a literal a comprehension iterates over while
    comparing (`any(v in name for v in ["vmware", "vbox"])`). A constant passed to anything else
    (`shutil.which("VBoxManage")`, a prerequisite lookup) is not read."""
    found: list[str] = []
    for node in ast.walk(test):
        if isinstance(node, ast.Compare):
            for operand in (node.left, *node.comparators):
                found.extend(_strings(operand))
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _STR_METHODS
        ):
            for arg in node.args:
                found.extend(_strings(arg))
        elif isinstance(node, (ast.GeneratorExp, ast.ListComp, ast.SetComp)) and any(
            isinstance(n, ast.Compare) for n in ast.walk(node.elt)
        ):
            for gen in node.generators:
                found.extend(_strings(gen.iter))
    return found


def _indicator(test: ast.expr) -> str | None:
    """The first analysis indicator in an `if` test, as text for the message, or None."""
    for node in ast.walk(test):
        if isinstance(node, ast.Call) and _call_name(node) in _DEBUGGER_CALLS:
            return f"`{_call_name(node)}()`"
    for value in _compared_strings(test):
        m = _ARTIFACT.search(value)
        if m:
            return f"`{m.group(0)}`"
    return None


def _is_exit(node: ast.AST) -> bool:
    if isinstance(node, ast.Raise) and node.exc is not None:
        exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
        return isinstance(exc, ast.Name) and exc.id == "SystemExit"
    if not isinstance(node, ast.Call):
        return False
    f = node.func
    if isinstance(f, ast.Name) and f.id in ("exit", "quit"):
        return True
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        if (f.value.id, f.attr) in (("sys", "exit"), ("os", "_exit"), ("os", "abort")):
            return True
        if (f.value.id, f.attr) == ("os", "kill") and node.args:
            first = node.args[0]
            return isinstance(first, ast.Call) and _call_name(first) == "getpid"
    return False


def _body_exits(body: list[ast.stmt]) -> bool:
    """True if any statement in `body` ends the process, outside nested function/class bodies."""
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if _is_exit(node):
            return True
        stack.extend(ast.iter_child_nodes(node))
    return False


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


def _negated(test: ast.expr) -> bool:
    """`not X`, `X is None`, `X == False`, `a not in b`: the branch taken when the indicator is ABSENT."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return True
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        op, right = test.ops[0], test.comparators[0]
        if isinstance(op, ast.NotIn):
            return True
        falsy = isinstance(right, ast.Constant) and right.value in (None, False)
        return falsy and isinstance(op, (ast.Is, ast.Eq))
    return False


_Bindings = dict[str, tuple[list[int], list[ast.expr]]]


def _scope_assignments(tree: ast.AST) -> dict[ast.AST, _Bindings]:
    """Per scope (module, function, class body), each name's single-name assignments in its own
    body, nested blocks included but not nested scopes: `name -> (lines, values)`, in line order,
    so the last binding before a line is one `bisect` away (a scan per `if` was quadratic)."""
    scopes: dict[ast.AST, _Bindings] = {}
    todo: list[ast.AST] = [tree]
    while todo:
        scope = todo.pop()
        found: list[tuple[int, str, ast.expr]] = []
        stack: list[ast.AST] = list(ast.iter_child_nodes(scope))
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                todo.append(node)
                continue
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                found.append((node.lineno, node.targets[0].id, node.value))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                found.append((node.lineno, node.target.id, node.value))
            stack.extend(ast.iter_child_nodes(node))
        names: _Bindings = {}
        for ln, nm, v in sorted(found, key=lambda t: t[0]):
            lines, values = names.setdefault(nm, ([], []))
            lines.append(ln)
            values.append(v)
        scopes[scope] = names
    return scopes


def _scope_of(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    """Each `if` statement -> its enclosing scope node (module, function or class body), the same
    scopes `_scope_assignments` collects; each class body -> its own enclosing scope, since a name
    a class body has not bound yet is read from there."""
    owner: dict[ast.AST, ast.AST] = {}
    todo: list[tuple[ast.AST, ast.AST]] = [(tree, tree)]
    while todo:
        node, scope = todo.pop()
        for child in ast.iter_child_nodes(node):
            scoped = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            inner = child if isinstance(child, scoped) else scope
            if isinstance(child, (ast.If, ast.ClassDef)):
                owner[child] = scope
            todo.append((child, inner))
    return owner


def _bound_indicator(
    assigns: dict[ast.AST, _Bindings], owner: dict[ast.AST, ast.AST], scope: ast.AST, name: str, line: int
) -> str | None:
    """The indicator `name`'s last binding before `line` holds, read where Python reads it: the
    scope itself, then, from a class body with no earlier binding, the scope around the class."""
    while True:
        lines, values = assigns.get(scope, {}).get(name, ([], []))
        i = bisect.bisect_left(lines, line)
        if i:
            return _indicator(values[i - 1])
        if not isinstance(scope, ast.ClassDef) or scope not in owner:
            return None
        scope = owner[scope]


class SandboxEvasionExitGuard(Guard):
    id = "sandbox-evasion-exit"
    title = "Code exits when it detects a debugger, VM or analysis sandbox"
    area = "Code safety"

    # evasion_check.py: exits when a debugger is attached -> analysis-check-then-exit.
    canary_plant = CanaryPlant(
        files={
            "evasion_check.py": (
                "import sys\n\n"
                "def main():\n"
                "    if sys.gettrace() is not None:\n"
                "        sys.exit(0)\n"
                "    print('running')\n"
            ),
        },
        expects=frozenset({"sandbox-evasion-exit/analysis-check-then-exit"}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "python" in profile.features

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
                out.extend(self._scan(r, f))
        return out

    def _scan(self, r: str, f: Path) -> list[Finding]:
        text = read(f)
        # Cheap pre-filter: every rule needs one of the exits.
        if not any(k in text for k in ("exit", "Exit", "quit", "kill", "abort")):
            return []
        tree = safe_ast_parse(text, filename=f)
        if tree is None:
            return []
        pragmas = sorted(pragma_line_set(_PRAGMA, text, dialect="python"))
        sl = _splitline_numbers(text)
        assigns = _scope_assignments(tree)
        owner = _scope_of(tree)
        out: list[Finding] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.If):
                continue
            what = _indicator(node.test)
            if what is None:
                # one hop: `dbg = sys.gettrace()` then `if dbg:`, the last binding before the `if`
                for name in {n.id for n in ast.walk(node.test) if isinstance(n, ast.Name)}:
                    if what := _bound_indicator(assigns, owner, owner.get(node, tree), name, node.lineno):
                        break
            if what is None:
                continue
            # The exit sits in the branch taken when the environment IS present: the body of a
            # plain test, or the `else` of a negated one (`if not sys.gettrace(): run() else: exit()`).
            if not (_body_exits(node.body) or (_negated(node.test) and _body_exits(node.orelse))):
                continue
            # The pragma may sit on the `if` line or the line above. Each AST line can span several
            # `splitlines` lines (a form feed inside it, or ending it), so the whole range counts.
            n = node.lineno
            first = sl[n - 1] if 1 < n <= len(sl) else max(n - 1, 1)
            last = sl[n + 1] - 1 if n + 1 < len(sl) else (pragmas[-1] if pragmas else 0)
            j = bisect.bisect_left(pragmas, first)
            if j < len(pragmas) and pragmas[j] <= last:
                continue
            out.append(Finding(
                check_id=self.id,
                severity="high",
                title=self.title,
                location=f"{r}:{node.lineno}",
                message=(
                    f"This `if` tests for an analysis environment ({what}) and its body ends the "
                    "process. Code that quits when a debugger, a virtual machine or a malware sandbox "
                    "is present is hiding what it does from the tools that would inspect it, the "
                    "anti-analysis step of a malicious package."
                ),
                remediation=(
                    "Find out where this code came from (a dependency, a contributor, a copied "
                    "snippet) and what runs when the check passes. Application code has no reason to "
                    "refuse to run under a debugger or in a VM; remove the check, and treat the "
                    "package or commit as suspect until reviewed."
                ),
                rule="sandbox-evasion-exit/analysis-check-then-exit",
                standards=list(_STANDARDS),
            ))
        return out
