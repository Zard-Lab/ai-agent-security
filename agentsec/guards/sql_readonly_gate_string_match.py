"""Guard: SQL "read-only" enforced by matching the statement text, then executed unchanged (§3a).

`if not sql.strip().upper().startswith("SELECT"): raise` followed by `conn.execute(sql)` treats a string
check as the read-only boundary. It is not one: a leading comment, `SELECT ... INTO`, a data-modifying
CTE (`WITH x AS MATERIALIZED (DELETE ... RETURNING *) SELECT ...`), `EXPLAIN ANALYZE <write>`, a stacked
statement or a function with side effects all pass a prefix or keyword test. The crewAI NL2SQL tool kept
patching exactly this parser (GHSA-wp6h-6xxh-g8fp). The durable boundary is the database: a read-only
role, `SET TRANSACTION READ ONLY` / `default_transaction_read_only`, SQLite `mode=ro` or
`PRAGMA query_only`.

Fires MEDIUM, per function, when a statement variable (a parameter or a name assigned from one) is:

  * gated by `.upper()/.lower()/.strip()`-normalised `.startswith("SELECT")`, by
    `re.match/search/fullmatch(r"^\\s*select", sql)`, or by a keyword deny-list
    (`DROP|DELETE|INSERT|UPDATE|ALTER|TRUNCATE|CREATE` found in the text, by regex or `in`), inside an
    `if`/`assert`; and
  * later passed UNCHANGED to `.execute(`, `.exec_driver_sql(`, `text(`, `.executescript(` or
    `.fetch/fetchall/fetchrow(` in the same function.

Silent when the file configures a real read-only boundary: `default_transaction_read_only`,
`READ ONLY`, `readonly=True`/`read_only=True`, `mode=ro`, `PRAGMA query_only`, `access_mode`. Suppress an
audited case with `# security: allow-sql-readonly-gate-string-match`.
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
    strip_python_line_comment,
)

_PRAGMA = "security: allow-sql-readonly-gate-string-match"
_STANDARDS = ["OWASP-LLM:LLM01", "CWE-89", "CWE-1284"]
_RULE = "sql-readonly-gate-string-match/string-gate-then-execute"

_SQL_NAMES = frozenset({"sql", "query", "statement", "stmt", "command", "sql_query", "sql_text", "raw_sql"})
_READONLY_BOUNDARY = re.compile(
    r"default_transaction_read_only|\bREAD\s+ONLY\b|\bread_?only\s*=\s*True|\bmode=ro\b|\bquery_only\b"
    r"|\baccess_mode\s*=\s*['\"]?read_?only|\bset_session\s*\(\s*readonly\s*=\s*True",
    re.IGNORECASE,
)
_WRITE_WORDS = re.compile(r"\b(?:drop|delete|insert|update|alter|truncate|create|grant|replace)\b", re.IGNORECASE)
_SELECT_RE = re.compile(r"\bselect\b", re.IGNORECASE)
_EXEC_METHODS = frozenset({"execute", "executescript", "exec_driver_sql", "executemany", "fetch", "fetchall", "fetchrow", "fetchval", "run_sql"})
_NORMALISERS = frozenset({"upper", "lower", "strip", "lstrip", "rstrip", "casefold"})


def _const_strings(node: ast.AST) -> list[str]:
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def _root(node: ast.AST) -> str | None:
    """The variable a normalising chain (`sql.strip().upper()`) is rooted at."""
    cur = node
    while True:
        if isinstance(cur, ast.Name):
            return cur.id
        if isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute) and cur.func.attr in _NORMALISERS:
            cur = cur.func.value
        elif isinstance(cur, ast.Subscript):
            cur = cur.value
        else:
            return None


def _gate_var(test: ast.AST, candidates: set[str]) -> str | None:
    """The statement variable a condition tests by SELECT-prefix match or a write-keyword deny-list."""
    for n in ast.walk(test):
        # sql.strip().upper().startswith("SELECT" / ("SELECT", "WITH"))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "startswith":
            var = _root(n.func.value)
            if var in candidates and any(_SELECT_RE.search(s) or s.strip().upper() in ("WITH", "SHOW") for s in _const_strings(n)):
                return var
        # re.match(r"^\s*select", sql) / re.search(r"\b(drop|delete)\b", sql)
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in ("match", "search", "fullmatch")
            and len(n.args) >= 2
        ):
            var = _root(n.args[1])
            pats = _const_strings(n.args[0])
            if var in candidates and any(
                (re.match(r"\^?\\s\*\(?select", p, re.IGNORECASE) is not None) or _WRITE_WORDS.search(p) for p in pats
            ):
                return var
        # "DROP" in sql.upper()
        if isinstance(n, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops):
            for comp in n.comparators:
                var = _root(comp)
                if var in candidates and any(_WRITE_WORDS.fullmatch(s.strip()) for s in _const_strings(n.left)):
                    return var
        # any(kw in sql.upper() for kw in ["DROP", "DELETE"])
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "any" and n.args:
            var = None
            for sub in ast.walk(n.args[0]):
                if isinstance(sub, ast.Compare):
                    for comp in sub.comparators:
                        var = var or _root(comp)
            words = [s for s in _const_strings(n.args[0]) if _WRITE_WORDS.fullmatch(s.strip())]
            if var in candidates and words:
                return var
    return None


class SqlReadonlyGateStringMatchGuard(Guard):
    id = "sql-readonly-gate-string-match"
    title = "SQL read-only enforced by string/regex matching, then executed unchanged"
    area = "Database"

    canary_plant = CanaryPlant(
        files={
            "nl2sql_readonly_gate.py": (
                "def run_query(conn, sql, allow_dml=False):\n"
                "    if not allow_dml and not sql.strip().upper().startswith('SELECT'):\n"
                "        raise ValueError('read-only mode')\n"
                "    return conn.execute(sql).fetchall()\n"
            ),
        },
        expects=frozenset({_RULE}),
    )

    def applies(self, profile: StackProfile) -> bool:
        return "python" in profile.features

    def run(self, root: Path, profile: StackProfile) -> list[Finding]:
        out: list[Finding] = []
        seen: set[Path] = set()
        for d in python_scan_dirs(root, profile):
            for f in iter_files(d, (".py",)):
                if f in seen or is_nonproduct_path(rel(root, f), profile.archive_segments):
                    continue
                seen.add(f)
                out.extend(self._scan(root, f))
        return out

    def _scan(self, root: Path, f: Path) -> list[Finding]:
        text = read(f)
        if "execute" not in text and "text(" not in text and "fetch" not in text:
            return []
        if pragma_present(_PRAGMA, text, dialect="python"):
            return []
        # A comment such as `# TODO: use a READ ONLY transaction` is not a boundary.
        code = "\n".join(strip_python_line_comment(ln) for ln in text.splitlines())
        if _READONLY_BOUNDARY.search(code):
            return []
        tree = safe_ast_parse(text, filename=f)
        if tree is None:
            return []
        out: list[Finding] = []
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            params = {a.arg for a in [*fn.args.args, *fn.args.kwonlyargs]}
            candidates = {p for p in params if p in _SQL_NAMES}
            if not candidates:
                continue
            # one-hop alias: `q = sql` / `q = sql.strip()`
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and _root(n.value) in candidates:
                    candidates |= {t.id for t in n.targets if isinstance(t, ast.Name)}
            gates: dict[str, int] = {}
            for n in ast.walk(fn):
                if isinstance(n, (ast.If, ast.Assert)):
                    test = n.test
                    var = _gate_var(test, candidates)
                    if var is not None:
                        gates.setdefault(var, n.lineno)
            if not gates:
                continue
            for call in ast.walk(fn):
                if not isinstance(call, ast.Call):
                    continue
                f_ = call.func
                name = f_.attr if isinstance(f_, ast.Attribute) else f_.id if isinstance(f_, ast.Name) else ""
                if name not in _EXEC_METHODS and name != "text":
                    continue
                if not call.args or not isinstance(call.args[0], ast.Name):
                    continue
                var = call.args[0].id
                if var in gates and call.lineno > gates[var]:
                    out.append(self._finding(root, f, gates[var]))
                    break
        # A nested def is walked as part of its parent too: report each gate line once.
        unique: dict[str, Finding] = {}
        for finding in out:
            unique.setdefault(finding.location, finding)
        return list(unique.values())

    def _finding(self, root: Path, f: Path, line: int) -> Finding:
        return Finding(
            check_id=self.id,
            severity="medium",
            title=self.title,
            location=f"{rel(root, f)}:{line}",
            message=(
                "This function treats a prefix or keyword test on the SQL text as its read-only gate and "
                "then executes the same text. A leading comment, a data-modifying CTE, `SELECT ... INTO`, "
                "`EXPLAIN ANALYZE` or a stacked statement passes such a check, so the gate does not stop "
                "writes."
            ),
            remediation=(
                "Enforce read-only in the database, not in string matching: connect with a role that only "
                "has SELECT, open the transaction `READ ONLY` (`SET TRANSACTION READ ONLY` / "
                "`default_transaction_read_only=on`), or use SQLite `mode=ro` / `PRAGMA query_only`. Keep "
                "any text check as defence in depth. Suppress an audited case with "
                "`# security: allow-sql-readonly-gate-string-match`."
            ),
            rule=_RULE,
            standards=list(_STANDARDS),
        )
