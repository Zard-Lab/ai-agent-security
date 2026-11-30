from __future__ import annotations

from agentsec.guards.sql_readonly_gate_string_match import SqlReadonlyGateStringMatchGuard
from tests.guards._common import *  # noqa: F401,F403

RULE = "sql-readonly-gate-string-match/string-gate-then-execute"


def _run(tmp_path: Path, src: str) -> list:
    (tmp_path / "tool.py").write_text(src, encoding="utf-8")
    return SqlReadonlyGateStringMatchGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}, python_dirs=["."]))


def test_startswith_select_then_execute_fires(tmp_path: Path) -> None:
    # Mined from GHSA-wp6h-6xxh-g8fp (NL2SQL tool read-only mode).
    findings = _run(
        tmp_path,
        "def run_query(conn, sql, allow_dml=False):\n"
        "    if not allow_dml and not sql.strip().upper().startswith('SELECT'):\n"
        "        raise ValueError('read-only mode')\n"
        "    return conn.execute(sql).fetchall()\n",
    )
    assert [f.rule for f in findings] == [RULE]
    assert findings[0].severity == "medium"


def test_regex_gate_and_keyword_denylist_fire(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "import re\n"
        "def a(conn, sql):\n"
        "    if not re.match(r'^\\s*select', sql, re.I):\n"
        "        return 'no'\n"
        "    cur = conn.cursor()\n"
        "    cur.execute(sql)\n"
        "def b(session, query):\n"
        "    if any(k in query.upper() for k in ['DROP', 'DELETE', 'INSERT']):\n"
        "        raise ValueError\n"
        "    return session.execute(text(query))\n",
    )
    assert [f.rule for f in findings] == [RULE, RULE]


def test_real_readonly_boundary_in_file_is_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "def q(conn, sql):\n"
        "    conn.execute('SET TRANSACTION READ ONLY')\n"
        "    if not sql.upper().startswith('SELECT'):\n"
        "        raise ValueError\n"
        "    return conn.execute(sql)\n",
    ) == []


def test_gate_without_executing_the_same_text_is_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "def q(conn, sql):\n"
        "    if not sql.upper().startswith('SELECT'):\n"
        "        raise ValueError\n"
        "    return conn.execute(build_safe(sql))\n",
    ) == []


def test_pragma_silences(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "# security: allow-sql-readonly-gate-string-match\n"
        "def q(conn, sql):\n"
        "    if not sql.upper().startswith('SELECT'):\n"
        "        raise ValueError\n"
        "    return conn.execute(sql)\n",
    ) == []


def test_comment_mentioning_read_only_is_not_a_boundary(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "# TODO: use a READ ONLY transaction instead\n"
        "def run_query(conn, sql):\n"
        "    if not sql.strip().upper().startswith('SELECT'):\n"
        "        raise ValueError('read-only mode')\n"
        "    return conn.execute(sql).fetchall()\n",
    )
    assert [f.rule for f in findings] == [RULE]


def test_nested_function_gate_is_reported_once(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "def outer(conn):\n"
        "    def inner(sql):\n"
        "        if not sql.strip().upper().startswith('SELECT'):\n"
        "            raise ValueError('no')\n"
        "        return conn.execute(sql).fetchall()\n"
        "    return inner\n",
    )
    assert len(findings) == 1
