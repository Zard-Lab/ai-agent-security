---
type: Guard
title: "sql-readonly-gate-string-match"
description: "SQL read-only enforced by string or regex matching, then executed unchanged."
timestamp: "2026-11-21T00:00:00Z"
guard_id: "sql-readonly-gate-string-match"
checklist_section: ["3a"]
standards: ["OWASP-LLM:LLM01", "CWE-89", "CWE-1284"]
---

# SQL read-only enforced by string or regex matching, then executed unchanged

_Author — 2026-11-21_

---

## The threat

**CWE-89, OWASP-LLM:LLM01.** `if not sql.strip().upper().startswith("SELECT"): raise` followed by `conn.execute(sql)`
treats a text check as the read-only boundary. A leading comment, `SELECT ... INTO`, a data-modifying CTE
(`WITH x AS MATERIALIZED (DELETE ...) SELECT ...`), `EXPLAIN ANALYZE <write>` or a stacked statement passes a
prefix or keyword test. **Who reaches it:** whoever controls the SQL text (an LLM tool argument, an admin box).
Mined from GHSA-wp6h-6xxh-g8fp, where the fix kept patching the parser. The durable boundary is the database: a
read-only role, `SET TRANSACTION READ ONLY` / `default_transaction_read_only`, SQLite `mode=ro` or
`PRAGMA query_only`.

`llm-query-engine-execution` flags LLM-written SQL that is executed without a read-only marker. It does not
flag a text gate used as the only defence.

## Detection design

1. **`applies()`** — python.
2. **Per function (AST).** Statement variables are parameters named `sql`, `query`, `statement`, `stmt`,
   `command`, `sql_query`, `sql_text`, `raw_sql` (plus a one-hop alias).
3. **Gate** inside an `if` or `assert` condition: `.startswith("SELECT")` (through `.strip/.upper/.lower`),
   `re.match/search/fullmatch(r"^\s*select", sql)`, a write-keyword deny-list regex, `"DROP" in sql.upper()`, or
   `any(k in sql.upper() for k in [...write words...])`.
4. **Sink after the gate:** the same variable passed unchanged as the first argument of `.execute`,
   `.executemany`, `.executescript`, `.exec_driver_sql`, `.fetch*`, `run_sql` or `text(...)`.
5. **Silent** when the file configures a real boundary: `default_transaction_read_only`, `READ ONLY`,
   `readonly=True`/`read_only=True`, `mode=ro`, `query_only`, `access_mode=read_only`, `set_session(readonly=True)`,
   or with `# security: allow-sql-readonly-gate-string-match`.
6. **Severity / rule / standards** — MEDIUM, `sql-readonly-gate-string-match/string-gate-then-execute`,
   `["OWASP-LLM:LLM01", "CWE-89", "CWE-1284"]`.

## When NOT to flag

- A file that opens a read-only transaction or connection.
- A gate whose text is transformed (`build_safe(sql)`) before it is executed.

## Tests

| Test | What it checks |
|---|---|
| `test_startswith_select_then_execute_fires` | Planted: the NL2SQL read-only gate (**verified_by**). |
| `test_regex_gate_and_keyword_denylist_fire` | Bypass: regex gate and keyword deny-list with `text(...)`. |
| `test_real_readonly_boundary_in_file_is_silent` | FP-bait: `SET TRANSACTION READ ONLY` in the file. |
| `test_gate_without_executing_the_same_text_is_silent` | FP-bait: gated text is not what is executed. |
| `test_pragma_silences` | Pragma. |

## Known bypasses

- Parameters not named like SQL text, or a statement received in a dict or object field.
- The read-only marker anywhere in the file silences every function in it.
- Multi-statement helpers that call `execute` through a wrapper are not followed.

## What this guard does NOT prove

A silent guard does not prove the database is read-only, only that no string-gated statement is executed
unchanged in a file without a read-only marker.

# Citations

[1] agentsec checklist item `3a-llm-query-engine-execution` (§3a)
[2] OWASP-LLM:LLM01
