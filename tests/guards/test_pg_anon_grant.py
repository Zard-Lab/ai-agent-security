from __future__ import annotations

import pytest

from agentsec.guards.pg_anon_grant import PgAnonGrantGuard
from tests._timing import (
    NormalizedCostBudget,
    assert_growth,
    assert_normalized_cost,
    calibration_seconds,
    register_normalized,
)
from tests.guards._common import *  # noqa: F401,F403


def test_pg_anon_grant_fires(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text(
        "GRANT SELECT ON TABLE users TO anon;\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"supabase"})
    findings = PgAnonGrantGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "pg-anon-grant/grant-to-anon-public"
    assert findings[0].severity == "high"
    assert findings[0].standards == ["OWASP:A01", "CIS:6.3"]

def test_pg_anon_grant_fires_multiple(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text(
        "GRANT SELECT ON TABLE users TO anon;\n"
        "GRANT ALL ON SCHEMA app TO public;\n"
        "grant insert on orders to anon;\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"postgres"})
    findings = PgAnonGrantGuard().run(tmp_path, profile)
    assert len(findings) == 3

def test_pg_anon_grant_silent_safe(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text(
        "GRANT SELECT ON TABLE logs TO service_role;\n"
        "GRANT USAGE ON SCHEMA public TO authenticated;\n"
        "REVOKE ALL ON TABLE secrets FROM anon;\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"supabase"})
    findings = PgAnonGrantGuard().run(tmp_path, profile)
    assert findings == []

def test_pg_anon_grant_pragma_silences(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text(
        "-- security: allow-pg-anon-grant\n"
        "GRANT SELECT ON TABLE users TO anon;\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"supabase"})
    findings = PgAnonGrantGuard().run(tmp_path, profile)
    assert findings == []

def test_pg_anon_grant_not_applies(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text(
        "GRANT SELECT ON TABLE users TO anon;\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"python", "fastapi"})
    assert PgAnonGrantGuard().applies(profile) is False

def test_pg_anon_grant_case_insensitive(tmp_path: Path) -> None:
    (tmp_path / "schema.sql").write_text(
        "grant insert on orders to anon;\n", encoding="utf-8"
    )
    profile = mkprofile(tmp_path, features={"postgres"})
    findings = PgAnonGrantGuard().run(tmp_path, profile)
    assert len(findings) == 1
    assert findings[0].rule == "pg-anon-grant/grant-to-anon-public"

def test_pg_anon_grant_schema_usage_is_low(tmp_path: Path) -> None:
    # GRANT USAGE ON SCHEMA = namespace access, not table data — needed for the anon RPC pattern.
    findings = _pgag_run(tmp_path, "GRANT USAGE ON SCHEMA workbook TO anon, authenticated, service_role;")
    assert len(findings) == 1 and findings[0].severity == "low"

def test_pg_anon_grant_schema_all_stays_high(tmp_path: Path) -> None:
    # GRANT ALL/CREATE ON SCHEMA is not USAGE — stays HIGH.
    findings = _pgag_run(tmp_path, "GRANT ALL ON SCHEMA app TO anon;")
    assert len(findings) == 1 and findings[0].severity == "high"

def test_pg_anon_grant_invoker_function_is_medium(tmp_path: Path) -> None:
    findings = _pgag_run(
        tmp_path,
        "GRANT EXECUTE ON FUNCTION match_docs(int) TO anon;\n"
        "CREATE FUNCTION match_docs(int) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;\n",
    )
    assert len(findings) == 1 and findings[0].severity == "medium"

def test_pg_anon_grant_definer_function_escalates_to_high(tmp_path: Path) -> None:
    # EXECUTE to anon on a SECURITY DEFINER function bypasses RLS — the exec_sql class.
    findings = _pgag_run(
        tmp_path,
        "GRANT EXECUTE ON FUNCTION public.exec_sql(text) TO anon;\n"
        "CREATE FUNCTION public.exec_sql(text) RETURNS void LANGUAGE plpgsql "
        "SECURITY DEFINER AS $$ BEGIN EXECUTE $1; END; $$;\n",
    )
    assert len(findings) == 1 and findings[0].severity == "high"
    assert "DEFINER" in findings[0].title and "exec_sql" in findings[0].message

def test_pg_anon_grant_table_grant_stays_high(tmp_path: Path) -> None:
    findings = _pgag_run(tmp_path, "GRANT SELECT ON TABLE users TO anon;")
    assert len(findings) == 1 and findings[0].severity == "high"


# Issue #419's property for this guard, as a growth class instead of a wall-clock ceiling (#1265).
# The test used to end on `assert elapsed < 5.0`. Measured on an idle Linux box (2026-12-09) the
# healthy scan of that input read 0.57-0.69s, so the ceiling had 8.6x headroom, under the 10x floor
# before any Windows factor (the allowlist still recorded 46.8x), and the Windows CI host failed it
# 14 times between 2026-11-03 and 2026-12-06 on healthy code. Worse, the ceiling did not catch the
# bug it named: with the SECURITY DEFINER search unbounded (`_definer_fn_names` searching to
# `len(sql)`, mutant M2) the old input read 4.85s, inside the 5.0s budget.
#
# Measured, healthy, sizes 2500/5000/10000/20000: ratios 1.97-2.04 per 2x step (linear), top
# reading 0.51-0.52s. Mutant M2: ratios 3.0/3.4/3.6, read as quadratic. Mutant M1 (the old
# `GRANT\s+.+\s+ON\s+.+\s+TO` regex) is cubic, 2.6s already at 400 repetitions, so it does not
# finish the smallest size and fails on the per-test timeout, as the old ceiling also did.
#
# The growth ratio is blind to a constant-factor slowdown, so that direction gets its own check
# (CLAUDE.md Rule 1): cost per repetition in calibration units, machine speed divided out.
# Healthy 0.169-0.175 over 5 runs; mutant M2 1.57-1.59.
_HOSTILE_COST = register_normalized(
    NormalizedCostBudget(
        name="pg-anon-grant/cost-per-hostile-repetition",
        units_per_item=0.6,
        measured=0.175,
        regression=1.57,
        why="constant-factor slowdown in the GRANT line or SECURITY DEFINER scan",
    )
)


@pytest.mark.slow
def test_pg_anon_grant_hostile_sql_is_linear(tmp_path: Path) -> None:
    # Regression (issue #419): `GRANT\s+.+\s+ON\s+.+\s+TO\s+…` backtracked on a hostile long
    # GRANT line (two unbounded greedy runs), and the SECURITY DEFINER scan searched to EOF from
    # every `CREATE FUNCTION`. Both are now ordered, bounded searches. Both hostile shapes grow
    # with n, so either one going superlinear bends the total.
    sizes = [2500, 5000, 10000, 20000]
    roots: dict[int, Path] = {}
    for n in sizes:
        root = tmp_path / f"n{n}"
        root.mkdir()
        (root / "a.sql").write_text("GRANT ALL ON t " * n + "\n", encoding="utf-8")  # no TO anon
        (root / "b.sql").write_text(
            "CREATE OR REPLACE FUNCTION f(x int) RETURNS void AS $$ SELECT 1 $$ LANGUAGE sql; "
            * (n * 3 // 20),
            encoding="utf-8",
        )
        roots[n] = root
    guard = PgAnonGrantGuard()
    findings: dict[int, int] = {}

    def scan(n: int) -> None:
        findings[n] = len(guard.run(roots[n], mkprofile(roots[n], features={"supabase"})))

    calibration = calibration_seconds()
    elapsed = assert_growth(scan, sizes, expected="linear")
    assert findings[sizes[-1]] == 0, "no GRANT here reaches anon, and no function is SECURITY DEFINER"
    assert_normalized_cost(
        elapsed[-1], sizes[-1], _HOSTILE_COST, calibration=calibration, rerun=lambda: scan(sizes[-1])
    )


def test_pg_anon_grant_pragma_quoted_in_a_literal_does_not_suppress(tmp_path: Path) -> None:
    # #424 E3: the documented `-- security: …` form inside a string literal (a COMMENT ON, a seed
    # row) is SQL content, not a comment - only a real `--` comment (the test above) opts out.
    (tmp_path / "schema.sql").write_text(
        "GRANT SELECT ON TABLE users TO anon;\n"
        "COMMENT ON TABLE users IS 'opt out with -- security: allow-pg-anon-grant';\n",
        encoding="utf-8",
    )
    profile = mkprofile(tmp_path, features={"supabase"})
    findings = PgAnonGrantGuard().run(tmp_path, profile)
    assert len(findings) == 1


# --- #442: comments are blanked line-for-line, not deleted --------------------------------------

def test_pg_anon_grant_line_below_block_comment_header_is_the_raw_line(tmp_path: Path) -> None:
    # Delete-mode stripping dropped the header's newlines, so this reported `g.sql:2` (#442).
    findings = _pgag_run(tmp_path, "/* license\n a\n b\n c\n*/\nGRANT SELECT ON TABLE users TO anon;\n")
    assert [f.location.endswith(":6") for f in findings] == [True]


@pytest.mark.parametrize(
    "sql",
    [
        "-- GRANT SELECT ON TABLE users TO anon;\n",
        "SELECT 1; -- GRANT SELECT ON TABLE users TO anon;\n",
        "/* GRANT SELECT ON TABLE users TO anon; */\n",
        "/*\nGRANT SELECT ON TABLE users TO anon;\n*/\n",
    ],
    ids=["whole-line", "trailing", "single-line-block", "multi-line-block"],
)
def test_pg_anon_grant_commented_out_grant_is_silent(tmp_path: Path, sql: str) -> None:
    assert _pgag_run(tmp_path, sql) == []


def test_pg_anon_grant_live_grant_with_trailing_comment_still_fires(tmp_path: Path) -> None:
    findings = _pgag_run(tmp_path, "/* a\n*/\nGRANT SELECT ON TABLE users TO anon; -- needed for the demo\n")
    assert [(f.severity, f.location.endswith(":3")) for f in findings] == [("high", True)]


def test_pg_anon_grant_form_feed_inside_a_comment_keeps_raw_line_numbering(tmp_path: Path) -> None:
    # Blank mode keeps only `\n` inside a comment, so `blanked.splitlines()` loses the form feed's
    # line break while `raw.splitlines()` keeps it. The guard numbers lines the raw way.
    findings = _pgag_run(tmp_path, "/* a\x0cb */\nGRANT SELECT ON TABLE users TO anon;\n")
    assert [f.location.endswith(":3") for f in findings] == [True]


# --- #442 phase 2: a `/*` inside a dollar-quoted body cannot hide the SQL after it -------------

def test_pg_anon_grant_grant_after_a_dollar_quoted_glob_still_fires(tmp_path: Path) -> None:
    # The glob's `/*` blanked the grant through to the trailing comment's `*/`.
    findings = _pgag_run(tmp_path, _dollar_glob_sandwich("GRANT SELECT ON TABLE users TO anon;"))
    assert [(f.severity, f.location.endswith(":2")) for f in findings] == [("high", True)]


def test_pg_anon_grant_definer_after_a_dollar_quoted_glob_still_escalates(tmp_path: Path) -> None:
    # The definer index reads delete-mode text, so hiding the function there dropped the grant on
    # it from HIGH to MEDIUM.
    findings = _pgag_run(
        tmp_path,
        "GRANT EXECUTE ON FUNCTION public.exec_sql(text) TO anon;\n"
        + _dollar_glob_sandwich(
            "CREATE FUNCTION public.exec_sql(text) RETURNS void LANGUAGE plpgsql "
            "SECURITY DEFINER AS $fn$ BEGIN EXECUTE $1; END; $fn$;"
        ),
    )
    assert [f.severity for f in findings] == ["high"]


def test_pg_anon_grant_grant_commented_out_inside_a_do_body_is_silent(tmp_path: Path) -> None:
    grant = "GRANT SELECT ON TABLE users TO anon;"
    assert _pgag_run(tmp_path, _dollar_glob_sandwich(_do_commented_out(grant))) == []
    # Control: the guard reads DO bodies, so the same grant left live in one fires.
    assert len(_pgag_run(tmp_path, f"DO $$ BEGIN\n{grant}\nEND $$;\n")) == 1
