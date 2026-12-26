from __future__ import annotations

import pytest

from agentsec.guards.rls_multiple_permissive_policies import RlsMultiplePermissivePoliciesGuard
from tests._timing import (
    NormalizedCostBudget,
    assert_growth,
    assert_normalized_cost,
    calibration_seconds,
    register_normalized,
)
from tests.guards._common import *  # noqa: F401,F403


def test_rls_permissive_pragma_after_semicolon_still_opts_out(tmp_path: Path) -> None:
    # The pragma sits after the `;` (outside the parsed statement) — must still suppress.
    assert _rls_run(
        tmp_path, "CREATE POLICY p ON t TO authenticated USING (true);  -- security: allow-permissive-policy"
    ) == []

def test_rls_multiple_permissive_flags_two_permissive(tmp_path: Path) -> None:
    findings = _rlsmp_run(
        tmp_path,
        'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (x);\n'
        'CREATE POLICY "b" ON t FOR SELECT TO authenticated USING (y);\n',
    )
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].rule == "rls-multiple-permissive-policies/multiple-permissive"
    assert "authenticated" in findings[0].title and "SELECT" in findings[0].title

def test_rls_multiple_permissive_restrictive_not_counted(tmp_path: Path) -> None:
    assert _rlsmp_run(
        tmp_path,
        'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (x);\n'
        'CREATE POLICY "b" ON t AS RESTRICTIVE FOR SELECT TO authenticated USING (y);\n',
    ) == []

def test_rls_multiple_permissive_for_all_overlaps_command(tmp_path: Path) -> None:
    # FOR ALL + FOR SELECT for the same role → 2 permissive on SELECT.
    assert len(_rlsmp_run(
        tmp_path,
        'CREATE POLICY "a" ON t FOR ALL TO authenticated USING (x);\n'
        'CREATE POLICY "b" ON t FOR SELECT TO authenticated USING (y);\n',
    )) == 1

def test_rls_multiple_permissive_different_roles_and_tables_silent(tmp_path: Path) -> None:
    assert _rlsmp_run(
        tmp_path,
        'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (x);\n'
        'CREATE POLICY "b" ON t FOR SELECT TO anon USING (y);\n'
        'CREATE POLICY "c" ON u FOR SELECT TO authenticated USING (z);\n',
    ) == []

def test_rls_multiple_permissive_service_role_skipped(tmp_path: Path) -> None:
    assert _rlsmp_run(
        tmp_path,
        'CREATE POLICY "a" ON t FOR SELECT TO service_role USING (x);\n'
        'CREATE POLICY "b" ON t FOR SELECT TO service_role USING (y);\n',
    ) == []

def test_rls_multiple_permissive_same_name_recreate_not_double_counted(tmp_path: Path) -> None:
    assert _rlsmp_run(
        tmp_path,
        'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (x);\n'
        'DROP POLICY "a" ON t;\n'
        'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (z);\n',
    ) == []

def test_rls_multiple_permissive_pragma_and_single_silent(tmp_path: Path) -> None:
    assert _rlsmp_run(tmp_path, 'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (x);\n') == []
    assert _rlsmp_run(
        tmp_path,
        "-- security: allow-multiple-permissive\n"
        'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (x);\n'
        'CREATE POLICY "b" ON t FOR SELECT TO authenticated USING (y);\n',
    ) == []

def test_rls_multiple_permissive_policy_name_containing_on(tmp_path: Path) -> None:
    # #423 FP-bait: a policy NAME containing " on " must not be mistaken for the table.
    # Both policies are on `documents` (same role+command) -> exactly one finding on
    # `documents`, not two spurious groups keyed on words inside the names.
    findings = _rlsmp_run(
        tmp_path,
        'CREATE POLICY "Users can insert on their own data" ON documents '
        'FOR INSERT TO authenticated USING (x);\n'
        'CREATE POLICY "Users can select on my rows" ON documents '
        'FOR INSERT TO authenticated USING (y);\n',
    )
    assert len(findings) == 1
    assert "documents" in findings[0].title

def test_rls_multiple_permissive_distinct_tables_via_name_on_silent(tmp_path: Path) -> None:
    # #423 regression: two policies whose NAMES contain "on" but sit on DIFFERENT tables
    # must stay separate (1 each) and NOT collapse into one bogus group.
    assert _rlsmp_run(
        tmp_path,
        'CREATE POLICY "insert on data" ON documents FOR INSERT TO authenticated USING (x);\n'
        'CREATE POLICY "select on data" ON audit_log FOR INSERT TO authenticated USING (y);\n',
    ) == []

def test_rls_multiple_permissive_na_without_sql() -> None:
    assert RlsMultiplePermissivePoliciesGuard().applies(mkprofile(Path("/tmp"), features={"python"})) is False



def test_rlsmp_poisoned_policy_name_does_not_become_the_table(tmp_path: Path) -> None:
    # Regression (#445 review): requiring a trailing clause keyword (#423) stopped a policy NAME
    # containing a bare " on … " being read as the table, but a name that ALSO contains the
    # keyword still poisoned it. Both policies below are on `notes`; the name says `orders`.
    findings = _rlsmp_run(
        tmp_path,
        'create policy "allow on orders for select" on public.notes '
        "for select to authenticated using (true);\n"
        'create policy "deny on orders for select" on public.notes '
        "for select to authenticated using (true);\n",
    )
    assert len(findings) == 1
    assert "`notes`" in findings[0].message and "`orders`" not in findings[0].message


# Issue #419's property for this guard, as a growth class instead of a wall-clock ceiling (#1265
# Part C). The test used to end on `assert time.monotonic() - start < 5.0` over 30000 heads. The
# Windows CI host stalls a single test by 20-40x even when the Linux margin is healthy (the #1265
# RCA), so no absolute ceiling is safe there; a growth ratio is load-independent within a run.
#
# Measured on an idle Linux box (2026-12-13, load under 1.0), sizes 4000/8000/16000/32000: ratios
# 1.92-2.06 per 2x step over 11 runs, readings 23-210 ms, 1.2-2.8s for the test. The smallest size
# is 4000 so the first reading is not a few milliseconds of noise (Part B's handler-fallback
# lesson). With the old `create\s+policy\b.*?;` finditer back in place the readings were
# 1.05/4.2/16.8s (ratios 3.9-4.05, quadratic, 3 of 3 runs); the top size is skipped by the probe's
# 60s ceiling.
#
# The growth ratio is blind to a constant-factor slowdown, so that direction gets its own check
# (CLAUDE.md Rule 1). Healthy 0.034-0.041 units per head over 11 idle runs; with the whole scan run
# five times over, 0.191-0.195.
_HEADLESS_COST = register_normalized(
    NormalizedCostBudget(
        name="rls-multiple-permissive-policies/cost-per-headless-create-policy",
        units_per_item=0.14,
        measured=0.041,
        regression=0.193,
        why="constant-factor slowdown in the CREATE POLICY statement scan",
    )
)


@pytest.mark.slow
def test_rls_multiple_hostile_headless_sql_is_linear(tmp_path: Path) -> None:
    # Regression (issue #419): `create\s+policy\b.*?;` re-scanned to EOF from every head when no
    # `;` exists, O(n^2) on hostile SQL; `iter_statement_spans` bails after one linear pass. A real
    # policy pair sits ahead of the `;`-less tail, so the finding proves the file was parsed.
    sizes = [4000, 8000, 16000, 32000]
    roots: dict[int, Path] = {}
    for n in sizes:
        roots[n] = tmp_path / f"n{n}"
        (roots[n] / "sql").mkdir(parents=True)
        (roots[n] / "sql" / "hostile.sql").write_text(_PAIR + "create policy " * n, encoding="utf-8")
    guard = RlsMultiplePermissivePoliciesGuard()
    findings: dict[int, int] = {}

    def scan(n: int) -> None:
        findings[n] = len(guard.run(roots[n], _sqlprof(roots[n])))

    calibration = calibration_seconds()
    elapsed = assert_growth(scan, sizes, expected="linear")
    assert findings[sizes[-1]] == 1, "the leading policy pair must still be reported"
    assert_normalized_cost(
        elapsed[-1], sizes[-1], _HEADLESS_COST, calibration=calibration, rerun=lambda: scan(sizes[-1])
    )


# --- issue #500: comment blanking must not hide a live policy pair ------------------------------
# Same defect and same fix as the sibling `rls-permissive-policy` (the two carried byte-identical
# private strippers). Here the hidden finding is the PAIR: blanking one of the two policies drops
# the group below the 2-policy threshold, so the guard goes silent without ever losing a statement
# it reports on. Measured before the fix: each poison case returned 0 instead of 1.

_PAIR = (
    'CREATE POLICY "a" ON t FOR SELECT TO authenticated USING (x);\n'
    'CREATE POLICY "b" ON t FOR SELECT TO authenticated USING (y);\n'
)


def test_rlsmp_block_open_inside_string_literal_still_fires(tmp_path: Path) -> None:
    # Vector B: a `/*` inside an ordinary literal is data, not an opener.
    sql = f"insert into notes(body) values ('see /* the docs');\n{_PAIR}/* an ordinary comment */\n"
    assert len(_rlsmp_run(tmp_path, sql)) == 1


def test_rlsmp_line_comment_inside_block_comment_still_fires(tmp_path: Path) -> None:
    # Vector C: blanking `--` first would eat this block comment's `*/`, orphaning its opener so it
    # runs to the next `*/` and swallows one policy. Block comments must be blanked FIRST.
    sql = f"/* legacy note -- superseded, see ticket 12 */\n{_PAIR}/* an ordinary comment */\n"
    assert len(_rlsmp_run(tmp_path, sql)) == 1


def test_rlsmp_pg_escape_string_still_fires(tmp_path: Path) -> None:
    # Vector F: `E'it\'s'` closes at its FINAL quote — the backslash escapes regardless of
    # standard_conforming_strings, so the `/*` in its text is data.
    sql = f"comment on table t is E'it\\'s a note /* a fake opener';\n{_PAIR}/* ordinary */\n"
    assert len(_rlsmp_run(tmp_path, sql)) == 1


def test_rlsmp_commented_out_policies_stay_silent(tmp_path: Path) -> None:
    # FP-bait for the widening: genuinely commented-out policies are not DDL and must not count.
    assert _rlsmp_run(tmp_path, f"/*\n{_PAIR}*/\n") == []


def test_rlsmp_backslash_in_plain_string_still_fires(tmp_path: Path) -> None:
    # FP-bait for the `E'…'` narrowing: a backslash in an ordinary literal is not an escape, so
    # `'C:\'` must close at its own quote rather than eating the policies below (#441's FP).
    assert len(_rlsmp_run(tmp_path, f"update t set p = 'C:\\';\n{_PAIR}")) == 1


def test_rlsmp_pragma_survives_a_poisoned_file(tmp_path: Path) -> None:
    # Rule 4: the file-level opt-out is matched against the RAW text, so the blanking change can
    # neither void it nor resurrect a suppressed finding.
    sql = (
        "-- security: allow-multiple-permissive\n"
        f"insert into notes(body) values ('see /* the docs');\n{_PAIR}/* ordinary */\n"
    )
    assert _rlsmp_run(tmp_path, sql) == []


# --- issue #559: a `;` inside a quoted policy name must not end the statement -------------------
def test_rls_multiple_permissive_semicolon_in_policy_name_still_counts_the_pair(tmp_path: Path) -> None:
    # Measured on main: `iter_statement_spans` carved both statements down to `CREATE POLICY
    # "grant;`, table extraction failed, and two genuinely overlapping permissive policies on
    # `documents` produced 0 findings. The #445 name mask could not help — it runs AFTER the
    # carve and needs the closing quote the carve had already cut off.
    findings = _rlsmp_run(
        tmp_path,
        'CREATE POLICY "grant; select" ON documents FOR INSERT TO authenticated USING (x);\n'
        'CREATE POLICY "another; one" ON documents FOR INSERT TO authenticated USING (y);\n',
    )
    assert len(findings) == 1
    assert findings[0].rule == "rls-multiple-permissive-policies/multiple-permissive"
    assert "`documents`" in findings[0].title and "INSERT" in findings[0].title
