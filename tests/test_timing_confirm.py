"""The two-reader verdict and the confirm-on-failure in ``tests/_timing.py`` (#1265).

Both changes NARROW what fails, so per CLAUDE.md rule 1 most of this file is the other direction:
clean super-linear growth and a real per-item regression must still fail, on every run. The
readings are scripted (``measure`` and ``_timed`` are replaced) so the verdicts are deterministic;
the shapes marked "recorded" are copied from real failing Windows CI jobs, 2026-12-12 to 12-24.
"""
from __future__ import annotations

import ast
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

import pytest

import tests._timing as timing
from tests._timing import NormalizedCostBudget, assert_growth, assert_normalized_cost

_probe = timing._probe
_X2 = [1000, 2000, 4000, 8000]


def _power(sizes: Sequence[int], k: float, base: float = 1e-3) -> list[float]:
    return [base * (s / sizes[0]) ** k for s in sizes]


def _inflate(series: list[float], at: int, factor: float) -> list[float]:
    out = list(series)
    out[at] *= factor
    return out


class _Scripted:
    """Stands in for ``complexity_probe.measure``: hands back one scripted series per call."""

    def __init__(self, *series: list[float]) -> None:
        self._series: Iterator[list[float]] = iter(series)
        self.calls = 0

    def __call__(self, workload: Callable[[int], object], sizes: Sequence[int], **_: object) -> list[float]:
        self.calls += 1
        return next(self._series)


@pytest.fixture
def scripted(monkeypatch: pytest.MonkeyPatch) -> Callable[..., _Scripted]:
    def install(*series: list[float]) -> _Scripted:
        fake = _Scripted(*series)
        monkeypatch.setattr(_probe, "measure", fake)
        return fake

    return install


def _noop(_n: int) -> None:
    return None


# --------------------------------------------------------------------------- span_exponent


def test_span_exponent_reads_the_true_power() -> None:
    for k in (1.0, 2.0, 3.0):
        fit = _probe.span_exponent(_X2, _power(_X2, k))
        assert fit is not None and abs(fit - k) < 1e-9


def test_span_exponent_refuses_too_few_points_above_the_noise_floor() -> None:
    assert _probe.span_exponent(_X2, [1e-6, 1e-6, 2e-3, 4e-3]) is None
    assert _probe.span_exponent([5, 5, 5], [1e-3, 2e-3, 4e-3]) is None
    assert _probe.classify_exponent(None) == "indeterminate"


def test_classify_is_unchanged_by_the_refactor() -> None:
    # classify now delegates to classify_exponent; the bands must be exactly where they were.
    assert _probe.classify([2.82, 2.82, 2.82], 2) == "linear"  # 2**1.5 = 2.828
    assert _probe.classify([2.83, 2.83, 2.83], 2) == "quadratic"
    assert _probe.classify([5.65, 5.65, 5.65], 2) == "quadratic"  # 2**2.5 = 5.657
    assert _probe.classify([5.66, 5.66, 5.66], 2) == "cubic-or-worse"
    assert _probe.classify([4.0], 2) == "indeterminate"


# --------------------------------------------------------------------------- still fails


@pytest.mark.parametrize("step", [2, 4], ids=["x2", "x4"])
@pytest.mark.parametrize("k", [2.0, 3.0], ids=["quadratic", "cubic"])
def test_clean_super_linear_growth_still_fails_on_both_runs(
    scripted: Callable[..., _Scripted], step: int, k: float
) -> None:
    sizes = [1000, 2000, 4000, 8000]
    if step == 4:
        sizes = [1000, 4000, 16000, 64000]
    fake = scripted(_power(sizes, k), _power(sizes, k))
    with pytest.raises(AssertionError, match=r"not confirmed on 2 run\(s\)"):
        assert_growth(_noop, sizes, expected="linear")
    assert fake.calls == 2


@pytest.mark.parametrize("at", [1, 2, 3])
@pytest.mark.parametrize("factor", [2.0, 4.0, 16.0])
def test_a_quadratic_with_one_inflated_reading_above_the_smallest_still_fails(
    scripted: Callable[..., _Scripted], at: int, factor: float
) -> None:
    # Inflation can only push a reading UP (the noise is one-sided). Above the smallest size, that
    # never flattens a quadratic into the linear band under either reader.
    series = _inflate(_power(_X2, 2.0), at, factor)
    scripted(series, series)
    with pytest.raises(AssertionError):
        assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")


def test_a_quadratic_with_a_mildly_inflated_smallest_reading_still_fails(
    scripted: Callable[..., _Scripted],
) -> None:
    series = _inflate(_power(_X2, 2.0), 0, 2.0)
    scripted(series, series)
    with pytest.raises(AssertionError):
        assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")


def test_the_documented_residual_needs_the_inflated_smallest_reading_on_both_runs(
    scripted: Callable[..., _Scripted],
) -> None:
    # The known cost, pinned so it cannot grow unnoticed: a 4x-inflated smallest reading on a x2
    # quadratic (threshold 3.2x) reads linear under the whole-span fit (the per-step median still says quadratic),
    # and a fit-only pass waits for a second run. Twice in a row, it passes. The `assert_growth`
    # docstring states it; if this starts failing, the docstring is out of date.
    series = _inflate(_power(_X2, 2.0), 0, 4.0)
    assert _probe.classify(_probe.growth_ratios(series), 2) == "quadratic"
    assert _probe.classify_exponent(_probe.span_exponent(_X2, series)) == "linear"
    fake = scripted(series, series)
    assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")
    assert fake.calls == 2


@pytest.mark.parametrize("k", [1.7, 1.8, 1.9, 2.0])
def test_a_fit_only_pass_is_not_confirmed_by_a_clean_super_linear_second_run(
    scripted: Callable[..., _Scripted], k: float
) -> None:
    # #1313 round 1, H1 and M1: a 4x-inflated smallest reading flattens the fit for every exponent
    # here (the threshold is 3.2x at k=2 and shrinks below it). One run's fit is never the whole
    # decision; the clean second run is what the code reproduces, and it reads super-linear.
    inflated = _inflate(_power(_X2, k), 0, 4.0)
    assert _probe.classify(_probe.growth_ratios(inflated), 2) != "linear"
    assert _probe.classify_exponent(_probe.span_exponent(_X2, inflated)) == "linear"
    fake = scripted(inflated, _power(_X2, k))
    with pytest.raises(AssertionError, match=r"not confirmed on 2 run\(s\)"):
        assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")
    assert fake.calls == 2


def test_a_fit_only_second_run_does_not_rescue_a_failed_first_run(
    scripted: Callable[..., _Scripted],
) -> None:
    # Neither reader agreed on run 1; run 2 agreeing on the fit alone is still one fit-only run.
    inflated = _inflate(_power(_X2, 2.0), 0, 4.0)
    fake = scripted(_power(_X2, 2.0), inflated)
    with pytest.raises(AssertionError):
        assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")
    assert fake.calls == 2


def test_a_ceiling_truncated_run_fails_without_a_second_run(scripted: Callable[..., _Scripted]) -> None:
    # `measure` returns a SHORT series when the forecast refuses the next step. No stall makes a
    # forecast cross the ceiling, so re-running would only pay for the runaway twice.
    fake = scripted([1e-3, 8e-3])
    with pytest.raises(AssertionError, match=r"on 1 run\(s\)"):
        assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")
    assert fake.calls == 1


# --------------------------------------------------------------------------- now passes


@pytest.mark.parametrize(
    "series",
    [
        [0.003, 0.011, 0.034, 0.029],  # recorded: test_docker_socket_access, ratios 3.25 3.04 0.85
        [0.084, 0.242, 0.701, 1.343],  # recorded: test_mcp_twin_route_auth_asymmetry (linux)
        [0.085, 0.313, 0.474, 2.262],  # recorded: test_many_checkout_steps_scan_linearly
        [0.005, 0.017, 0.068, 0.02],  # recorded: test_docker_socket_access, a fast top reading
    ],
)
def test_recorded_ci_misreads_pass_when_the_second_run_agrees(
    scripted: Callable[..., _Scripted], series: list[float]
) -> None:
    # Recorded shapes, read linear by the fit only: provisional, so a second run that reads the
    # same way confirms it. (A fresh healthy run would read linear on the median and pass too.)
    assert _probe.classify(_probe.growth_ratios(series), 2) != "linear"  # what failed in CI
    assert _probe.classify_exponent(_probe.span_exponent(_X2, series)) == "linear"
    fake = scripted(series, series)
    assert assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear") == series
    assert fake.calls == 2


def test_one_jump_at_a_middle_size_passes_on_the_median(scripted: Callable[..., _Scripted]) -> None:
    # Recorded passing run (k8s flow mapping, winci): the fit reads 1.93, the median reads linear.
    # The reason the fit cannot replace the median.
    series = [0.000312, 0.000632, 0.00542, 0.0131]
    assert _probe.classify_exponent(_probe.span_exponent(_X2, series)) == "quadratic"
    scripted(series)
    assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")


def test_a_transient_misread_is_re_measured_and_passes(scripted: Callable[..., _Scripted]) -> None:
    stalled = [1e-3, 3e-3, 9e-3, 27e-3]  # a contention ramp: ratio 3 per x2 step under both readers
    healthy = _power(_X2, 1.0)
    fake = scripted(stalled, healthy)
    assert assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear") == healthy
    assert fake.calls == 2


def test_a_healthy_run_is_measured_once(scripted: Callable[..., _Scripted]) -> None:
    fake = scripted(_power(_X2, 1.0))
    assert_growth(_noop, [1000, 2000, 4000, 8000], expected="linear")
    assert fake.calls == 1


# --------------------------------------------------------------------------- normalized cost

_BUDGET = NormalizedCostBudget(
    name="test/cost", units_per_item=1.0, measured=0.25, regression=5.0, why="scripted"
)


def _scripted_timer(monkeypatch: pytest.MonkeyPatch, readings: list[float]) -> list[float]:
    left = list(readings)
    monkeypatch.setattr(timing, "_timed", lambda fn: (fn(), left.pop(0))[1])
    monkeypatch.setattr(timing, "calibration_seconds", lambda samples=5: 1.0)
    return left


def test_normalized_cost_over_the_ceiling_without_a_rerun_fails_as_before() -> None:
    with pytest.raises(AssertionError, match=r"test/cost: 2\.000 calibration-units"):
        assert_normalized_cost(20.0, 10, _BUDGET, calibration=1.0)


def test_normalized_cost_under_the_ceiling_never_reruns(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    assert assert_normalized_cost(5.0, 10, _BUDGET, calibration=1.0, rerun=lambda: calls.append(1)) == 0.5
    assert calls == []


def test_a_transient_cost_overrun_is_re_measured_and_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    left = _scripted_timer(monkeypatch, [7.0, 6.0])
    cost = assert_normalized_cost(20.0, 10, _BUDGET, calibration=1.0, rerun=lambda: calls.append(1))
    assert cost == pytest.approx(0.6) and calls == [1, 1] and left == []


def test_a_real_per_item_regression_still_fails_after_the_re_measure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _scripted_timer(monkeypatch, [21.0, 20.0])
    with pytest.raises(AssertionError, match=r"2\.000, then 2\.000 re-measured"):
        assert_normalized_cost(20.0, 10, _BUDGET, calibration=1.0, rerun=lambda: None)


def test_the_re_measure_takes_the_slower_fresh_calibration(monkeypatch: pytest.MonkeyPatch) -> None:
    units = iter([1.0, 2.0])
    monkeypatch.setattr(timing, "_timed", lambda fn: 15.0)
    monkeypatch.setattr(timing, "calibration_seconds", lambda samples=5: next(units))
    assert assert_normalized_cost(20.0, 10, _BUDGET, calibration=1.0, rerun=lambda: None) == 0.75


# --------------------------------------------------------------------------- the call sites


def _normalized_cost_calls() -> list[tuple[str, int, bool]]:
    tests_dir = Path(__file__).resolve().parent
    out: list[tuple[str, int, bool]] = []
    for path in sorted(tests_dir.rglob("test_*.py")):
        if "fixtures" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
            if name == "assert_normalized_cost":
                # `rerun=None` spells the keyword and confirms nothing.
                has_rerun = any(
                    k.arg == "rerun" and not (isinstance(k.value, ast.Constant) and k.value.value is None)
                    for k in node.keywords
                )
                out.append((path.relative_to(tests_dir).as_posix(), node.lineno, has_rerun))
    return out


def test_every_real_normalized_cost_call_site_can_confirm_a_failure() -> None:
    # Without `rerun`, a call site keeps the single-reading behaviour that failed in CI. This file's
    # own calls exercise the no-rerun path on purpose and are exempt.
    sites = [s for s in _normalized_cost_calls() if s[0] != "test_timing_confirm.py"]
    assert len(sites) >= 12, f"the sweep lost call sites it used to see: {sites}"
    missing = [f"{rel}:{line}" for rel, line, has_rerun in sites if not has_rerun]
    assert not missing, f"assert_normalized_cost without rerun=: {missing}"
