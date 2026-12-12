from debug_evidence.coverage import CoverageStatus, Observation, evaluate_coverage


def test_complete_negative() -> None:
    result = evaluate_coverage(1, 2, [Observation(1, False), Observation(2, False)])
    assert result.status is CoverageStatus.NOT_DETECTED
    assert result.missing_count == 0


def test_complete_positive() -> None:
    result = evaluate_coverage(1, 2, [Observation(1, True), Observation(2, False)])
    assert result.status is CoverageStatus.DETECTED


def test_missing_observation_never_proves_negative() -> None:
    result = evaluate_coverage(1, 3, [Observation(1, False), Observation(3, False)])
    assert result.status is CoverageStatus.INDETERMINATE
    assert result.missing_count == 1


def test_positive_with_incomplete_coverage() -> None:
    result = evaluate_coverage(1, 2, [Observation(1, True)])
    assert result.status is CoverageStatus.DETECTED
    assert result.missing_count == 1


def test_identical_duplicate_does_not_fill_a_gap() -> None:
    result = evaluate_coverage(1, 2, [Observation(1, False), Observation(1, False)])
    assert result.status is CoverageStatus.INDETERMINATE
    assert result.observed_count == 1


def test_conflicting_duplicate_invalidates_window() -> None:
    result = evaluate_coverage(1, 1, [Observation(1, True), Observation(1, False)])
    assert result.status is CoverageStatus.INDETERMINATE
    assert result.reason == "conflicting_observation"


def test_outside_window_is_not_silently_dropped() -> None:
    result = evaluate_coverage(1, 1, [Observation(1, False), Observation(2, True)])
    assert result.status is CoverageStatus.INDETERMINATE
    assert result.reason == "outside_window"


def test_invalid_window() -> None:
    assert evaluate_coverage(2, 1, []).status is CoverageStatus.INDETERMINATE
    assert evaluate_coverage(0, 1, []).status is CoverageStatus.INDETERMINATE


def test_empty_observations() -> None:
    result = evaluate_coverage(1, 1, [])
    assert result.status is CoverageStatus.INDETERMINATE
    assert result.missing_count == 1


def test_order_independent_result() -> None:
    a = Observation(1, False)
    b = Observation(2, True)
    assert evaluate_coverage(1, 2, [a, b]) == evaluate_coverage(1, 2, [b, a])


def test_unknown_rule_result_cannot_prove_negative() -> None:
    result = evaluate_coverage(1, 2, [Observation(1, None), Observation(2, False)])
    assert result.status is CoverageStatus.INDETERMINATE
    assert result.unknown_count == 1


def test_huge_window_without_materializing_missing_ids() -> None:
    result = evaluate_coverage(1, 10**12, [Observation(1, False)])
    assert result.status is CoverageStatus.INDETERMINATE
    assert result.missing_count == 10**12 - 1
