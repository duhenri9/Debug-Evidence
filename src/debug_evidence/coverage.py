"""Coverage-aware interpretation of independently evaluated rule observations.

The caller supplies a trusted, sealed sequence window and normalized rule results.
This module does not collect logs, execute detection rules or authenticate sources.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum


class CoverageStatus(StrEnum):
    DETECTED = "DETECTED"
    NOT_DETECTED = "NOT_DETECTED"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class Observation:
    sequence: int
    matched: bool | None


@dataclass(frozen=True)
class CoverageResult:
    status: CoverageStatus
    reason: str
    expected_count: int
    observed_count: int
    missing_count: int
    unknown_count: int


def evaluate_coverage(
    first: int, last: int, observations: Iterable[Observation]
) -> CoverageResult:
    """Evaluate one sealed, inclusive sequence window without assuming gaps are benign."""
    if type(first) is not int or type(last) is not int or first < 1 or last < first:
        return CoverageResult(CoverageStatus.INDETERMINATE, "invalid_window", 0, 0, 0, 0)
    expected = last - first + 1
    seen: dict[int, bool | None] = {}

    def result(status: CoverageStatus, reason: str) -> CoverageResult:
        return CoverageResult(
            status,
            reason,
            expected,
            len(seen),
            expected - len(seen),
            sum(value is None for value in seen.values()),
        )

    for item in observations:
        if type(item.sequence) is not int or not first <= item.sequence <= last:
            return result(CoverageStatus.INDETERMINATE, "outside_window")
        if item.matched is not None and type(item.matched) is not bool:
            return result(CoverageStatus.INDETERMINATE, "invalid_rule_result")
        if item.sequence in seen and seen[item.sequence] is not item.matched:
            return result(CoverageStatus.INDETERMINATE, "conflicting_observation")
        seen[item.sequence] = item.matched

    if any(value is True for value in seen.values()):
        return result(CoverageStatus.DETECTED, "observed_match")
    if len(seen) != expected or any(value is None for value in seen.values()):
        return result(CoverageStatus.INDETERMINATE, "incomplete_coverage")
    return result(CoverageStatus.NOT_DETECTED, "complete_window_no_match")
