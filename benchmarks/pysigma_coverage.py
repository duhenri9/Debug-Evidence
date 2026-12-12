"""Compare raw pySigma matching with sealed-window coverage, using synthetic events.

pySigma is a separately installed benchmark dependency, not a runtime dependency.
No real user logs, network targets, or production detection claims.
"""
from datetime import datetime, timezone
from importlib.metadata import version
import json

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

from debug_evidence.coverage import Observation, evaluate_coverage

RULE = """
title: Synthetic denied access marker
name: synthetic_denied_access
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        Outcome: denied
    condition: selection
"""
# Expected outcomes declared independently of the matching and coverage functions.
CASES = [
    ("complete-benign", ["allowed", "allowed"], [1, 2], False, "NOT_DETECTED"),
    ("complete-positive", ["allowed", "denied"], [1, 2], True, "DETECTED"),
    ("lost-positive", ["allowed", "denied"], [1], True, "INDETERMINATE"),
    ("lost-benign", ["allowed", "allowed"], [1], False, "INDETERMINATE"),
    ("retained-positive", ["denied", "allowed"], [1], True, "DETECTED"),
    ("empty-window", ["allowed", "denied"], [], True, "INDETERMINATE"),
    ("duplicate-gap", ["allowed", "denied"], [1, 1], True, "INDETERMINATE"),
]


def match(outcome):
    with SigmaMatcher(SigmaCollection.from_yaml(RULE)) as matcher:
        event = Event(
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            logsource=EventLogSource(category="test", product="test"),
            data={"Outcome": outcome},
        )
        return bool(matcher.match(event))


def main():
    assert version("pySigma") == "2.4.0"
    assert match("denied") and not match("allowed")
    rows = []
    for name, full, delivered, truth, expected in CASES:
        observed = [Observation(index, match(full[index - 1])) for index in delivered]
        raw = any(item.matched is True for item in observed)
        coverage = evaluate_coverage(1, len(full), observed)
        assert any(match(item) for item in full) == truth, name
        assert coverage.status.value == expected, name
        rows.append({
            "case": name,
            "full_window_match": truth,
            "raw_observed_match": raw,
            "coverage_status": coverage.status.value,
            "missing_count": coverage.missing_count,
        })
    raw_false_negatives_if_interpreted_as_complete = sum(
        row["full_window_match"] and not row["raw_observed_match"] for row in rows
    )
    unjustified_negative_claims = sum(
        row["full_window_match"] and row["coverage_status"] == "NOT_DETECTED"
        for row in rows
    )
    unknown = sum(row["coverage_status"] == "INDETERMINATE" for row in rows)
    assert raw_false_negatives_if_interpreted_as_complete == 3
    assert unjustified_negative_claims == 0
    assert unknown == 4
    print(json.dumps({
        "engine": "pySigma 2.4.0",
        "scope": "seven synthetic development windows; raw event matcher is not a window assurance tool",
        "raw_false_negatives_if_interpreted_as_complete": raw_false_negatives_if_interpreted_as_complete,
        "coverage_unjustified_negative_claims": unjustified_negative_claims,
        "coverage_unknown": unknown,
        "cases": rows,
    }, indent=2))


if __name__ == "__main__":
    main()
