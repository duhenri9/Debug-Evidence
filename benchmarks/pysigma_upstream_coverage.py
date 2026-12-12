"""Reduced replay of two pinned upstream Sigma rule/event pairs.

Uses only the EventID projection needed by the original rules. The upstream
info.yml describes EVTX tests; this replays companion JSON, not the EVTX runner.
Cross-rule nonmatches are not labels of benign behavior.
"""
from datetime import datetime, timezone
from importlib.metadata import version
import json
from pathlib import Path
import sys

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource, SigmaMatcher

from debug_evidence.coverage import Observation, evaluate_coverage

CASES = [
    ("win_defender_threat", "57b649ef-ff42-4fb0-8bf6-62da243a1708"),
    ("win_defender_restored_quarantine_file", "bc92ca75-cd42-4d61-9a37-9d5aa259c88b"),
]
REVISION = "97a340da810a1dc0a0f937caf462c912a9923528"


def main():
    assert version("pySigma") == "2.4.0"
    root = Path(sys.argv[1])
    samples = []
    for name, rule_id in CASES:
        path = root / "regression_data/rules/windows/builtin/windefend" / name / f"{rule_id}.json"
        raw = json.loads(path.read_text(encoding="utf8"))
        system = raw["Event"]["System"]
        assert system["Provider"]["#attributes"]["Name"] == "Microsoft-Windows-Windows Defender"
        samples.append(system["EventID"])

    rows = []
    for index, (name, rule_id) in enumerate(CASES):
        path = root / "rules/windows/builtin/windefend" / f"{name}.yml"
        with SigmaMatcher(SigmaCollection.from_yaml(path.read_text(encoding="utf8"))) as matcher:
            matched = [
                bool(matcher.match(Event(
                    timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                    logsource=EventLogSource(product="windows", service="windefend"),
                    data={"EventID": event_id},
                )))
                for event_id in samples
            ]
        assert matched[index] is True and matched[1 - index] is False, rule_id
        windows = [
            ("complete_match", [True, False], [1, 2], "DETECTED"),
            ("lost_match", [True, False], [2], "INDETERMINATE"),
            ("complete_nonmatch", [False], [1], "NOT_DETECTED"),
            ("lost_nonmatch", [False], [], "INDETERMINATE"),
            ("duplicate_not_coverage", [True, False], [2, 2], "INDETERMINATE"),
            ("retained_match_with_gap", [True, False], [1], "DETECTED"),
        ]
        for window, pattern, delivered, expected in windows:
            # The two match values originate from actual external rule execution.
            actual = [matched[index] if value else matched[1 - index] for value in pattern]
            observed = [Observation(seq, actual[seq - 1]) for seq in delivered]
            result = evaluate_coverage(1, len(actual), observed)
            assert result.status.value == expected, (rule_id, window)
            rows.append({"rule_id": rule_id, "window": window,
                         "raw_observed_match": any(x.matched for x in observed),
                         "coverage_status": result.status.value})
    print(json.dumps({"upstream_commit": REVISION, "engine": "pySigma 2.4.0",
                      "scope": "two external rules and companion JSON EventID projections; constructed loss windows; not upstream EVTX runner or detection efficacy",
                      "rule_sample_checks": 4, "window_checks": len(rows), "cases": rows}, indent=2))


if __name__ == "__main__":
    main()
