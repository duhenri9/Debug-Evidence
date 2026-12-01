# Synthetic incident report walkthrough

Run `python -m pip install -e ".[dev]"`, then `debug-evidence fixtures/misleading-log.json --out artifacts/misleading-log.json`. The fixture describes a misleading database timeout and cache regression; no real customer incident.

Expected projection of the generated report, asserted in CI (not a full report):
```json
{"hypotheses":[{"hypothesis_id":"database-misconfiguration","status":"CONTRADICTED"},{"hypothesis_id":"cache-thrash","status":"SUPPORTED"}]}
```
Inspect the actual report including redaction, then run missing-evidence and unsafe-probe controls. Both preserve INDETERMINATE. See [CI](../.github/workflows/ci.yml) for reproducible local collection, archive and path escape checks. A supported hypothesis is bounded by inputs; not universal root-cause certainty. No real secrets or customer logs in examples.
