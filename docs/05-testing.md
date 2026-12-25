# 05 — Testing & Continuous Integration

## Test Suite (`tests/`)
Run all tests with:
```bash
pytest -v
```

### Coverage Breakdown (117 Tests)
- `tests/test_project_setup.py` (4 tests): Metadata, directory structure, imports, CLI default entrypoint.
- `tests/test_generator.py` (6 tests): 14-day/50-account coverage, RFC 5737 IPs, fixed-seed reproducibility, Ground Truth separation.
- `tests/test_parser.py` (6 tests): Valid parsing, empty/header-only files, missing columns, line-numbered error logging, `SUCCESS`/`FAILED` case sensitivity.
- `tests/test_features_and_rules.py` (6 tests): Chronological sorting, 10-minute boundaries, off-hours boundaries, all window rules, `Needs Review`, `RuleConfig` overrides.
- `tests/test_model.py` (3 tests): Chronological split without leakage, exclusion of `scenario`/`is_attack`, `joblib` save/load/predict.
- `tests/test_evaluation.py` (4 tests): Precision, Recall, F1, Confusion Matrix, zero-division handling, identical test-window comparison.
- `tests/test_report.py` (2 tests): HTML/PNG/CSV generation and XSS autoescaping.
- `tests/test_cli.py` (5 tests): Missing/empty/invalid files, corrupted-row continuation, missing model warning, report failure exit code.
- `tests/test_security_and_edge_cases.py` (4 tests): Max file size limit, duplicate `event_id`, unordered logs, end-to-end CSV-to-HTML `<script>` escaping.
- `tests/test_detection_and_report_fixes.py` (30 tests): Sliding windows, password spraying, impossible travel, local working hours, Excel BOM input, CSV formula injection, report ordering and shortened lists.
- `tests/test_toolbox.py` (17 tests): Practice logs, training and reset, self-test runner.
- `tests/test_web.py` (30 tests): Pages in both languages, uploads, error messages, access limits, login map, translations.

## GitHub Actions CI
`.github/workflows/tests.yml` automatically runs `pytest -v` on every `push` and `pull_request` across `ubuntu-latest` and `windows-latest` (Python 3.11 and 3.12).
