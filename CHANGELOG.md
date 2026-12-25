# Changelog

All notable changes to **SecureLog AI** are documented in this file.

## [1.0.0] - 2026-12-25

### Added
- **Project Scaffolding & Cross-Platform Setup:** Organized `securelog/` package, `pyproject.toml`, `requirements.txt`, and `.github/workflows/tests.yml` (Ubuntu & Windows).
- **Synthetic Log Generator (`securelog/generator.py`):** 14-day, 50-account non-PII authentication log generator using RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), fixed random seed (`42`), and separate `ground_truth` output covering `brute_force`, `password_spraying`, `impossible_travel`, and `success_after_failures`.
- **Hardened CSV Parser (`securelog/parser.py`):** Line-by-line validation of `event_id`, `timestamp_utc`, `account`, `source_ip`, `country`, and `outcome` (`SUCCESS`/`FAILED`), duplicate `event_id` detection, configurable 50 MB max file size limit, and fault-tolerant continuation on corrupted rows.
- **Feature Engineering & Rule Engine (`securelog/features.py`, `securelog/rules.py`):** Chronological sorting, 10-minute per-account window aggregation (`failures_count`, `successes_count`, `distinct_source_ips`, `distinct_countries`, `off_hours_activity`), and 5 configurable detection rules with `Needs Review` vs. `Confirmed Threat` semantics.
- **Isolation Forest Anomaly Model (`securelog/model.py`):** Strict chronological split (Days 1–7 train, Days 8–10 validation threshold selection, Days 11–14 test), label-leakage prevention (`scenario` and `is_attack` excluded), and `joblib` persistence.
- **Evaluation Engine (`securelog/evaluation.py`):** Side-by-side comparison of Rule-Based Detection and Isolation Forest on the same test windows with Precision, Recall, F1-Score, Confusion Matrix, and per-scenario breakdown.
- **Security Report Generator (`securelog/report.py`, `templates/report.html`):** Calm dark-theme HTML report with Jinja2 autoescaping (XSS-safe), Matplotlib charts (`severity_distribution.png`, `alerts_timeline.png`), and `security_alerts.csv` export.
- **CLI (`securelog/cli.py`, `securelog/__main__.py`):** `python -m securelog analyze --input ... --out ...` pipeline with clear warnings, error messages, and structured exit codes.
- **Documentation & Tests:** Comprehensive `docs/` suite and 40 passing `pytest` unit/integration/security tests.
