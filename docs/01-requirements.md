# 01 — Requirements

## Functional Requirements
1. **Synthetic Data Generation:** Generate 14 days of authentication logs for 50 synthetic accounts with reproducible seed (`42`), RFC 5737 documentation IPs only, and separate Ground Truth labels.
2. **CSV Parsing & Validation:** Validate `event_id`, `timestamp_utc`, `account`, `source_ip`, `country`, and `outcome` (`SUCCESS`/`FAILED`), detect duplicates and missing columns, log line numbers of errors, enforce file size limits, and continue parsing valid rows.
3. **Feature Engineering:** Sort events chronologically and aggregate into 10-minute per-account windows (`failures_count`, `successes_count`, `distinct_source_ips`, `distinct_countries`, `off_hours_activity`).
4. **Rule-Based Detection:** Configurable thresholds for Brute Force, Successful Login After Failures, Password Spraying, Multiple Source IPs, Impossible Travel, and Unusual Login Hours, distinguishing `Confirmed Threat` from `Needs Review`.
5. **Anomaly Detection (ML):** Train `IsolationForest` on Days 1–7, tune threshold on Days 8–10, test on Days 11–14, persist with `joblib`, and exclude `scenario`/`is_attack` from training.
6. **Evaluation:** Compare Rule-Based Detection and Isolation Forest on identical test windows with Precision, Recall, F1-Score, Confusion Matrix, and per-scenario recall.
7. **Reporting:** Render an autoescaped dark-themed HTML report, Matplotlib charts, and `security_alerts.csv`.
8. **CLI:** Provide `python -m securelog analyze --input ... --out ...` with clear messages and structured exit codes.

## Non-Functional Requirements
- Cross-platform compatibility on **Windows** and **Linux**.
- No external database, no React/Next.js/FastAPI.
- Strict input validation and XSS prevention.
- Automated `pytest` suite and GitHub Actions CI.
