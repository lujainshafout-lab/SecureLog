# AI Usage Disclosure

## AI Tools Used
- **Antigravity (Gemini):** Assisted with scaffolding the project structure, drafting modular Python code, generating Jinja2/Matplotlib report templates, writing Pytest test cases, and organizing documentation.

## Tasks Assisted by AI
- Initial directory and `pyproject.toml` setup.
- Drafting the synthetic log generator, CSV parser validation logic, 10-minute feature aggregation, rule engine, Isolation Forest wrapper, evaluation metrics, and CLI.
- Drafting `README.md`, `CHANGELOG.md`, and `docs/` markdown files.

## Student Review, Verification & Ownership
- Reviewed all requirements, constraints (no DB, no React/FastAPI, RFC 5737 IPs, strict chronological split, no label leakage), and security controls (Jinja2 autoescaping, 50 MB file limit, duplicate `event_id` checks).
- Verified all generated code by running `pytest -v` (40 passing tests), executing `python -m securelog.generator`, training `models/isolation_forest.joblib`, running `python -m securelog analyze --input data/raw/events.csv --out reports/`, and inspecting the generated `reports/security_report.html` and `reports/security_alerts.csv`.
- Reviewed and accepted honest evaluation metrics and documented system limitations without altering test data.
