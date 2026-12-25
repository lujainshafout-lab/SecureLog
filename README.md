# SecureLog AI (v1.0.0)

## 1. Project Overview
**SecureLog AI** is a local Python-based authentication log analysis and threat detection system. It combines deterministic **Rule-Based Detection** with unsupervised **Machine Learning (Isolation Forest)** to analyze login events, surface suspicious behavioral patterns, evaluate detection quality, and generate self-contained HTML and CSV security reports—without requiring external databases, web frameworks, or cloud services.

## 2. Project Objectives
- Provide a clean, modular, offline security log analysis pipeline runnable on both **Windows** and **Linux**.
- Parse and validate authentication CSV logs safely without mutating source files or crashing on malformed rows.
- Detect common authentication attacks using configurable 10-minute window rules while distinguishing confirmed threats from events that need human review (`Needs Review`).
- Train and evaluate an `IsolationForest` anomaly detector using strict chronological splitting (no random split, no label leakage).
- Present findings in an executive-ready, XSS-safe dark-themed HTML report with Matplotlib visualizations and CSV alert exports.

## 3. Features
- **Synthetic Log Generator:** Generates 14 days of realistic login logs for 50 accounts using RFC 5737 documentation IPs and separate Ground Truth labels.
- **Fault-Tolerant CSV Parser:** Validates every field, enforces a 50 MB size limit, rejects duplicate `event_id`s, logs exact error line numbers, and continues processing valid rows.
- **10-Minute Feature Engineering:** Chronologically sorts events and aggregates `failures_count`, `successes_count`, `distinct_source_ips`, `distinct_countries`, and `off_hours_activity`.
- **Configurable Detection Rules:** Detects Brute Force, Successful Login After Failures, Multiple Source IPs, Multiple Countries, and Unusual Login Hours.
- **Isolation Forest Anomaly Detection:** Trained on Days 1–7, tuned on Days 8–10, tested on Days 11–14, and saved/loaded with `joblib`.
- **Quantitative Evaluation:** Computes TP, FP, TN, FN, Precision, Recall, F1-Score, Confusion Matrix, and per-scenario recall.
- **Secure Reporting:** Jinja2 autoescaped HTML report, Matplotlib charts, and `security_alerts.csv`.
- **CLI & CI:** `python -m securelog analyze` command with structured exit codes and GitHub Actions CI.

## 4. Technologies Used
- **Python 3.10+** (verified on Python 3.14.3)
- **Pandas** (log aggregation and tabular analysis)
- **Scikit-learn** (`IsolationForest` and evaluation metrics)
- **Matplotlib** (dark-themed severity and timeline charts)
- **Jinja2** (autoescaped HTML report rendering)
- **Joblib** (model serialization)
- **Pytest** (automated unit, integration, and security testing)

## 5. Installation

### Windows (PowerShell)
```powershell
cd securelog-ai
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

### Linux / macOS
```bash
cd securelog-ai
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## 6. Usage
1. **Generate synthetic logs (optional if using your own CSV):**
   ```bash
   python -m securelog.generator
   ```
2. **Train the Isolation Forest model:**
   ```bash
   python -c "import pandas as pd; from securelog.features import extract_features; from securelog.model import train_model; train_model(extract_features(pd.read_csv('data/raw/events.csv')))"
   ```
3. **Run the full analysis pipeline:**
   ```bash
   python -m securelog analyze --input data/raw/events.csv --out reports/
   ```

## 7. Example Command
```bash
python -m securelog analyze --input data/raw/events.csv --out reports/
```

## 8. Example Output
```text
=== SecureLog AI Analysis Summary ===
Input file       : data\raw\events.csv
Total rows       : 1146
Valid rows       : 1146
Invalid rows     : 0
Feature windows  : 1019
Rule alerts      : 114 {'LOW': 104, 'HIGH': 6, 'CRITICAL': 4}
ML anomalies     : 89 of 1019 windows
Evaluation       : Rule F1=0.0822 | Isolation Forest F1=0.8333
HTML report      : reports\security_report.html
Alerts CSV       : reports\security_alerts.csv
```

## 9. Testing
Run the full automated test suite:
```bash
pytest -v
```
All 40 tests cover setup, data generation, CSV parsing, feature engineering, detection rules, Isolation Forest training/leakage prevention, evaluation metrics, XSS-safe reporting, CLI error handling, and edge cases.

## 10. Limitations
- **Per-account windowing:** Rules aggregate per `(account, 10-minute window)`, which limits rule-based detection of distributed `password_spraying` (single failure per account across many accounts).
- **Off-hours false positives:** Normal logins outside `07:00–19:00 UTC` trigger `Unusual Login Hours` (`LOW / Needs Review`), lowering binary rule precision when counted as positive alerts.
- **Test-window sample size:** In the default 14-day synthetic dataset (`seed=42`), `brute_force` occurred in Days 1–10 (0 windows in Days 11–14), and `impossible_travel` / `success_after_failures` had 1 window each in Days 11–14.
- **Anomaly vs. Attack:** `IsolationForest` flags statistical rarity rather than confirmed malicious intent; all ML anomalies require human review.

## 11. Project Structure
```text
securelog-ai/
├── .github/workflows/tests.yml
├── securelog/
│   ├── __init__.py
│   ├── __main__.py
│   ├── generator.py
│   ├── parser.py
│   ├── features.py
│   ├── rules.py
│   ├── model.py
│   ├── evaluation.py
│   ├── report.py
│   └── cli.py
├── data/
│   ├── raw/
│   └── ground_truth/
├── models/
├── reports/
├── templates/
│   └── report.html
├── tests/
├── docs/
│   ├── 01-requirements.md
│   ├── 02-architecture.md
│   ├── 03-data-and-model.md
│   ├── 04-security.md
│   ├── 05-testing.md
│   ├── 06-cli.md
│   ├── 07-user-guide.md
│   └── ai-usage.md
├── CHANGELOG.md
├── pyproject.toml
├── requirements.txt
└── README.md
```
