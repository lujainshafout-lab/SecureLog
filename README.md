# SecureLog AI (v1.0.0)

## 1. Project Overview
**SecureLog AI** is a local Python-based authentication log analysis and threat detection system. It combines deterministic **Rule-Based Detection** with unsupervised **Machine Learning (Isolation Forest)** to analyze login events, surface suspicious behavioral patterns, evaluate detection quality, and generate self-contained HTML and CSV security reports—without requiring external databases, web frameworks, or cloud services.

## 2. Project Objectives
- Provide a clean, modular, offline security log analysis pipeline runnable on both **Windows** and **Linux**.
- Parse and validate authentication CSV logs safely without mutating source files or crashing on malformed rows.
- Detect common authentication attacks using configurable 10-minute window rules while distinguishing confirmed threats from events that need human review (`Needs Review`).
- Train and evaluate an `IsolationForest` anomaly detector using strict chronological splitting (no random split, no label leakage).
- Present findings in an executive-ready, XSS-safe HTML report with an hourly login map and CSV alert exports.



## 3. Technologies Used
- **Python 3.10+** (verified on Python 3.14.3)
- **Pandas** (log aggregation and tabular analysis)
- **Scikit-learn** (`IsolationForest` and evaluation metrics)
- **Matplotlib** (dark-themed severity and timeline charts)
- **Jinja2** (autoescaped HTML report rendering)
- **Joblib** (model serialization)
- **Pytest** (automated unit, integration, and security testing)

## 4. Installation

### Windows (PowerShell)
```powershell
cd securelog-ai
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```




## 5. Usage

### In the browser (easiest)
On Windows, double-click `start.bat`. On any system:
```bash
python -m securelog serve
```
Choose a CSV file, or open the built-in example. The **How it works** page explains the tool in plain language. Pages are in Arabic and English. The app listens on `127.0.0.1` only, and uploaded files are deleted after the check.

The **Tools** page can create and check a new practice log, train the model on your own log, and run all the tests. A model you train is saved as `models/custom.joblib` and is used by the site and the command line until you go back to the original on the same page.

### From the command line
1. **Generate synthetic logs (optional if using your own CSV):**
   ```bash
   python -m securelog.generator
   ```
2. **Train the Isolation Forest model:**
   ```bash
   python -c "import pandas as pd; from securelog.features import extract_features; from securelog.model import train_model; train_model(extract_features(pd.read_csv('data/raw/auth_logs.csv')))"
   ```
3. **Run the full analysis pipeline:**
   ```bash
   python -m securelog analyze --input data/raw/auth_logs.csv --out reports/
   ```

## 6. Example Command
```bash
python -m securelog analyze --input data/raw/auth_logs.csv --out reports/
```

## 7. Example Output
```text
=== SecureLog AI Analysis Summary ===
Input file       : data\raw\auth_logs.csv
Total rows       : 1146
Valid rows       : 1146
Invalid rows     : 0
Feature windows  : 1020
Rule alerts      : 101 {'LOW': 87, 'HIGH': 10, 'CRITICAL': 4}
ML anomalies     : 91 of 1020 windows (39 not covered by a rule)
Evaluation       : Rule F1=0.7925 | Isolation Forest F1=0.8571
HTML report      : reports\security_report.html
Alerts CSV       : reports\security_alerts.csv
```




