# 07 — User Guide

## Step 1: Set Up Environment
**Windows (PowerShell):**
```powershell
cd securelog-ai
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

**Linux / macOS:**
```bash
cd securelog-ai
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## Step 2: Generate Sample Data (Optional)
```bash
python -m securelog.generator
```
To normalize `outcome` values to `SUCCESS`/`FAILED` for `events.csv`:
```bash
python -c "import pandas as pd; df = pd.read_csv('data/raw/auth_logs.csv'); df['outcome'] = df['outcome'].map({'success':'SUCCESS','failure':'FAILED'}); df.to_csv('data/raw/events.csv', index=False)"
```

## Step 3: Train Isolation Forest Model
```bash
python -c "import pandas as pd; from securelog.features import extract_features; from securelog.model import train_model; train_model(extract_features(pd.read_csv('data/raw/events.csv')))"
```

## Step 4: Run Analysis & Open Report
```bash
python -m securelog analyze --input data/raw/events.csv --out reports/
```
Open `reports/security_report.html` in any web browser and inspect `reports/security_alerts.csv` for exported alerts.
