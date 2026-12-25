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
This writes `data/raw/auth_logs.csv`, ready to analyze.

## Step 3: Train Isolation Forest Model
```bash
python -c "import pandas as pd; from securelog.features import extract_features; from securelog.model import train_model; train_model(extract_features(pd.read_csv('data/raw/auth_logs.csv')))"
```

## Step 4: Check a File in the Browser
Double-click `start.bat` (Windows), or run:
```bash
python -m securelog serve
```
Choose your CSV file, or open the example result. Keep the window open while you use the app.

The **Tools** page creates practice logs, trains the model on your own log, and runs the tests without any commands.

## Command-Line Alternative
```bash
python -m securelog analyze --input data/raw/auth_logs.csv --out reports/
```
Open `reports/security_report.html` in any web browser and inspect `reports/security_alerts.csv` for exported alerts.
