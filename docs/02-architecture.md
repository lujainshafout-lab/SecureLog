# 02 — System Architecture

## Pipeline Overview
```text
CSV Input ──▶ parser.py ──▶ features.py ──┬──▶ rules.py ───────┐
                                           │                    ├──▶ report.py ──▶ HTML + PNG + CSV
                                           └──▶ model.py ───────┤
                                                                │
Ground Truth (optional) ───────────────────▶ evaluation.py ────┘
```

## Module Responsibilities
- **`securelog/generator.py`**: Produces synthetic raw logs and separate Ground Truth CSVs.
- **`securelog/parser.py`**: Enforces file size limits, validates schema and field formats, rejects duplicate `event_id`s, and returns `ParseResult`.
- **`securelog/features.py`**: Sorts events by `timestamp_utc` and aggregates 10-minute per-account behavioral windows.
- **`securelog/timezones.py`**: Decides whether a login is outside local working hours for its country (offline, via `tzdata`).
- **`securelog/rules.py`**: Evaluates `RuleConfig` thresholds with sliding windows over events (`detect_alerts`) and emits `SecurityAlert` objects with evidence and recommended actions.
- **`securelog/model.py`**: Performs chronological Day 1–7 / 8–10 / 11–14 splitting, trains `IsolationForest`, selects threshold from `score_samples`, and serializes `AnomalyModelBundle` via `joblib`.
- **`securelog/evaluation.py`**: Aligns window-level Ground Truth and computes Precision, Recall, F1-Score, Confusion Matrix, and per-scenario recall.
- **`securelog/pipeline.py`**: Runs rules and model on valid events, shared by the CLI and the web app.
- **`securelog/i18n.py`**: All Arabic and English text.
- **`securelog/web.py`**: Local web app built on the standard library.
- **`securelog/toolbox.py`**: Practice-log scoring, training on a user's log, and the self-test runner behind the Tools page.
- **`securelog/report.py`**: Generates Matplotlib PNG charts, exports `security_alerts.csv`, and renders `templates/report.html` with Jinja2 autoescaping.
- **`securelog/cli.py` & `securelog/__main__.py`**: Orchestrates the end-to-end `analyze` workflow from the command line.
