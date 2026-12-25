# 06 — CLI Reference

## Command
```bash
python -m securelog analyze --input <INPUT_CSV> [--out <OUTPUT_DIR>] [--model <MODEL_PATH>] [--ground-truth <GT_CSV>] [--templates <TEMPLATES_DIR>]
```

```bash
python -m securelog serve [--port 8765] [--no-browser]
```
`serve` opens the local web app. If the port is busy, it uses the next free one.

## Options (`analyze`)
- `--lang` (default: `en`): Report language, `en` or `ar`.
- `--input` (required): Path to the input authentication CSV file.
- `--out` (default: `reports/`): Directory for `security_report.html`, `security_alerts.csv`, and PNG charts.
- `--model` (default: `models/isolation_forest.joblib`): Path to the trained Isolation Forest bundle. If missing, CLI warns and continues with Rule-Based Detection.
- `--ground-truth` (optional): Path to Ground Truth CSV. If omitted, auto-matches `data/ground_truth/auth_ground_truth.csv` when `event_id`s match.
- `--templates` (default: `templates/`): Directory containing `report.html`.
- `--help`, `--version`: Display help or `SecureLog AI 1.0.0`.

## Exit Codes
- `0` (`EXIT_OK`): Analysis completed (including runs where corrupted rows were skipped or the model file was absent).
- `2` (`EXIT_FILE_NOT_FOUND`): Input file or specified Ground Truth file does not exist.
- `3` (`EXIT_INVALID_INPUT`): Input file is empty, exceeds size limit, missing required columns, or has zero valid rows.
- `4` (`EXIT_REPORT_FAILED`): Report rendering or file write failed.
