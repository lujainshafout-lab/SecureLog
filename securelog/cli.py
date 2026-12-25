"""Command-line interface for SecureLog AI."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from typing import Sequence

from jinja2 import TemplateError
import pandas as pd

from securelog import PROJECT_ROOT, __app_name__, __version__
from securelog.evaluation import EvaluationReport, compare_detectors_on_test_split
from securelog.features import extract_features
from securelog.model import DEFAULT_MODEL_PATH, load_model, predict_anomalies
from securelog.parser import parse_logs
from securelog.report import DEFAULT_REPORTS_DIR, DEFAULT_TEMPLATES_DIR, generate_report
from securelog.rules import detect_alerts

EXIT_OK = 0
EXIT_FILE_NOT_FOUND = 2
EXIT_INVALID_INPUT = 3
EXIT_REPORT_FAILED = 4

DEFAULT_GROUND_TRUTH_PATH = PROJECT_ROOT / "data" / "ground_truth" / "auth_ground_truth.csv"


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="securelog",
        description="SecureLog AI - Local authentication log analysis and threat detection.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__app_name__} {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze a CSV authentication log file and generate security reports.",
    )
    analyze_parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to the input authentication CSV log file.",
    )
    analyze_parser.add_argument(
        "--out",
        default=DEFAULT_REPORTS_DIR,
        type=Path,
        help="Output directory for HTML report, charts, and alerts CSV (default: reports/).",
    )
    analyze_parser.add_argument(
        "--model",
        default=DEFAULT_MODEL_PATH,
        type=Path,
        help="Path to trained Isolation Forest joblib model.",
    )
    analyze_parser.add_argument(
        "--ground-truth",
        default=None,
        type=Path,
        help="Optional path to ground truth CSV for detector evaluation.",
    )
    analyze_parser.add_argument(
        "--templates",
        default=DEFAULT_TEMPLATES_DIR,
        type=Path,
        help="Directory containing Jinja2 report templates.",
    )

    return parser


def _resolve_ground_truth(
    events_df: pd.DataFrame,
    ground_truth_arg: Path | None,
) -> pd.DataFrame | None:
    """Load ground truth CSV if explicitly provided or auto-matched by event_id."""
    if ground_truth_arg is not None:
        if not ground_truth_arg.is_file():
            raise FileNotFoundError(f"Ground truth file not found: {ground_truth_arg}")
        return pd.read_csv(ground_truth_arg)

    if DEFAULT_GROUND_TRUTH_PATH.is_file():
        candidate = pd.read_csv(DEFAULT_GROUND_TRUTH_PATH)
        if "event_id" in candidate.columns and set(events_df["event_id"]).issubset(
            set(candidate["event_id"])
        ):
            return candidate
    return None


def _run_analyze(args: argparse.Namespace) -> int:
    """Execute the end-to-end log analysis pipeline."""
    input_path = Path(args.input)
    out_dir = Path(args.out)
    model_path = Path(args.model)
    templates_dir = Path(args.templates)

    if not input_path.is_file():
        print(f"[ERROR] Input file not found: {input_path}")
        return EXIT_FILE_NOT_FOUND

    try:
        parse_result = parse_logs(input_path)
    except ValueError as exc:
        print(f"[ERROR] Input file rejected: {exc}")
        return EXIT_INVALID_INPUT

    if parse_result.total_rows == 0 and parse_result.parsing_errors:
        first_err = parse_result.parsing_errors[0]
        if first_err.field == "file":
            print(f"[ERROR] Input file is empty: {input_path}")
        else:
            print(f"[ERROR] Input file is invalid ({first_err.message}): {input_path}")
        return EXIT_INVALID_INPUT

    if parse_result.valid_rows == 0:
        print(
            f"[ERROR] Input file contains no valid rows "
            f"({parse_result.invalid_rows} invalid row(s) found)."
        )
        return EXIT_INVALID_INPUT

    if parse_result.invalid_rows > 0:
        sample_lines = ", ".join(str(e.line_number) for e in parse_result.parsing_errors[:5])
        print(
            f"[WARN] Skipped {parse_result.invalid_rows} corrupted row(s) "
            f"(sample line(s): {sample_lines}). Continuing with {parse_result.valid_rows} valid row(s)."
        )

    valid_events = parse_result.valid_events
    features_df = extract_features(valid_events)
    alerts = detect_alerts(valid_events)

    anomalies: pd.DataFrame | None = None
    if model_path.is_file():
        bundle = load_model(model_path)
        scored_df = predict_anomalies(bundle, features_df)
        anomalies = scored_df[scored_df["is_anomaly"]]
    else:
        print(
            f"[WARN] Trained model not found at '{model_path}'. "
            "Skipping Isolation Forest anomaly detection."
        )

    evaluation_report: EvaluationReport | None = None
    try:
        gt_df = _resolve_ground_truth(valid_events, args.ground_truth)
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}")
        return EXIT_FILE_NOT_FOUND

    if gt_df is not None and model_path.is_file():
        try:
            evaluation_report = compare_detectors_on_test_split(
                valid_events,
                gt_df,
                bundle=load_model(model_path),
            )
        except ValueError as exc:
            print(f"[WARN] Ground truth evaluation skipped: {exc}")

    flagged_ids = {event_id for alert in alerts for event_id in alert.event_ids}
    flagged_events = valid_events[valid_events["event_id"].isin(flagged_ids)]
    suspicious_events = len(flagged_events)

    # Show only anomalies the rules did not already explain.
    unexplained_anomalies = anomalies
    if anomalies is not None:
        flagged_starts = pd.to_datetime(flagged_events["timestamp_utc"], utc=True).dt.floor("10min")
        flagged_windows = set(zip(flagged_events["account"], flagged_starts))
        keep = [
            key not in flagged_windows
            for key in zip(anomalies["account"], anomalies["window_start"])
        ]
        unexplained_anomalies = anomalies[keep]
    normal_events = len(valid_events) - suspicious_events

    try:
        artifacts = generate_report(
            total_events=parse_result.total_rows,
            normal_events=normal_events,
            suspicious_events=suspicious_events,
            alerts=alerts,
            parsing_errors=parse_result.parsing_errors,
            evaluation_report=evaluation_report,
            anomalies=unexplained_anomalies,
            template_dir=templates_dir,
            output_dir=out_dir,
        )
    except (OSError, TemplateError, ValueError) as exc:
        print(f"[ERROR] Failed to generate report: {exc}")
        return EXIT_REPORT_FAILED

    severity_counts = dict(Counter(alert.severity for alert in alerts))
    print("\n=== SecureLog AI Analysis Summary ===")
    print(f"Input file       : {input_path}")
    print(f"Total rows       : {parse_result.total_rows}")
    print(f"Valid rows       : {parse_result.valid_rows}")
    print(f"Invalid rows     : {parse_result.invalid_rows}")
    print(f"Feature windows  : {len(features_df)}")
    print(f"Rule alerts      : {len(alerts)} {severity_counts}")
    if anomalies is not None:
        print(
            f"ML anomalies     : {len(anomalies)} of {len(features_df)} windows "
            f"({len(unexplained_anomalies)} not covered by a rule)"
        )
    if evaluation_report is not None:
        print(
            f"Evaluation       : Rule F1={evaluation_report.rule_metrics.f1_score:.4f} | "
            f"Isolation Forest F1={evaluation_report.model_metrics.f1_score:.4f}"
        )
    print(f"HTML report      : {artifacts.html_path}")
    print(f"Alerts CSV       : {artifacts.alerts_csv_path}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the SecureLog AI CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        return _run_analyze(args)

    parser.print_help()
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
