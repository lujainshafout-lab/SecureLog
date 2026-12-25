"""Tests for HTML report generation, Matplotlib charts, CSV export, and XSS escaping."""

from pathlib import Path

import pandas as pd

from securelog.evaluation import compare_detectors_on_test_split
from securelog.features import extract_features
from securelog.generator import generate_datasets
from securelog.parser import ParsingError
from securelog.report import ReportArtifacts, generate_report
from securelog.rules import SecurityAlert, apply_rules


def test_generate_report_creates_html_charts_and_csv(tmp_path: Path) -> None:
    """Report generator produces HTML, PNG charts, and CSV with all sections."""
    events_df, gt_df = generate_datasets(num_days=14, num_accounts=50, seed=42)
    features_df = extract_features(events_df)
    alerts = apply_rules(features_df)
    eval_report = compare_detectors_on_test_split(events_df, gt_df)

    artifacts = generate_report(
        total_events=len(events_df),
        normal_events=int((gt_df["is_attack"] == False).sum()),  # noqa: E712
        suspicious_events=int(gt_df["is_attack"].sum()),
        alerts=alerts,
        parsing_errors=[
            ParsingError(line_number=12, field="outcome", value="BAD", message="Invalid outcome")
        ],
        evaluation_report=eval_report,
        output_dir=tmp_path,
    )

    assert isinstance(artifacts, ReportArtifacts)
    assert artifacts.html_path.is_file()
    assert artifacts.alerts_csv_path.is_file()
    assert artifacts.severity_chart_path is not None and artifacts.severity_chart_path.is_file()
    assert artifacts.timeline_chart_path is not None and artifacts.timeline_chart_path.is_file()

    html = artifacts.html_path.read_text(encoding="utf-8")
    for required_heading in (
        "attention now",
        "Act on these first",
        "Lower-priority alerts",
        "Unusual activity found by the model",
        "Unreadable lines",
        "Detection accuracy",
        "Isolation Forest",
        "Rule-Based Detection",
    ):
        assert required_heading in html

    alerts_csv = pd.read_csv(artifacts.alerts_csv_path)
    assert len(alerts_csv) == len(alerts)
    assert {"detection_time", "account", "rule_name", "severity", "status", "evidence"}.issubset(
        alerts_csv.columns
    )


def test_report_escapes_html_and_javascript_in_log_inputs(tmp_path: Path) -> None:
    """Jinja2 autoescaping prevents HTML/JS injection from log fields."""
    xss_payload = "<script>alert('xss')</script>"
    malicious_alert = SecurityAlert(
        account=xss_payload,
        detection_time=pd.Timestamp("2026-01-11T10:00:00Z"),
        rule_name="Brute Force",
        severity="HIGH",
        status="Confirmed Threat",
        evidence={"raw": xss_payload},
        explanation=f"Suspicious activity for {xss_payload}",
        recommended_action="Block IP",
    )
    malicious_error = ParsingError(
        line_number=5,
        field="account",
        value=xss_payload,
        message=f"Invalid value {xss_payload}",
    )

    artifacts = generate_report(
        total_events=1,
        normal_events=0,
        suspicious_events=1,
        alerts=[malicious_alert],
        parsing_errors=[malicious_error],
        output_dir=tmp_path,
    )

    html = artifacts.html_path.read_text(encoding="utf-8")
    assert "<script>alert('xss')</script>" not in html
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html
