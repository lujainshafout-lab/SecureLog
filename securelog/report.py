"""Security analysis HTML report, CSV alert export, and Matplotlib chart generator."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Sequence

from jinja2 import Environment, FileSystemLoader, select_autoescape
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from securelog import PROJECT_ROOT
from securelog.evaluation import EvaluationReport
from securelog.parser import ParsingError
from securelog.rules import SecurityAlert

DEFAULT_TEMPLATES_DIR = PROJECT_ROOT / "templates"
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "reports"

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
URGENT_SEVERITIES = ("CRITICAL", "HIGH")

# Page size limits. The template always says when a list is shortened.
MAX_URGENT_ALERTS = 200
MAX_TABLE_ROWS = 100


@dataclass(frozen=True)
class ReportArtifacts:
    """Paths to all generated report files."""

    html_path: Path
    alerts_csv_path: Path
    severity_chart_path: Path | None
    timeline_chart_path: Path | None


def _safe_csv_cell(value: str) -> str:
    """Stop spreadsheets from running log text as a formula."""
    return f"'{value}" if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


def export_alerts_csv(alerts: Sequence[SecurityAlert], output_path: Path) -> Path:
    """Write security alerts to a structured CSV file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    rows = [
        {
            "detection_time": str(alert.detection_time),
            "account": _safe_csv_cell(alert.account),
            "rule_name": alert.rule_name,
            "severity": alert.severity,
            "status": alert.status,
            "evidence": json.dumps(alert.evidence, sort_keys=True),
            "explanation": alert.explanation,
            "recommended_action": alert.recommended_action,
        }
        for alert in alerts
    ]
    columns = [
        "detection_time",
        "account",
        "rule_name",
        "severity",
        "status",
        "evidence",
        "explanation",
        "recommended_action",
    ]
    pd.DataFrame(rows, columns=columns).to_csv(path, index=False)
    return path


def _plot_severity_distribution(
    severity_counts: dict[str, int],
    output_path: Path,
) -> Path | None:
    """Create a dark-themed bar chart of alert counts by severity."""
    if sum(severity_counts.values()) == 0:
        return None

    labels = list(SEVERITY_ORDER)
    values = [severity_counts.get(sev, 0) for sev in labels]
    colors = ["#f87171", "#fb923c", "#fbbf24", "#60a5fa"]

    fig, ax = plt.subplots(figsize=(6.4, 3.6), facecolor="#1e293b")
    ax.set_facecolor("#0f172a")
    bars = ax.bar(labels, values, color=colors, width=0.55)
    ax.set_title("Alerts by Severity", color="#f8fafc", fontsize=11, pad=10)
    ax.set_ylabel("Count", color="#cbd5e1")
    ax.tick_params(colors="#cbd5e1")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(axis="y", color="#334155", linestyle="--", linewidth=0.6, alpha=0.6)

    for bar, val in zip(bars, values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.3,
            str(val),
            ha="center",
            va="bottom",
            color="#e2e8f0",
            fontsize=9,
        )

    fig.tight_layout()
    fig.savefig(output_path, dpi=140, facecolor=fig.get_facecolor())
    plt.close(fig)
    return output_path


def _plot_alerts_timeline(
    alerts: Sequence[SecurityAlert],
    output_path: Path,
) -> Path | None:
    """Create a dark-themed daily timeline chart of triggered alerts."""
    if not alerts:
        return None

    dates = pd.to_datetime([alert.detection_time for alert in alerts], utc=True).floor("D")
    daily_counts = pd.Series(dates).value_counts().sort_index()

    fig, ax = plt.subplots(figsize=(6.4, 3.6), facecolor="#1e293b")
    ax.set_facecolor("#0f172a")
    x_labels = [dt.strftime("%Y-%m-%d") for dt in daily_counts.index]
    ax.plot(x_labels, daily_counts.values, marker="o", color="#38bdf8", linewidth=2)
    ax.fill_between(range(len(x_labels)), daily_counts.values, color="#38bdf8", alpha=0.15)
    ax.set_title("Daily Alert Timeline", color="#f8fafc", fontsize=11, pad=10)
    ax.set_ylabel("Alerts", color="#cbd5e1")
    ax.tick_params(axis="x", rotation=35, colors="#cbd5e1", labelsize=8)
    ax.tick_params(axis="y", colors="#cbd5e1")
    for spine in ax.spines.values():
        spine.set_color("#334155")
    ax.grid(True, color="#334155", linestyle="--", linewidth=0.6, alpha=0.6)

    fig.tight_layout()
    fig.savefig(output_path, dpi=140, facecolor=fig.get_facecolor())
    plt.close(fig)
    return output_path


def _format_time(value: Any) -> str:
    return pd.Timestamp(value).strftime("%Y-%m-%d %H:%M")


def _format_evidence(evidence: dict[str, Any]) -> str:
    """Turn alert evidence into a short readable line."""
    parts = []
    for key, value in evidence.items():
        text = ", ".join(map(str, value)) if isinstance(value, (list, tuple)) else str(value)
        parts.append(f"{key.replace('_', ' ')}: {text}")
    return " · ".join(parts)


def _group_minor_alerts(alerts: Sequence[SecurityAlert]) -> list[dict[str, Any]]:
    """Collapse lower-priority alerts to one row per account and rule."""
    grouped: dict[tuple[str, str], list[SecurityAlert]] = {}
    for alert in alerts:
        grouped.setdefault((alert.account, alert.rule_name), []).append(alert)

    rows = [
        {
            "account": account,
            "rule_name": rule_name,
            "severity": group[0].severity,
            "count": len(group),
            "last_seen": _format_time(max(pd.Timestamp(a.detection_time) for a in group)),
        }
        for (account, rule_name), group in grouped.items()
    ]
    rows.sort(key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), -r["count"], r["account"]))
    return rows


def _group_anomalies(anomalies: pd.DataFrame) -> list[dict[str, Any]]:
    """Collapse model anomalies to one row per account, strongest first."""
    rows = [
        {
            "account": str(account),
            "count": len(group),
            "failures": int(group["failures_count"].sum()),
            "last_seen": _format_time(group["window_start"].max()),
            "score": float(group["anomaly_score"].min()),
        }
        for account, group in anomalies.groupby("account")
    ]
    rows.sort(key=lambda r: (r["score"], -r["count"], r["account"]))
    return rows


def generate_report(
    total_events: int,
    normal_events: int,
    suspicious_events: int,
    alerts: Sequence[SecurityAlert],
    parsing_errors: Sequence[ParsingError] = (),
    evaluation_report: EvaluationReport | None = None,
    anomalies: pd.DataFrame | None = None,
    template_dir: Path = DEFAULT_TEMPLATES_DIR,
    output_dir: Path = DEFAULT_REPORTS_DIR,
    report_filename: str = "security_report.html",
    alerts_csv_filename: str = "security_alerts.csv",
) -> ReportArtifacts:
    """Render an autoescaped HTML security report, Matplotlib charts, and alerts CSV.

    ``anomalies`` holds the model's flagged windows; ``None`` means the model did not run.
    """
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tmpl_dir = Path(template_dir)

    sorted_alerts = sorted(alerts, key=lambda a: (pd.Timestamp(a.detection_time), a.account, a.rule_name))
    alerts_csv_path = export_alerts_csv(sorted_alerts, out_dir / alerts_csv_filename)

    severity_counter = Counter(alert.severity for alert in sorted_alerts)
    severity_counts = {sev: int(severity_counter.get(sev, 0)) for sev in SEVERITY_ORDER}

    severity_chart_path = _plot_severity_distribution(
        severity_counts, out_dir / "severity_distribution.png"
    )
    timeline_chart_path = _plot_alerts_timeline(
        sorted_alerts, out_dir / "alerts_timeline.png"
    )

    urgent = sorted(
        (a for a in sorted_alerts if a.severity in URGENT_SEVERITIES),
        key=lambda a: -SEVERITY_RANK[a.severity],
    )
    minor = [a for a in sorted_alerts if a.severity not in URGENT_SEVERITIES]
    urgent_rows = [
        {
            "detection_time": _format_time(alert.detection_time),
            "account": alert.account,
            "rule_name": alert.rule_name,
            "severity": alert.severity,
            "status": alert.status,
            "evidence_text": _format_evidence(alert.evidence),
            "explanation": alert.explanation,
            "recommended_action": alert.recommended_action,
        }
        for alert in urgent[:MAX_URGENT_ALERTS]
    ]
    minor_rows = _group_minor_alerts(minor)
    anomaly_rows = _group_anomalies(anomalies) if anomalies is not None else []
    skipped_lines = len({err.line_number for err in parsing_errors})

    evaluation_rows = (
        evaluation_report.comparison_table.to_dict(orient="records")
        if evaluation_report is not None
        else []
    )

    env = Environment(
        loader=FileSystemLoader(str(tmpl_dir)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True),
    )
    template = env.get_template("report.html")

    html_content = template.render(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        stats={
            "total_events": total_events,
            "normal_events": normal_events,
            "suspicious_events": suspicious_events,
            "skipped_lines": skipped_lines,
        },
        charts={
            "severity_chart": severity_chart_path.name if severity_chart_path else None,
            "timeline_chart": timeline_chart_path.name if timeline_chart_path else None,
        },
        alerts_csv=alerts_csv_path.name,
        urgent_total=len(urgent),
        urgent_alerts=urgent_rows,
        minor_total=len(minor),
        minor_groups_total=len(minor_rows),
        minor_groups=minor_rows[:MAX_TABLE_ROWS],
        model_ran=anomalies is not None,
        anomalies_total=len(anomalies) if anomalies is not None else 0,
        anomaly_groups_total=len(anomaly_rows),
        anomaly_groups=anomaly_rows[:MAX_TABLE_ROWS],
        parsing_errors_total=len(parsing_errors),
        parsing_errors=parsing_errors[:MAX_TABLE_ROWS],
        evaluation_rows=evaluation_rows,
    )

    html_path = out_dir / report_filename
    html_path.write_text(html_content, encoding="utf-8")

    return ReportArtifacts(
        html_path=html_path,
        alerts_csv_path=alerts_csv_path,
        severity_chart_path=severity_chart_path,
        timeline_chart_path=timeline_chart_path,
    )
