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
from securelog.i18n import TEXT, alert_text, headline, problem_text, rule_name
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
MAX_MAP_DAYS = 31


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


def alerts_to_csv(alerts: Sequence[SecurityAlert]) -> str:
    """Return security alerts as CSV text."""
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
    return pd.DataFrame(rows, columns=columns).to_csv(index=False, lineterminator="\n")


def export_alerts_csv(alerts: Sequence[SecurityAlert], output_path: Path) -> Path:
    """Write security alerts to a structured CSV file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(alerts_to_csv(alerts), encoding="utf-8")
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


def build_activity_map(
    events: pd.DataFrame, urgent: Sequence[SecurityAlert]
) -> dict[str, Any] | None:
    """Count logins per day and hour, and mark hours that have an urgent alert.

    Marked cells hold the alert's position in ``urgent`` so the page can link to it.
    """
    if events.empty:
        return None
    times = pd.to_datetime(events["timestamp_utc"], utc=True)
    counts = times.dt.floor("h").value_counts()
    first_day, last_day = times.min().floor("D"), times.max().floor("D")
    total_days = (last_day - first_day).days + 1
    first_day = max(first_day, last_day - pd.Timedelta(days=MAX_MAP_DAYS - 1))

    alert_at: dict[pd.Timestamp, int] = {}
    for position, alert in enumerate(urgent):
        alert_at.setdefault(pd.Timestamp(alert.detection_time).floor("h"), position)

    # Scale to a typical busy hour so one attack burst does not wash out the rest.
    busy = max(1, int(counts.quantile(0.9)))
    days = []
    for day in pd.date_range(first_day, last_day, freq="D"):
        cells = []
        for hour in range(24):
            moment = day + pd.Timedelta(hours=hour)
            count = int(counts.get(moment, 0))
            level = 0 if count == 0 else min(4, 1 + count * 4 // (busy + 1))
            cells.append(
                {"hour": hour, "count": count, "level": level, "alert": alert_at.get(moment)}
            )
        days.append({"label": day.strftime("%m-%d"), "cells": cells})
    return {"days": days, "shortened": total_days > len(days)}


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


def template_environment(template_dir: Path = DEFAULT_TEMPLATES_DIR) -> Environment:
    """Return the Jinja2 environment with HTML autoescaping always on."""
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True),
    )


def split_by_urgency(
    alerts: Sequence[SecurityAlert],
) -> tuple[list[SecurityAlert], list[SecurityAlert]]:
    """Return (urgent alerts, most severe first; all other alerts), each in time order."""
    ordered = sorted(alerts, key=lambda a: (pd.Timestamp(a.detection_time), a.account, a.rule_name))
    urgent = sorted(
        (a for a in ordered if a.severity in URGENT_SEVERITIES),
        key=lambda a: -SEVERITY_RANK[a.severity],
    )
    return urgent, [a for a in ordered if a.severity not in URGENT_SEVERITIES]


def render_report(
    total_events: int,
    normal_events: int,
    suspicious_events: int,
    alerts: Sequence[SecurityAlert],
    parsing_errors: Sequence[ParsingError] = (),
    evaluation_report: EvaluationReport | None = None,
    anomalies: pd.DataFrame | None = None,
    events: pd.DataFrame | None = None,
    template_dir: Path = DEFAULT_TEMPLATES_DIR,
    lang: str = "en",
    csv_link: str | None = None,
    log_link: str | None = None,
    truth_rows: Sequence[dict[str, Any]] = (),
    false_alarms: int = 0,
    site: bool = False,
) -> str:
    """Render the HTML report.

    ``anomalies`` holds the model's flagged windows; ``None`` means the model did not run.
    ``truth_rows`` compares a practice log with the attacks planted in it.
    ``site`` adds the navigation of the local web app.
    """
    urgent, minor = split_by_urgency(alerts)
    urgent_rows = [
        {
            **alert_text(alert, lang),
            "detection_time": _format_time(alert.detection_time),
            "severity": alert.severity,
        }
        for alert in urgent[:MAX_URGENT_ALERTS]
    ]
    minor_rows = _group_minor_alerts(minor)
    for row in minor_rows:
        row["rule_name"] = rule_name(row["rule_name"], lang)
    anomaly_rows = _group_anomalies(anomalies) if anomalies is not None else []

    return template_environment(template_dir).get_template("report.html").render(
        t=TEXT[lang],
        lang=lang,
        site=site,
        title=TEXT[lang]["report_title"],
        headline=headline(len(urgent), lang),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        stats={
            "total_events": total_events,
            "normal_events": normal_events,
            "suspicious_events": suspicious_events,
            "skipped_lines": len({err.line_number for err in parsing_errors}),
        },
        activity=(
            build_activity_map(events, urgent[:MAX_URGENT_ALERTS]) if events is not None else None
        ),
        csv_link=csv_link,
        log_link=log_link,
        truth_rows=truth_rows,
        false_alarms=false_alarms,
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
        parsing_errors=[
            {
                "line_number": err.line_number,
                "field": err.field,
                "value": err.value,
                "message": problem_text(err, lang),
            }
            for err in parsing_errors[:MAX_TABLE_ROWS]
        ],
        evaluation_rows=(
            evaluation_report.comparison_table.to_dict(orient="records")
            if evaluation_report is not None
            else []
        ),
    )


def generate_report(
    total_events: int,
    normal_events: int,
    suspicious_events: int,
    alerts: Sequence[SecurityAlert],
    parsing_errors: Sequence[ParsingError] = (),
    evaluation_report: EvaluationReport | None = None,
    anomalies: pd.DataFrame | None = None,
    events: pd.DataFrame | None = None,
    template_dir: Path = DEFAULT_TEMPLATES_DIR,
    output_dir: Path = DEFAULT_REPORTS_DIR,
    report_filename: str = "security_report.html",
    alerts_csv_filename: str = "security_alerts.csv",
    lang: str = "en",
) -> ReportArtifacts:
    """Write the HTML report, PNG charts, and alerts CSV to ``output_dir``."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    ordered = sorted(alerts, key=lambda a: (pd.Timestamp(a.detection_time), a.account, a.rule_name))
    alerts_csv_path = export_alerts_csv(ordered, out_dir / alerts_csv_filename)
    counts = Counter(alert.severity for alert in ordered)
    severity_chart_path = _plot_severity_distribution(
        {sev: counts.get(sev, 0) for sev in SEVERITY_ORDER}, out_dir / "severity_distribution.png"
    )
    timeline_chart_path = _plot_alerts_timeline(ordered, out_dir / "alerts_timeline.png")

    html_path = out_dir / report_filename
    html_path.write_text(
        render_report(
            total_events=total_events,
            normal_events=normal_events,
            suspicious_events=suspicious_events,
            alerts=alerts,
            parsing_errors=parsing_errors,
            evaluation_report=evaluation_report,
            anomalies=anomalies,
            events=events,
            template_dir=template_dir,
            lang=lang,
            csv_link=alerts_csv_path.name,
        ),
        encoding="utf-8",
    )
    return ReportArtifacts(
        html_path=html_path,
        alerts_csv_path=alerts_csv_path,
        severity_chart_path=severity_chart_path,
        timeline_chart_path=timeline_chart_path,
    )
