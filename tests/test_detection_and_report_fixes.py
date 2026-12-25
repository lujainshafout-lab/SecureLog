"""Regression tests for sliding-window detection, spraying, and the simplified report."""

from pathlib import Path

import pandas as pd
import pytest

from securelog import report as report_module
from securelog.cli import EXIT_OK, main
from securelog.generator import generate_datasets, generate_logs
from securelog.parser import parse_logs
from securelog.report import export_alerts_csv, generate_report
from securelog.rules import SecurityAlert, detect_alerts
from securelog.timezones import off_hours_mask


def _events(rows: list[tuple[str, str, str, str]]) -> pd.DataFrame:
    """Build events from (time on 2026-01-05, account, source_ip, outcome)."""
    return pd.DataFrame(
        [
            {
                "event_id": f"E{i:04d}",
                "timestamp_utc": f"2026-01-05T{time}Z",
                "account": account,
                "source_ip": ip,
                "country": "SA",
                "outcome": outcome,
            }
            for i, (time, account, ip, outcome) in enumerate(rows)
        ]
    )


def _alert(account: str, severity: str, minute: int = 0) -> SecurityAlert:
    return SecurityAlert(
        account=account,
        detection_time=pd.Timestamp("2026-01-05T10:00:00Z") + pd.Timedelta(minutes=minute),
        rule_name="Rule",
        severity=severity,
        status="Needs Review",
        evidence={"count": 1},
        explanation="why",
        recommended_action="act",
    )


def _html(tmp_path: Path, **kwargs) -> str:
    args = {"total_events": 1, "normal_events": 0, "suspicious_events": 1, "alerts": []}
    artifacts = generate_report(**{**args, **kwargs}, output_dir=tmp_path)
    return artifacts.html_path.read_text(encoding="utf-8")


def test_brute_force_across_window_boundary_is_one_alert() -> None:
    rows = [(f"10:09:{48 + i}", "bob", "192.0.2.1", "FAILED") for i in range(6)]
    rows += [(f"10:10:0{i}", "bob", "192.0.2.1", "FAILED") for i in range(6)]
    alerts = detect_alerts(_events(rows))
    assert [a.rule_name for a in alerts] == ["Brute Force"]
    assert alerts[0].evidence["failures_count"] == 12
    assert len(alerts[0].event_ids) == 12


def test_failures_spread_beyond_ten_minutes_do_not_alert() -> None:
    rows = [(f"10:{i * 2:02d}:00", "bob", "192.0.2.1", "FAILED") for i in range(12)]
    assert detect_alerts(_events(rows)) == []


def test_success_must_follow_failures() -> None:
    failures = [(f"10:01:0{i}", "bob", "192.0.2.1", "FAILED") for i in range(5)]
    before = [("10:00:00", "bob", "192.0.2.1", "SUCCESS")] + failures
    after = failures + [("10:02:00", "bob", "192.0.2.1", "SUCCESS")]
    assert detect_alerts(_events(before)) == []
    assert [a.rule_name for a in detect_alerts(_events(after))] == [
        "Successful Login After Failures"
    ]


@pytest.mark.parametrize(("accounts", "expected"), [(4, 0), (5, 1), (20, 1)])
def test_password_spraying_threshold(accounts: int, expected: int) -> None:
    rows = [(f"10:0{i // 6}:{i % 6}0", f"u{i}", "203.0.113.9", "FAILED") for i in range(accounts)]
    alerts = detect_alerts(_events(rows))
    assert len(alerts) == expected
    if expected:
        assert alerts[0].rule_name == "Password Spraying"
        assert alerts[0].evidence["source_ip"] == "203.0.113.9"
        assert alerts[0].evidence["targeted_accounts"] == accounts


def test_generated_attacks_are_detected() -> None:
    """Every generated attack event is covered by an alert more serious than LOW."""
    events, truth = generate_datasets(seed=42)
    flagged = {i for a in detect_alerts(events) if a.severity != "LOW" for i in a.event_ids}
    attacks = truth[truth["is_attack"]]
    assert set(attacks["event_id"]) <= flagged


def test_generated_file_and_excel_bom_are_accepted(tmp_path: Path) -> None:
    raw = tmp_path / "raw.csv"
    generate_logs(raw_output_path=raw, ground_truth_output_path=tmp_path / "gt.csv")
    assert parse_logs(raw).invalid_rows == 0

    excel = tmp_path / "excel.csv"
    excel.write_bytes(b"\xef\xbb\xbf" + raw.read_bytes())
    assert parse_logs(excel).valid_rows == parse_logs(raw).valid_rows


@pytest.mark.parametrize("account", ["=1+1", "+1", "-1", "@SUM(A1)"])
def test_csv_export_neutralizes_formulas(tmp_path: Path, account: str) -> None:
    path = export_alerts_csv([_alert(account, "LOW")], tmp_path / "a.csv")
    assert pd.read_csv(path).loc[0, "account"] == f"'{account}"


def test_late_urgent_alert_is_shown_first(tmp_path: Path) -> None:
    """An urgent alert after 150 minor ones must not be cut from the page."""
    alerts = [_alert(f"low{i}", "LOW", i) for i in range(150)] + [_alert("victim", "HIGH", 999)]
    html = _html(tmp_path, alerts=alerts)
    assert "1 alert needs attention now" in html
    assert "victim" in html
    assert "Showing 100 of 150 rows" in html


def test_shortened_urgent_list_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(report_module, "MAX_URGENT_ALERTS", 1)
    html = _html(tmp_path, alerts=[_alert("milder_case", "HIGH"), _alert("worst", "CRITICAL", 5)])
    assert "worst" in html and "milder_case" not in html
    assert "Showing 1 of 2" in html


def test_model_results_shown_or_marked_not_run(tmp_path: Path) -> None:
    assert "not run" in _html(tmp_path)
    anomalies = pd.DataFrame(
        {
            "account": ["odd_user"],
            "window_start": [pd.Timestamp("2026-01-05T10:00:00Z")],
            "failures_count": [1],
            "anomaly_score": [-0.7],
        }
    )
    html = _html(tmp_path, anomalies=anomalies)
    assert "odd_user" in html and "No urgent alerts" in html


def test_cli_full_run_reports_urgent_alerts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = tmp_path / "raw.csv"
    generate_logs(raw_output_path=raw, ground_truth_output_path=tmp_path / "gt.csv")
    model = tmp_path / "none.joblib"
    assert main(["analyze", "--input", str(raw), "--out", str(tmp_path), "--model", str(model)]) == EXIT_OK
    html = (tmp_path / "security_report.html").read_text(encoding="utf-8")
    assert "Password Spraying" in html
    capsys.readouterr()


def _travel_events(second_time: str, second_outcome: str) -> pd.DataFrame:
    events = _events(
        [
            ("10:00:00", "bob", "192.0.2.1", "SUCCESS"),
            (second_time, "bob", "203.0.113.9", second_outcome),
        ]
    )
    events.loc[1, "country"] = "GB"
    return events


@pytest.mark.parametrize(
    ("second_time", "second_outcome", "expected"),
    [
        ("10:14:00", "SUCCESS", ["Impossible Travel"]),
        ("10:59:59", "SUCCESS", ["Impossible Travel"]),
        ("11:00:00", "SUCCESS", []),
        ("10:05:00", "FAILED", []),
    ],
)
def test_impossible_travel(second_time: str, second_outcome: str, expected: list[str]) -> None:
    """Only successful logins from two countries within an hour count as travel."""
    alerts = detect_alerts(_travel_events(second_time, second_outcome))
    assert [a.rule_name for a in alerts] == expected
    if expected:
        assert alerts[0].evidence["countries"] == ["SA", "GB"]


def test_spraying_does_not_raise_travel_alerts() -> None:
    events, truth = generate_datasets(seed=42)
    travel = {a.account for a in detect_alerts(events) if a.rule_name == "Impossible Travel"}
    joined = events.merge(truth, on="event_id")
    real = joined[(joined["is_attack"]) & (joined["outcome"] == "SUCCESS")]
    assert travel <= set(real["account"])


@pytest.mark.parametrize(
    ("time_utc", "country", "expected"),
    [
        ("2026-01-05T03:30:00Z", "SG", False),  # 11:30 in Singapore
        ("2026-01-05T15:00:00Z", "SG", True),  # 23:00 in Singapore
        ("2026-01-05T23:00:00Z", "US", False),  # 15:00 in Los Angeles
        ("2026-01-05T08:00:00Z", "US", True),  # Night in every US zone
        ("2026-01-05T06:30:00Z", "GB", True),  # Winter: 06:30
        ("2026-07-05T06:30:00Z", "GB", False),  # Summer time: 07:30
        ("2026-01-05T01:15:00Z", "NP", False),  # Exactly 07:00 at UTC+5:45
        ("2026-01-05T01:14:00Z", "NP", True),
        ("2026-01-05T06:30:00Z", "ZZ", True),  # Unknown country uses UTC
    ],
)
def test_off_hours_use_local_time(time_utc: str, country: str, expected: bool) -> None:
    times = pd.Series(pd.to_datetime([time_utc], utc=True))
    assert bool(off_hours_mask(times, pd.Series([country])).iloc[0]) is expected
