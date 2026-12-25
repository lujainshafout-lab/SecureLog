"""Security and edge-case tests across parser, features, rules, report, and CLI."""

from pathlib import Path

import pandas as pd
import pytest

from securelog.cli import EXIT_INVALID_INPUT, main as cli_main
from securelog.features import extract_features
from securelog.parser import parse_logs
from securelog.report import generate_report
from securelog.rules import apply_rules


def _write_csv(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_file_size_limit_enforced_in_parser_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Files exceeding max_file_size_bytes are rejected by parser and CLI."""
    csv_path = tmp_path / "large.csv"
    _write_csv(
        csv_path,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            "EVT-001,2026-01-05T09:00:00Z,user_001,192.0.2.10,SA,SUCCESS",
        ],
    )

    with pytest.raises(ValueError, match="exceeds the maximum allowed limit"):
        parse_logs(csv_path, max_file_size_bytes=20)

    monkeypatch.setattr("securelog.parser.DEFAULT_MAX_FILE_SIZE_BYTES", 20)
    monkeypatch.setattr(
        "securelog.cli.parse_logs",
        lambda path: parse_logs(path, max_file_size_bytes=20),
    )
    code = cli_main(["analyze", "--input", str(csv_path), "--out", str(tmp_path / "out")])
    captured = capsys.readouterr()

    assert code == EXIT_INVALID_INPUT
    assert "exceeds the maximum allowed limit" in captured.out


def test_duplicate_event_id_flagged_and_skipped(tmp_path: Path) -> None:
    """Duplicate event_id values are recorded as parsing errors while valid rows continue."""
    csv_path = tmp_path / "duplicates.csv"
    _write_csv(
        csv_path,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            "EVT-001,2026-01-05T09:00:00Z,user_001,192.0.2.10,SA,SUCCESS",
            "EVT-001,2026-01-05T09:01:00Z,user_001,192.0.2.10,SA,FAILED",
            "EVT-002,2026-01-05T09:02:00Z,user_002,192.0.2.11,US,SUCCESS",
        ],
    )

    result = parse_logs(csv_path)

    assert result.total_rows == 3
    assert result.valid_rows == 2
    assert result.invalid_rows == 1
    assert list(result.valid_events["event_id"]) == ["EVT-001", "EVT-002"]
    assert len(result.parsing_errors) == 1
    assert result.parsing_errors[0].line_number == 3
    assert result.parsing_errors[0].field == "event_id"
    assert "Duplicate event_id" in result.parsing_errors[0].message


def test_unordered_timestamps_produce_identical_features_and_alerts(tmp_path: Path) -> None:
    """Chronologically shuffled logs must yield the exact same features and alerts."""
    ordered_rows = [
        "event_id,timestamp_utc,account,source_ip,country,outcome",
        *[
            f"EVT-{i:03d},2026-01-05T10:{i:02d}:00Z,user_001,203.0.113.5,RU,FAILED"
            for i in range(10)
        ],
        "EVT-010,2026-01-05T10:09:30Z,user_001,203.0.113.5,RU,SUCCESS",
    ]
    unordered_rows = [
        ordered_rows[0],
        *reversed(ordered_rows[1:]),
    ]

    ordered_path = tmp_path / "ordered.csv"
    unordered_path = tmp_path / "unordered.csv"
    _write_csv(ordered_path, ordered_rows)
    _write_csv(unordered_path, unordered_rows)

    ordered_feats = extract_features(parse_logs(ordered_path).valid_events)
    unordered_feats = extract_features(parse_logs(unordered_path).valid_events)

    pd.testing.assert_frame_equal(ordered_feats, unordered_feats)
    assert apply_rules(ordered_feats) == apply_rules(unordered_feats)


def test_end_to_end_html_injection_prevention_from_csv_account(tmp_path: Path) -> None:
    """Script/HTML payloads in CSV account names are rendered safely as escaped text."""
    xss_account = "<script>alert('xss')</script>"
    img_account = "<img src=x onerror=alert(1)>"
    csv_path = tmp_path / "xss_logs.csv"
    _write_csv(
        csv_path,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            f"EVT-001,2026-01-05T23:00:00Z,{xss_account},192.0.2.10,SA,FAILED",
            f"EVT-002,2026-01-05T23:01:00Z,{img_account},192.0.2.11,GB,FAILED",
        ],
    )

    parsed = parse_logs(csv_path)
    features = extract_features(parsed.valid_events)
    alerts = apply_rules(features)

    artifacts = generate_report(
        total_events=parsed.total_rows,
        normal_events=0,
        suspicious_events=parsed.valid_rows,
        alerts=alerts,
        parsing_errors=parsed.parsing_errors,
        output_dir=tmp_path / "reports",
    )

    html = artifacts.html_path.read_text(encoding="utf-8")
    assert "<script>alert('xss')</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html
    assert "&lt;img" in html
