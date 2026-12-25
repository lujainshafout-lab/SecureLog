"""Tests for the SecureLog AI CLI (`python -m securelog analyze`)."""

from pathlib import Path

import pytest

from securelog.cli import (
    EXIT_FILE_NOT_FOUND,
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_REPORT_FAILED,
    main,
)


def _write_csv(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_cli_missing_input_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Missing input file returns EXIT_FILE_NOT_FOUND with a clear error."""
    code = main(["analyze", "--input", str(tmp_path / "missing.csv"), "--out", str(tmp_path)])
    captured = capsys.readouterr()

    assert code == EXIT_FILE_NOT_FOUND
    assert "Input file not found" in captured.out


def test_cli_empty_input_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Empty input file returns EXIT_INVALID_INPUT with a clear error."""
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("", encoding="utf-8")

    code = main(["analyze", "--input", str(empty_file), "--out", str(tmp_path)])
    captured = capsys.readouterr()

    assert code == EXIT_INVALID_INPUT
    assert "empty" in captured.out.lower()


def test_cli_invalid_header_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Missing required columns returns EXIT_INVALID_INPUT."""
    bad_file = tmp_path / "bad.csv"
    _write_csv(bad_file, ["event_id,account", "EVT-1,user_001"])

    code = main(["analyze", "--input", str(bad_file), "--out", str(tmp_path)])
    captured = capsys.readouterr()

    assert code == EXIT_INVALID_INPUT
    assert "invalid" in captured.out.lower()


def test_cli_corrupted_rows_continue_and_missing_model_warns(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Corrupted rows and missing model warn without stopping valid analysis."""
    events_file = tmp_path / "events.csv"
    _write_csv(
        events_file,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            "EVT-001,2026-01-05T09:00:00Z,user_001,192.0.2.10,SA,SUCCESS",
            "EVT-002,bad-timestamp,user_002,999.9.9.9,XX,ERROR",
            "EVT-003,2026-01-05T23:00:00Z,user_001,192.0.2.10,SA,FAILED",
        ],
    )
    out_dir = tmp_path / "reports"
    missing_model = tmp_path / "no_model.joblib"

    code = main(
        [
            "analyze",
            "--input",
            str(events_file),
            "--out",
            str(out_dir),
            "--model",
            str(missing_model),
        ]
    )
    captured = capsys.readouterr()

    assert code == EXIT_OK
    assert "Skipped 1 corrupted row(s)" in captured.out
    assert "Trained model not found" in captured.out
    assert (out_dir / "security_report.html").is_file()
    assert (out_dir / "security_alerts.csv").is_file()


def test_cli_report_generation_failure_returns_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Missing template directory triggers EXIT_REPORT_FAILED."""
    events_file = tmp_path / "events.csv"
    _write_csv(
        events_file,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            "EVT-001,2026-01-05T09:00:00Z,user_001,192.0.2.10,SA,SUCCESS",
        ],
    )

    code = main(
        [
            "analyze",
            "--input",
            str(events_file),
            "--out",
            str(tmp_path / "reports"),
            "--model",
            str(tmp_path / "no_model.joblib"),
            "--templates",
            str(tmp_path / "missing_templates"),
        ]
    )
    captured = capsys.readouterr()

    assert code == EXIT_REPORT_FAILED
    assert "Failed to generate report" in captured.out
