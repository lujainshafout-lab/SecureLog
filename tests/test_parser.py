"""Tests for the authentication log parser."""

from pathlib import Path

import pytest

from securelog.parser import REQUIRED_COLUMNS, ParseResult, parse_logs


def _write_csv(path: Path, lines: list[str]) -> str:
    content = "\n".join(lines) + "\n"
    path.write_text(content, encoding="utf-8")
    return content


def test_parse_valid_logs_and_preserve_original_file(tmp_path: Path) -> None:
    """Valid rows with SUCCESS/FAILED outcomes are parsed without altering the source file."""
    csv_path = tmp_path / "valid.csv"
    original_content = _write_csv(
        csv_path,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            "EVT-001,2026-01-01T08:30:00Z,user_001,192.0.2.10,SA,SUCCESS",
            "EVT-002,2026-01-01T08:31:00Z,user_002,198.51.100.20,US,FAILED",
        ],
    )

    result = parse_logs(csv_path)

    assert isinstance(result, ParseResult)
    assert result.total_rows == 2
    assert result.valid_rows == 2
    assert result.invalid_rows == 0
    assert result.parsing_errors == []
    assert list(result.valid_events.columns) == list(REQUIRED_COLUMNS)
    assert list(result.valid_events["outcome"]) == ["SUCCESS", "FAILED"]
    assert csv_path.read_text(encoding="utf-8") == original_content


def test_empty_file_and_header_only_file(tmp_path: Path) -> None:
    """Empty files report an error; header-only files return zero rows with no errors."""
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("", encoding="utf-8")

    empty_result = parse_logs(empty_file)
    assert empty_result.total_rows == 0
    assert empty_result.valid_rows == 0
    assert empty_result.invalid_rows == 0
    assert len(empty_result.parsing_errors) == 1
    assert empty_result.parsing_errors[0].field == "file"
    assert empty_result.parsing_errors[0].line_number == 1

    header_only = tmp_path / "header_only.csv"
    _write_csv(header_only, ["event_id,timestamp_utc,account,source_ip,country,outcome"])

    header_result = parse_logs(header_only)
    assert header_result.total_rows == 0
    assert header_result.valid_rows == 0
    assert header_result.invalid_rows == 0
    assert header_result.parsing_errors == []


def test_missing_required_columns(tmp_path: Path) -> None:
    """Missing required columns are reported at line 1."""
    csv_path = tmp_path / "missing_cols.csv"
    _write_csv(
        csv_path,
        [
            "event_id,timestamp_utc,account,source_ip",
            "EVT-001,2026-01-01T08:30:00Z,user_001,192.0.2.10",
        ],
    )

    result = parse_logs(csv_path)

    assert result.total_rows == 0
    assert result.valid_rows == 0
    assert len(result.parsing_errors) == 1
    assert result.parsing_errors[0].line_number == 1
    assert result.parsing_errors[0].field == "header"
    assert "country" in result.parsing_errors[0].message
    assert "outcome" in result.parsing_errors[0].message


def test_invalid_rows_record_line_numbers_and_continue(tmp_path: Path) -> None:
    """Corrupted rows are flagged with exact line numbers while valid rows still load."""
    csv_path = tmp_path / "mixed.csv"
    _write_csv(
        csv_path,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            "EVT-001,2026-01-01T08:30:00Z,user_001,192.0.2.10,SA,SUCCESS",
            ",not-a-timestamp,bad account,999.999.999.999,usa,ERROR",
            "EVT-003,2026-01-01T08:35:00Z,user_003,203.0.113.5",
            "EVT-004,2026-01-01T08:40:00Z,user_004,198.51.100.44,GB,FAILED",
        ],
    )

    result = parse_logs(csv_path)

    assert result.total_rows == 4
    assert result.valid_rows == 2
    assert result.invalid_rows == 2
    assert list(result.valid_events["event_id"]) == ["EVT-001", "EVT-004"]

    line_3_fields = {err.field for err in result.parsing_errors if err.line_number == 3}
    assert line_3_fields == {
        "event_id",
        "timestamp_utc",
        "account",
        "source_ip",
        "country",
        "outcome",
    }

    line_4_errors = [err for err in result.parsing_errors if err.line_number == 4]
    assert len(line_4_errors) == 1
    assert line_4_errors[0].field == "row"


def test_outcome_case_sensitivity(tmp_path: Path) -> None:
    """Only exact SUCCESS and FAILED values are accepted for outcome."""
    csv_path = tmp_path / "outcome_case.csv"
    _write_csv(
        csv_path,
        [
            "event_id,timestamp_utc,account,source_ip,country,outcome",
            "EVT-001,2026-01-01T08:30:00Z,user_001,192.0.2.10,SA,success",
            "EVT-002,2026-01-01T08:31:00Z,user_002,192.0.2.11,SA,failure",
        ],
    )

    result = parse_logs(csv_path)

    assert result.total_rows == 2
    assert result.valid_rows == 0
    assert result.invalid_rows == 2
    assert [err.line_number for err in result.parsing_errors] == [2, 3]
    assert all(err.field == "outcome" for err in result.parsing_errors)


def test_missing_file_raises_file_not_found(tmp_path: Path) -> None:
    """Non-existent file paths must raise FileNotFoundError."""
    with pytest.raises(FileNotFoundError):
        parse_logs(tmp_path / "does_not_exist.csv")
