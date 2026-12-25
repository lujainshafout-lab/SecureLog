"""Authentication log parser and validator for SecureLog AI."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
from pathlib import Path

import pandas as pd

REQUIRED_COLUMNS = (
    "event_id",
    "timestamp_utc",
    "account",
    "source_ip",
    "country",
    "outcome",
)
ALLOWED_OUTCOMES = frozenset({"SUCCESS", "FAILED"})
DEFAULT_MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB


@dataclass(frozen=True)
class ParsingError:
    """Represents a single validation or structural error in a CSV log file."""

    line_number: int
    field: str
    value: str
    message: str


@dataclass
class ParseResult:
    """Structured result returned by the authentication log parser."""

    valid_events: pd.DataFrame
    parsing_errors: list[ParsingError]
    total_rows: int
    valid_rows: int
    invalid_rows: int


def _validate_event_id(value: str) -> str | None:
    if not value or any(ch.isspace() for ch in value):
        return "event_id must be a non-empty string without whitespace."
    return None


def _validate_timestamp_utc(value: str) -> tuple[pd.Timestamp | None, str | None]:
    if not value:
        return None, "timestamp_utc must not be empty."
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None, "timestamp_utc must be a valid ISO-8601 timestamp."
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return pd.Timestamp(parsed), None


def _validate_account(value: str) -> str | None:
    if not value or any(ch.isspace() for ch in value):
        return "account must be a non-empty string without whitespace."
    return None


def _validate_source_ip(value: str) -> str | None:
    if not value:
        return "source_ip must not be empty."
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return "source_ip must be a valid IPv4 or IPv6 address."
    return None


def _validate_country(value: str) -> str | None:
    if len(value) != 2 or not value.isalpha() or not value.isupper():
        return "country must be a 2-letter uppercase ISO country code."
    return None


def _validate_outcome(value: str) -> str | None:
    if value not in ALLOWED_OUTCOMES:
        return "outcome must be either 'SUCCESS' or 'FAILED'."
    return None


def _validate_row(
    row_map: dict[str, str],
    line_number: int,
) -> tuple[dict[str, object] | None, list[ParsingError]]:
    """Validate all required fields of a single CSV row."""
    errors: list[ParsingError] = []

    event_id = row_map["event_id"].strip()
    timestamp_raw = row_map["timestamp_utc"].strip()
    account = row_map["account"].strip()
    source_ip = row_map["source_ip"].strip()
    country = row_map["country"].strip()
    outcome = row_map["outcome"].strip()

    if err := _validate_event_id(event_id):
        errors.append(ParsingError(line_number, "event_id", event_id, err))

    parsed_ts, ts_err = _validate_timestamp_utc(timestamp_raw)
    if ts_err:
        errors.append(ParsingError(line_number, "timestamp_utc", timestamp_raw, ts_err))

    if err := _validate_account(account):
        errors.append(ParsingError(line_number, "account", account, err))

    if err := _validate_source_ip(source_ip):
        errors.append(ParsingError(line_number, "source_ip", source_ip, err))

    if err := _validate_country(country):
        errors.append(ParsingError(line_number, "country", country, err))

    if err := _validate_outcome(outcome):
        errors.append(ParsingError(line_number, "outcome", outcome, err))

    if errors:
        return None, errors

    return {
        "event_id": event_id,
        "timestamp_utc": parsed_ts,
        "account": account,
        "source_ip": source_ip,
        "country": country,
        "outcome": outcome,
    }, []


def _empty_events_frame() -> pd.DataFrame:
    return pd.DataFrame(columns=list(REQUIRED_COLUMNS))


def parse_logs(
    input_path: Path,
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES,
) -> ParseResult:
    """Read and validate authentication logs from a CSV file without modifying it."""
    path = Path(input_path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")
    if max_file_size_bytes <= 0:
        raise ValueError("max_file_size_bytes must be a positive integer.")

    file_size = path.stat().st_size
    if file_size > max_file_size_bytes:
        raise ValueError(
            f"Input file size ({file_size} bytes) exceeds the maximum allowed limit "
            f"of {max_file_size_bytes} bytes."
        )

    errors: list[ParsingError] = []
    valid_records: list[dict[str, object]] = []
    seen_event_ids: set[str] = set()
    total_rows = 0
    invalid_rows = 0

    # utf-8-sig also accepts the byte-order mark Excel adds to "CSV UTF-8" files.
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)

        if header is None:
            errors.append(
                ParsingError(
                    line_number=1,
                    field="file",
                    value="",
                    message="CSV file is empty.",
                )
            )
            return ParseResult(
                valid_events=_empty_events_frame(),
                parsing_errors=errors,
                total_rows=0,
                valid_rows=0,
                invalid_rows=0,
            )

        normalized_header = [col.strip() for col in header]
        missing_columns = [col for col in REQUIRED_COLUMNS if col not in normalized_header]
        if missing_columns:
            errors.append(
                ParsingError(
                    line_number=1,
                    field="header",
                    value=",".join(normalized_header),
                    message=f"Missing required columns: {', '.join(missing_columns)}",
                )
            )
            return ParseResult(
                valid_events=_empty_events_frame(),
                parsing_errors=errors,
                total_rows=0,
                valid_rows=0,
                invalid_rows=0,
            )

        column_indices = {col: normalized_header.index(col) for col in REQUIRED_COLUMNS}

        for row in reader:
            line_number = reader.line_num
            total_rows += 1

            if len(row) != len(normalized_header):
                invalid_rows += 1
                errors.append(
                    ParsingError(
                        line_number=line_number,
                        field="row",
                        value=",".join(row),
                        message=(
                            f"Expected {len(normalized_header)} columns, "
                            f"found {len(row)}."
                        ),
                    )
                )
                continue

            row_map = {col: row[idx] for col, idx in column_indices.items()}
            validated, row_errors = _validate_row(row_map, line_number)
            if row_errors:
                invalid_rows += 1
                errors.extend(row_errors)
            elif validated is not None:
                event_id = str(validated["event_id"])
                if event_id in seen_event_ids:
                    invalid_rows += 1
                    errors.append(
                        ParsingError(
                            line_number=line_number,
                            field="event_id",
                            value=event_id,
                            message=f"Duplicate event_id '{event_id}'.",
                        )
                    )
                else:
                    seen_event_ids.add(event_id)
                    valid_records.append(validated)

    valid_events = pd.DataFrame(valid_records, columns=list(REQUIRED_COLUMNS))
    return ParseResult(
        valid_events=valid_events,
        parsing_errors=errors,
        total_rows=total_rows,
        valid_rows=len(valid_records),
        invalid_rows=invalid_rows,
    )
