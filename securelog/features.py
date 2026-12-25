"""Feature engineering for authentication log events in SecureLog AI."""

from __future__ import annotations

import pandas as pd

from securelog.timezones import off_hours_mask

FEATURE_COLUMNS = [
    "account",
    "window_start",
    "failures_count",
    "successes_count",
    "distinct_source_ips",
    "distinct_countries",
    "off_hours_activity",
]


def _empty_features_frame() -> pd.DataFrame:
    return pd.DataFrame(columns=FEATURE_COLUMNS)


def extract_features(
    df: pd.DataFrame,
    window_minutes: int = 10,
    normal_start_hour: int = 7,
    normal_end_hour: int = 19,
) -> pd.DataFrame:
    """Aggregate sorted authentication events into fixed-size time windows per account.

    Events are sorted chronologically by ``timestamp_utc`` before grouping into
    ``window_minutes`` buckets (default 10 minutes). Normal hours are local to the
    country each login came from.
    """
    if df.empty:
        return _empty_features_frame()

    if window_minutes <= 0:
        raise ValueError("window_minutes must be a positive integer.")

    work = df.copy()
    work["timestamp_utc"] = pd.to_datetime(work["timestamp_utc"], utc=True)
    work = work.sort_values("timestamp_utc", kind="mergesort").reset_index(drop=True)

    normalized_outcome = work["outcome"].astype(str).str.strip().str.upper()
    work["is_failure"] = normalized_outcome.isin({"FAILED", "FAILURE"})
    work["is_success"] = normalized_outcome == "SUCCESS"

    work["is_off_hours"] = off_hours_mask(
        work["timestamp_utc"], work["country"], normal_start_hour, normal_end_hour
    )
    work["window_start"] = work["timestamp_utc"].dt.floor(f"{window_minutes}min")

    grouped = (
        work.groupby(["account", "window_start"], sort=True, as_index=False)
        .agg(
            failures_count=("is_failure", "sum"),
            successes_count=("is_success", "sum"),
            distinct_source_ips=("source_ip", "nunique"),
            distinct_countries=("country", "nunique"),
            off_hours_activity=("is_off_hours", "sum"),
        )
        .sort_values(["window_start", "account"], kind="mergesort")
        .reset_index(drop=True)
    )

    int_columns = [
        "failures_count",
        "successes_count",
        "distinct_source_ips",
        "distinct_countries",
        "off_hours_activity",
    ]
    for col in int_columns:
        grouped[col] = grouped[col].astype(int)

    return grouped[FEATURE_COLUMNS]
