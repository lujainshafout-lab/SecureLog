"""Shared analysis step used by the command line and the local web app."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from securelog.features import extract_features
from securelog.model import load_model, predict_anomalies
from securelog.rules import SecurityAlert, detect_alerts


@dataclass
class AnalysisResult:
    """Rule alerts and model anomalies for one set of valid events."""

    alerts: list[SecurityAlert]
    anomalies: pd.DataFrame | None  # None means the model did not run
    unexplained_anomalies: pd.DataFrame | None
    suspicious_events: int
    window_count: int


def analyze_events(valid_events: pd.DataFrame, model_path: Path) -> AnalysisResult:
    """Run the rules, and the model when its file exists, on validated events."""
    features_df = extract_features(valid_events)
    alerts = detect_alerts(valid_events)

    flagged_ids = {event_id for alert in alerts for event_id in alert.event_ids}
    flagged = valid_events[valid_events["event_id"].isin(flagged_ids)]

    anomalies = unexplained = None
    if Path(model_path).is_file():
        scored = predict_anomalies(load_model(model_path), features_df)
        anomalies = scored[scored["is_anomaly"]]
        # Show only anomalies the rules did not already explain.
        starts = pd.to_datetime(flagged["timestamp_utc"], utc=True).dt.floor("10min")
        flagged_windows = set(zip(flagged["account"], starts))
        keep = [
            key not in flagged_windows
            for key in zip(anomalies["account"], anomalies["window_start"])
        ]
        # An empty plain list would select columns instead of rows.
        unexplained = anomalies.loc[pd.Series(keep, index=anomalies.index, dtype=bool)]

    return AnalysisResult(alerts, anomalies, unexplained, len(flagged), len(features_df))
