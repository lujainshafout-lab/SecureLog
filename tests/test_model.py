"""Tests for the Isolation Forest anomaly detection model."""

from pathlib import Path

import pandas as pd

from securelog.features import extract_features
from securelog.generator import generate_datasets
from securelog.model import (
    MODEL_FEATURE_COLUMNS,
    AnomalyModelBundle,
    load_model,
    predict_anomalies,
    save_model,
    split_by_days,
    train_model,
)


def _sample_features_14_days() -> pd.DataFrame:
    events_df, _ = generate_datasets(num_days=14, num_accounts=50, seed=42)
    return extract_features(events_df)


def test_chronological_split_has_no_data_leakage() -> None:
    """Train (1-7), validation (8-10), and test (11-14) splits must be strictly disjoint."""
    features = _sample_features_14_days()
    splits = split_by_days(features)

    assert not splits.train.empty
    assert not splits.validation.empty
    assert not splits.test.empty

    assert splits.train["window_start"].max() < splits.validation["window_start"].min()
    assert splits.validation["window_start"].max() < splits.test["window_start"].min()
    assert len(splits.train) + len(splits.validation) + len(splits.test) == len(features)


def test_forbidden_label_columns_excluded_from_training(tmp_path: Path) -> None:
    """scenario and is_attack must never be used as model training features."""
    features = _sample_features_14_days()
    features["scenario"] = "normal"
    features["is_attack"] = False

    bundle, _, _ = train_model(features, output_path=tmp_path / "model.joblib")

    assert "scenario" not in bundle.feature_columns
    assert "is_attack" not in bundle.feature_columns
    assert tuple(bundle.feature_columns) == MODEL_FEATURE_COLUMNS
    assert "scenario" not in bundle.model.feature_names_in_
    assert "is_attack" not in bundle.model.feature_names_in_


def test_train_save_load_and_predict(tmp_path: Path) -> None:
    """Model trains, saves via joblib, loads back, and scores normal vs anomalous windows."""
    features = _sample_features_14_days()
    model_path = tmp_path / "isolation_forest.joblib"

    bundle, splits, summary = train_model(features, output_path=model_path, random_state=42)
    assert model_path.is_file()
    assert summary["train_rows"] == len(splits.train)
    assert summary["validation_rows"] == len(splits.validation)
    assert summary["test_rows"] == len(splits.test)

    # Verify explicit save_model / load_model round-trip
    second_path = tmp_path / "copy.joblib"
    save_model(bundle, second_path)
    loaded = load_model(second_path)
    assert isinstance(loaded, AnomalyModelBundle)
    assert loaded.threshold == bundle.threshold

    # Predict on test split + synthetic extreme anomaly vs normal reference
    probe = pd.DataFrame(
        [
            {
                "account": "user_001",
                "window_start": pd.Timestamp("2026-01-12T10:00:00Z"),
                "failures_count": 0,
                "successes_count": 1,
                "distinct_source_ips": 1,
                "distinct_countries": 1,
                "off_hours_activity": 0,
            },
            {
                "account": "user_099",
                "window_start": pd.Timestamp("2026-01-12T23:30:00Z"),
                "failures_count": 25,
                "successes_count": 1,
                "distinct_source_ips": 5,
                "distinct_countries": 3,
                "off_hours_activity": 26,
            },
        ]
    )

    scored = predict_anomalies(loaded, probe)
    normal_row = scored.iloc[0]
    anomaly_row = scored.iloc[1]

    # Lower score_samples means more anomalous
    assert anomaly_row["anomaly_score"] < normal_row["anomaly_score"]
    assert bool(normal_row["is_anomaly"]) is False
    assert normal_row["status"] == "Normal"
    assert bool(anomaly_row["is_anomaly"]) is True
    assert anomaly_row["status"] == "Needs Review (Anomaly)"
