"""Isolation Forest anomaly detection model for SecureLog AI."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from securelog import PROJECT_ROOT

DEFAULT_MODEL_PATH = PROJECT_ROOT / "models" / "isolation_forest.joblib"
CUSTOM_MODEL_PATH = PROJECT_ROOT / "models" / "custom.joblib"

MODEL_FEATURE_COLUMNS = (
    "failures_count",
    "successes_count",
    "distinct_source_ips",
    "distinct_countries",
    "off_hours_activity",
)

FORBIDDEN_TRAINING_COLUMNS = frozenset({"scenario", "is_attack"})


@dataclass
class TemporalSplits:
    """Chronological train (days 1-7), validation (days 8-10), and test (days 11-14) splits."""

    train: pd.DataFrame
    validation: pd.DataFrame
    test: pd.DataFrame


@dataclass
class AnomalyModelBundle:
    """Persisted Isolation Forest model and threshold metadata."""

    model: IsolationForest
    feature_columns: tuple[str, ...]
    threshold: float
    random_state: int
    contamination: float


def active_model_path() -> Path:
    """Return the model trained on the user's own log when there is one."""
    return CUSTOM_MODEL_PATH if CUSTOM_MODEL_PATH.is_file() else DEFAULT_MODEL_PATH


def _prepare_feature_matrix(
    features_df: pd.DataFrame,
    feature_columns: tuple[str, ...] = MODEL_FEATURE_COLUMNS,
) -> pd.DataFrame:
    """Extract only numeric behavioral features, excluding any ground-truth labels."""
    missing = [col for col in feature_columns if col not in features_df.columns]
    if missing:
        raise ValueError(f"Missing required model feature columns: {', '.join(missing)}")
    safe_columns = [col for col in feature_columns if col not in FORBIDDEN_TRAINING_COLUMNS]
    return features_df[safe_columns].astype(float)


def split_by_days(features_df: pd.DataFrame) -> TemporalSplits:
    """Split engineered feature windows chronologically without random shuffling.

    - Days 1-7:   Training
    - Days 8-10:  Validation (threshold selection)
    - Days 11-14: Final testing
    """
    if features_df.empty:
        empty = features_df.copy()
        return TemporalSplits(train=empty, validation=empty.copy(), test=empty.copy())

    work = features_df.copy()
    work["window_start"] = pd.to_datetime(work["window_start"], utc=True)
    work = work.sort_values(["window_start", "account"], kind="mergesort").reset_index(drop=True)

    day_one_start = work["window_start"].min().floor("D")
    day_eight_start = day_one_start + pd.Timedelta(days=7)
    day_eleven_start = day_one_start + pd.Timedelta(days=10)

    train_df = work[work["window_start"] < day_eight_start].copy()
    val_df = work[
        (work["window_start"] >= day_eight_start) & (work["window_start"] < day_eleven_start)
    ].copy()
    test_df = work[work["window_start"] >= day_eleven_start].copy()

    return TemporalSplits(train=train_df, validation=val_df, test=test_df)


def select_threshold(validation_scores: np.ndarray, quantile: float = 0.05) -> float:
    """Select anomaly threshold from validation score_samples (lower = more anomalous)."""
    if len(validation_scores) == 0:
        raise ValueError("Cannot select threshold from empty validation scores.")
    if not 0.0 < quantile < 1.0:
        raise ValueError("quantile must be strictly between 0 and 1.")
    return float(np.quantile(validation_scores, quantile))


def train_model(
    features_df: pd.DataFrame,
    output_path: Path | None = DEFAULT_MODEL_PATH,
    random_state: int = 42,
    contamination: float = 0.05,
    threshold_quantile: float = 0.05,
) -> tuple[AnomalyModelBundle, TemporalSplits, dict[str, Any]]:
    """Train IsolationForest on days 1-7, tune threshold on days 8-10, and save with joblib.

    Pass ``output_path=None`` to train without saving.
    """
    splits = split_by_days(features_df)
    if splits.train.empty:
        raise ValueError("Training split (days 1-7) is empty.")
    if splits.validation.empty:
        raise ValueError("Validation split (days 8-10) is empty.")

    x_train = _prepare_feature_matrix(splits.train)
    x_val = _prepare_feature_matrix(splits.validation)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=random_state,
    )
    model.fit(x_train)

    val_scores = model.score_samples(x_val)
    threshold = select_threshold(val_scores, quantile=threshold_quantile)

    bundle = AnomalyModelBundle(
        model=model,
        feature_columns=MODEL_FEATURE_COLUMNS,
        threshold=threshold,
        random_state=random_state,
        contamination=contamination,
    )

    saved_path = save_model(bundle, output_path) if output_path is not None else None
    summary = {
        "model_path": saved_path,
        "train_rows": len(splits.train),
        "validation_rows": len(splits.validation),
        "test_rows": len(splits.test),
        "threshold": threshold,
    }
    return bundle, splits, summary


def save_model(bundle: AnomalyModelBundle, output_path: Path = DEFAULT_MODEL_PATH) -> Path:
    """Persist the trained anomaly model bundle to disk using joblib."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)
    return path


def load_model(model_path: Path = DEFAULT_MODEL_PATH) -> AnomalyModelBundle:
    """Load a persisted AnomalyModelBundle from disk."""
    path = Path(model_path)
    if not path.is_file():
        raise FileNotFoundError(f"Model file not found: {path}")
    bundle = joblib.load(path)
    if not isinstance(bundle, AnomalyModelBundle):
        raise TypeError("Loaded object is not a valid AnomalyModelBundle.")
    return bundle


def predict_anomalies(
    bundle: AnomalyModelBundle,
    features_df: pd.DataFrame,
) -> pd.DataFrame:
    """Score feature windows using Isolation Forest (lower score_samples = more anomalous)."""
    result = features_df.copy()
    if result.empty:
        result["anomaly_score"] = pd.Series(dtype=float)
        result["is_anomaly"] = pd.Series(dtype=bool)
        result["status"] = pd.Series(dtype=str)
        return result

    x_data = _prepare_feature_matrix(result, bundle.feature_columns)
    scores = bundle.model.score_samples(x_data)
    is_anomaly = scores <= bundle.threshold

    result["anomaly_score"] = scores
    result["is_anomaly"] = is_anomaly
    result["status"] = np.where(is_anomaly, "Needs Review (Anomaly)", "Normal")
    return result
