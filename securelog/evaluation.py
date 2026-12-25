"""Evaluation and benchmarking for Rule-Based and Isolation Forest detectors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from securelog.features import extract_features
from securelog.model import AnomalyModelBundle, predict_anomalies, split_by_days, train_model
from securelog.rules import RuleConfig, detect_alerts

ATTACK_SCENARIOS = (
    "brute_force",
    "password_spraying",
    "impossible_travel",
    "success_after_failures",
)


@dataclass(frozen=True)
class DetectorMetrics:
    """Binary classification metrics and confusion matrix for one detector."""

    detector: str
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    confusion_matrix: list[list[int]]


@dataclass
class EvaluationReport:
    """Full comparison report across Rule-Based Detection and Isolation Forest."""

    comparison_table: pd.DataFrame
    scenario_breakdown: pd.DataFrame
    rule_metrics: DetectorMetrics
    model_metrics: DetectorMetrics
    test_windows_count: int
    test_attack_windows: int
    test_normal_windows: int


def evaluate_predictions(
    y_true: Any,
    y_pred: Any,
    detector_name: str = "Detector",
) -> DetectorMetrics:
    """Compute TP, FP, TN, FN, Precision, Recall, F1-Score, and Confusion Matrix."""
    y_true_arr = np.asarray(y_true, dtype=bool)
    y_pred_arr = np.asarray(y_pred, dtype=bool)

    if y_true_arr.shape != y_pred_arr.shape:
        raise ValueError("y_true and y_pred must have the same length and shape.")
    if y_true_arr.size == 0:
        raise ValueError("Cannot evaluate empty prediction arrays.")

    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[False, True])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    precision = float(precision_score(y_true_arr, y_pred_arr, zero_division=0))
    recall = float(recall_score(y_true_arr, y_pred_arr, zero_division=0))
    f1 = float(f1_score(y_true_arr, y_pred_arr, zero_division=0))

    return DetectorMetrics(
        detector=detector_name,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        confusion_matrix=[[tn, fp], [fn, tp]],
    )


def build_window_ground_truth(
    events_df: pd.DataFrame,
    ground_truth_df: pd.DataFrame,
    window_minutes: int = 10,
) -> pd.DataFrame:
    """Aggregate event-level ground truth labels to (account, window_start) windows."""
    merged = events_df[["event_id", "timestamp_utc", "account"]].merge(
        ground_truth_df[["event_id", "scenario", "is_attack"]],
        on="event_id",
        how="inner",
    )
    if len(merged) != len(events_df):
        raise ValueError("Ground truth event_id values do not match events DataFrame.")

    merged["timestamp_utc"] = pd.to_datetime(merged["timestamp_utc"], utc=True)
    merged["window_start"] = merged["timestamp_utc"].dt.floor(f"{window_minutes}min")
    merged["is_attack"] = merged["is_attack"].astype(bool)

    def _collect_attack_scenarios(series: pd.Series) -> tuple[str, ...]:
        attacks = sorted({str(val) for val in series if str(val) != "normal"})
        return tuple(attacks)

    grouped = (
        merged.groupby(["account", "window_start"], sort=True, as_index=False)
        .agg(
            is_attack=("is_attack", "any"),
            attack_scenarios=("scenario", _collect_attack_scenarios),
        )
        .sort_values(["window_start", "account"], kind="mergesort")
        .reset_index(drop=True)
    )
    return grouped


def compare_detectors_on_test_split(
    events_df: pd.DataFrame,
    ground_truth_df: pd.DataFrame,
    bundle: AnomalyModelBundle | None = None,
    rule_config: RuleConfig | None = None,
    window_minutes: int = 10,
) -> EvaluationReport:
    """Evaluate Rule-Based Detection and Isolation Forest on the exact same test windows."""
    features_df = extract_features(events_df, window_minutes=window_minutes)
    splits = split_by_days(features_df)
    if splits.test.empty:
        raise ValueError("Test split (days 11-14) is empty.")

    if bundle is None:
        bundle, _, _ = train_model(features_df, output_path=None)

    test_features = splits.test.copy().reset_index(drop=True)
    window_gt = build_window_ground_truth(
        events_df,
        ground_truth_df,
        window_minutes=window_minutes,
    )

    aligned = test_features.merge(
        window_gt,
        on=["account", "window_start"],
        how="left",
        validate="one_to_one",
    )
    if aligned["is_attack"].isna().any():
        raise ValueError("Missing ground truth labels for one or more test windows.")

    y_true = aligned["is_attack"].astype(bool).to_numpy()

    # 1. Rule-Based Detection on test windows
    alerts = detect_alerts(events_df, config=rule_config)
    flagged_ids = {event_id for alert in alerts for event_id in alert.event_ids}
    flagged_events = events_df[events_df["event_id"].astype(str).isin(flagged_ids)]
    flagged_starts = pd.to_datetime(flagged_events["timestamp_utc"], utc=True).dt.floor(
        f"{window_minutes}min"
    )
    flagged_windows = set(zip(flagged_events["account"].astype(str), flagged_starts))
    y_pred_rules = np.array(
        [
            (str(row.account), pd.Timestamp(row.window_start)) in flagged_windows
            for row in aligned.itertuples(index=False)
        ],
        dtype=bool,
    )

    # 2. Isolation Forest on the exact same test windows
    scored_test = predict_anomalies(bundle, test_features)
    y_pred_model = scored_test["is_anomaly"].astype(bool).to_numpy()

    rule_metrics = evaluate_predictions(y_true, y_pred_rules, detector_name="Rule-Based Detection")
    model_metrics = evaluate_predictions(y_true, y_pred_model, detector_name="Isolation Forest")

    comparison_table = pd.DataFrame(
        [
            {
                "Detector": m.detector,
                "True Positives": m.true_positives,
                "False Positives": m.false_positives,
                "True Negatives": m.true_negatives,
                "False Negatives": m.false_negatives,
                "Precision": round(m.precision, 4),
                "Recall": round(m.recall, 4),
                "F1-Score": round(m.f1_score, 4),
            }
            for m in (rule_metrics, model_metrics)
        ]
    )

    scenario_rows: list[dict[str, Any]] = []
    for scenario in ATTACK_SCENARIOS:
        mask = np.array(
            [scenario in scenarios for scenarios in aligned["attack_scenarios"]],
            dtype=bool,
        )
        total_windows = int(mask.sum())
        rules_detected = int(y_pred_rules[mask].sum()) if total_windows > 0 else 0
        model_detected = int(y_pred_model[mask].sum()) if total_windows > 0 else 0
        scenario_rows.append(
            {
                "Scenario": scenario,
                "Test Windows": total_windows,
                "Rule-Based Detected": rules_detected,
                "Rule-Based Recall": round(rules_detected / total_windows, 4)
                if total_windows > 0
                else None,
                "Isolation Forest Detected": model_detected,
                "Isolation Forest Recall": round(model_detected / total_windows, 4)
                if total_windows > 0
                else None,
            }
        )

    scenario_breakdown = pd.DataFrame(scenario_rows)
    attack_windows = int(y_true.sum())
    normal_windows = int(len(y_true) - attack_windows)

    return EvaluationReport(
        comparison_table=comparison_table,
        scenario_breakdown=scenario_breakdown,
        rule_metrics=rule_metrics,
        model_metrics=model_metrics,
        test_windows_count=len(y_true),
        test_attack_windows=attack_windows,
        test_normal_windows=normal_windows,
    )
