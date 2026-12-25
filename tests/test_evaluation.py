"""Tests for detection evaluation metrics and detector comparison."""

import pandas as pd
import pytest

from securelog.evaluation import (
    ATTACK_SCENARIOS,
    DetectorMetrics,
    EvaluationReport,
    build_window_ground_truth,
    compare_detectors_on_test_split,
    evaluate_predictions,
)
from securelog.generator import generate_datasets


def test_evaluate_predictions_exact_metrics_and_confusion_matrix() -> None:
    """Verify TP, FP, TN, FN, Precision, Recall, F1-Score, and Confusion Matrix."""
    # y_true: [T, T, T, F, F, F]
    # y_pred: [T, T, F, T, F, F] -> TP=2, FN=1, FP=1, TN=2
    y_true = [True, True, True, False, False, False]
    y_pred = [True, True, False, True, False, False]

    metrics = evaluate_predictions(y_true, y_pred, detector_name="TestDetector")

    assert isinstance(metrics, DetectorMetrics)
    assert metrics.detector == "TestDetector"
    assert metrics.true_positives == 2
    assert metrics.false_positives == 1
    assert metrics.true_negatives == 2
    assert metrics.false_negatives == 1
    assert metrics.confusion_matrix == [[2, 1], [1, 2]]
    assert metrics.precision == pytest.approx(2 / 3)
    assert metrics.recall == pytest.approx(2 / 3)
    assert metrics.f1_score == pytest.approx(2 / 3)


def test_evaluate_predictions_zero_division_and_validation() -> None:
    """Zero positive predictions yield 0.0 metrics; invalid shapes raise ValueError."""
    metrics = evaluate_predictions([False, True], [False, False], detector_name="EmptyPred")
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1_score == 0.0
    assert metrics.confusion_matrix == [[1, 0], [1, 0]]

    with pytest.raises(ValueError):
        evaluate_predictions([True, False], [True])

    with pytest.raises(ValueError):
        evaluate_predictions([], [])


def test_build_window_ground_truth_aggregates_scenarios() -> None:
    """Window ground truth marks a window as attack if any event inside it is an attack."""
    events = pd.DataFrame(
        [
            {
                "event_id": "EVT-1",
                "timestamp_utc": "2026-01-11T10:01:00Z",
                "account": "user_001",
            },
            {
                "event_id": "EVT-2",
                "timestamp_utc": "2026-01-11T10:05:00Z",
                "account": "user_001",
            },
            {
                "event_id": "EVT-3",
                "timestamp_utc": "2026-01-11T11:02:00Z",
                "account": "user_002",
            },
        ]
    )
    gt = pd.DataFrame(
        [
            {"event_id": "EVT-1", "scenario": "normal", "is_attack": False},
            {"event_id": "EVT-2", "scenario": "impossible_travel", "is_attack": True},
            {"event_id": "EVT-3", "scenario": "normal", "is_attack": False},
        ]
    )

    window_gt = build_window_ground_truth(events, gt, window_minutes=10)

    assert len(window_gt) == 2
    row_1 = window_gt.loc[window_gt["account"] == "user_001"].iloc[0]
    row_2 = window_gt.loc[window_gt["account"] == "user_002"].iloc[0]

    assert bool(row_1["is_attack"]) is True
    assert row_1["attack_scenarios"] == ("impossible_travel",)
    assert bool(row_2["is_attack"]) is False
    assert row_2["attack_scenarios"] == ()


def test_compare_detectors_uses_same_test_windows() -> None:
    """Both detectors are evaluated on identical test windows with valid totals."""
    events_df, gt_df = generate_datasets(num_days=14, num_accounts=50, seed=42)
    report = compare_detectors_on_test_split(events_df, gt_df)

    assert isinstance(report, EvaluationReport)
    assert list(report.comparison_table.columns) == [
        "Detector",
        "True Positives",
        "False Positives",
        "True Negatives",
        "False Negatives",
        "Precision",
        "Recall",
        "F1-Score",
    ]
    assert list(report.comparison_table["Detector"]) == [
        "Rule-Based Detection",
        "Isolation Forest",
    ]

    for metrics in (report.rule_metrics, report.model_metrics):
        total = (
            metrics.true_positives
            + metrics.false_positives
            + metrics.true_negatives
            + metrics.false_negatives
        )
        assert total == report.test_windows_count
        assert metrics.true_positives + metrics.false_negatives == report.test_attack_windows
        assert metrics.true_negatives + metrics.false_positives == report.test_normal_windows

    assert list(report.scenario_breakdown["Scenario"]) == list(ATTACK_SCENARIOS)
