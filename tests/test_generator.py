"""Tests for the synthetic authentication log generator."""

import ipaddress
from pathlib import Path

import pandas as pd

from securelog.generator import (
    DOC_NETWORKS,
    EVENT_COLUMNS,
    GROUND_TRUTH_COLUMNS,
    generate_datasets,
    generate_logs,
)


def test_schemas_and_separation() -> None:
    """Events and ground truth must have exact schemas with no label leakage."""
    events_df, gt_df = generate_datasets(num_days=14, num_accounts=50, seed=42)

    assert list(events_df.columns) == EVENT_COLUMNS
    assert "is_attack" not in events_df.columns
    assert "scenario" not in events_df.columns

    assert list(gt_df.columns) == GROUND_TRUTH_COLUMNS
    assert len(events_df) == len(gt_df)
    assert (events_df["event_id"] == gt_df["event_id"]).all()
    assert events_df["event_id"].is_unique


def test_account_count_and_time_span() -> None:
    """Generated data must cover 50 accounts across 14 days."""
    events_df, _ = generate_datasets(num_days=14, num_accounts=50, seed=42)

    assert events_df["account"].nunique() == 50
    timestamps = pd.to_datetime(events_df["timestamp_utc"], utc=True)
    span_days = (timestamps.max() - timestamps.min()).total_seconds() / 86400
    assert 13.0 <= span_days <= 14.5
    assert timestamps.is_monotonic_increasing


def test_documentation_ips_only() -> None:
    """Every source_ip must belong to RFC 5737 documentation ranges."""
    events_df, _ = generate_datasets(num_days=14, num_accounts=50, seed=42)

    for raw_ip in events_df["source_ip"].unique():
        addr = ipaddress.IPv4Address(raw_ip)
        assert any(addr in net for net in DOC_NETWORKS), f"Non-documentation IP found: {raw_ip}"


def test_reproducibility_with_fixed_seed() -> None:
    """Running with the same seed must produce identical datasets."""
    events_a, gt_a = generate_datasets(seed=42)
    events_b, gt_b = generate_datasets(seed=42)

    pd.testing.assert_frame_equal(events_a, events_b)
    pd.testing.assert_frame_equal(gt_a, gt_b)


def test_scenarios_and_ground_truth_labels() -> None:
    """All four attack scenarios and normal traffic must be present and accurately labeled."""
    events_df, gt_df = generate_datasets(num_days=14, num_accounts=50, seed=42)

    expected_scenarios = {
        "normal",
        "brute_force",
        "password_spraying",
        "impossible_travel",
        "success_after_failures",
    }
    assert set(gt_df["scenario"].unique()) == expected_scenarios

    normal_mask = gt_df["scenario"] == "normal"
    assert (gt_df.loc[normal_mask, "is_attack"] == False).all()  # noqa: E712
    assert (gt_df.loc[~normal_mask, "is_attack"] == True).all()  # noqa: E712

    assert set(events_df["outcome"].unique()) == {"SUCCESS", "FAILED"}


def test_generate_logs_writes_csv_files(tmp_path: Path) -> None:
    """generate_logs must write separate raw and ground truth CSV files."""
    raw_file = tmp_path / "raw" / "auth_logs.csv"
    gt_file = tmp_path / "ground_truth" / "auth_ground_truth.csv"

    summary = generate_logs(
        raw_output_path=raw_file,
        ground_truth_output_path=gt_file,
        num_days=14,
        num_accounts=50,
        seed=42,
    )

    assert raw_file.is_file()
    assert gt_file.is_file()
    assert summary["total_events"] == summary["normal_events"] + summary["attack_events"]
    assert summary["normal_events"] > 0
    assert summary["attack_events"] > 0

    loaded_events = pd.read_csv(raw_file)
    loaded_gt = pd.read_csv(gt_file)
    assert list(loaded_events.columns) == EVENT_COLUMNS
    assert list(loaded_gt.columns) == GROUND_TRUTH_COLUMNS
