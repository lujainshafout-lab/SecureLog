"""Tests for 10-minute feature engineering and rule-based detection."""

import pandas as pd

from securelog.features import FEATURE_COLUMNS, extract_features
from securelog.rules import RuleConfig, SecurityAlert, apply_rules


def _make_events(rows: list[tuple[str, str, str, str, str]]) -> pd.DataFrame:
    """Build an events DataFrame from (timestamp_utc, account, source_ip, country, outcome)."""
    records = [
        {
            "event_id": f"EVT-{idx:04d}",
            "timestamp_utc": ts,
            "account": acct,
            "source_ip": ip,
            "country": country,
            "outcome": outcome,
        }
        for idx, (ts, acct, ip, country, outcome) in enumerate(rows, start=1)
    ]
    return pd.DataFrame(records)


def test_normal_activity_produces_no_alerts() -> None:
    """Normal business-hours logins from a single IP and country trigger zero alerts."""
    events = _make_events(
        [
            ("2026-01-05T09:00:00Z", "user_001", "192.0.2.10", "SA", "SUCCESS"),
            ("2026-01-05T09:05:00Z", "user_001", "192.0.2.10", "SA", "FAILED"),
            ("2026-01-05T09:06:00Z", "user_001", "192.0.2.10", "SA", "SUCCESS"),
        ]
    )

    features = extract_features(events)
    alerts = apply_rules(features)

    assert list(features.columns) == FEATURE_COLUMNS
    assert len(features) == 1
    assert features.loc[0, "failures_count"] == 1
    assert features.loc[0, "successes_count"] == 2
    assert features.loc[0, "distinct_source_ips"] == 1
    assert features.loc[0, "distinct_countries"] == 1
    assert features.loc[0, "off_hours_activity"] == 0
    assert alerts == []


def test_events_are_sorted_before_feature_extraction() -> None:
    """Out-of-order events are sorted chronologically before windowing."""
    events = _make_events(
        [
            ("2026-01-05T10:20:00Z", "user_002", "192.0.2.20", "US", "SUCCESS"),
            ("2026-01-05T10:00:00Z", "user_001", "192.0.2.10", "SA", "SUCCESS"),
        ]
    )

    features = extract_features(events)

    assert list(features["account"]) == ["user_001", "user_002"]
    assert features["window_start"].is_monotonic_increasing


def test_ten_minute_window_boundary() -> None:
    """Fixed windows split a burst at the boundary (detect_alerts covers that case)."""
    # 5 failures at 10:09:xx and 5 failures at 10:10:xx -> two separate windows
    split_rows = [
        (f"2026-01-05T10:09:{10 + i:02d}Z", "user_003", "203.0.113.5", "RU", "FAILED")
        for i in range(5)
    ] + [
        (f"2026-01-05T10:10:{10 + i:02d}Z", "user_003", "203.0.113.5", "RU", "FAILED")
        for i in range(5)
    ]
    split_features = extract_features(_make_events(split_rows))
    split_alerts = apply_rules(split_features)

    assert len(split_features) == 2
    assert all(a.rule_name != "Brute Force" for a in split_alerts)

    # 10 failures inside [10:00:00, 10:09:59] -> single window triggers Brute Force
    same_window_rows = [
        (f"2026-01-05T10:0{i}:00Z", "user_003", "203.0.113.5", "RU", "FAILED")
        for i in range(10)
    ]
    same_features = extract_features(_make_events(same_window_rows))
    same_alerts = apply_rules(same_features)

    assert len(same_features) == 1
    assert any(a.rule_name == "Brute Force" for a in same_alerts)


def test_off_hours_boundaries() -> None:
    """Verify 06:59:59 and 19:00:00 are off-hours while 07:00:00 and 18:59:59 are normal."""
    events = _make_events(
        [
            ("2026-01-05T06:59:59Z", "user_004", "192.0.2.40", "SA", "SUCCESS"),
            ("2026-01-05T07:00:00Z", "user_004", "192.0.2.40", "SA", "SUCCESS"),
            ("2026-01-05T18:59:59Z", "user_004", "192.0.2.40", "SA", "SUCCESS"),
            ("2026-01-05T19:00:00Z", "user_004", "192.0.2.40", "SA", "SUCCESS"),
        ]
    )

    features = extract_features(events)
    off_hours_by_hour = dict(
        zip(features["window_start"].dt.hour, features["off_hours_activity"])
    )

    assert off_hours_by_hour[6] == 1
    assert off_hours_by_hour[7] == 0
    assert off_hours_by_hour[18] == 0
    assert off_hours_by_hour[19] == 1


def test_all_five_rules_and_needs_review_semantics() -> None:
    """All 5 rules emit complete alerts, using Needs Review for ambiguous signals."""
    events = _make_events(
        [
            # Window 1: 10 failures + 1 success + 3 IPs + 2 countries + off-hours (22:00)
            ("2026-01-05T22:01:00Z", "user_010", "203.0.113.10", "RU", "FAILED"),
            ("2026-01-05T22:01:10Z", "user_010", "203.0.113.10", "RU", "FAILED"),
            ("2026-01-05T22:01:20Z", "user_010", "203.0.113.10", "RU", "FAILED"),
            ("2026-01-05T22:01:30Z", "user_010", "203.0.113.10", "RU", "FAILED"),
            ("2026-01-05T22:01:40Z", "user_010", "203.0.113.10", "RU", "FAILED"),
            ("2026-01-05T22:01:50Z", "user_010", "203.0.113.11", "CN", "FAILED"),
            ("2026-01-05T22:02:00Z", "user_010", "203.0.113.11", "CN", "FAILED"),
            ("2026-01-05T22:02:10Z", "user_010", "203.0.113.11", "CN", "FAILED"),
            ("2026-01-05T22:02:20Z", "user_010", "203.0.113.12", "CN", "FAILED"),
            ("2026-01-05T22:02:30Z", "user_010", "203.0.113.12", "CN", "FAILED"),
            ("2026-01-05T22:03:00Z", "user_010", "203.0.113.12", "CN", "SUCCESS"),
        ]
    )

    alerts = apply_rules(extract_features(events))
    by_rule = {alert.rule_name: alert for alert in alerts}

    assert set(by_rule.keys()) == {
        "Brute Force",
        "Successful Login After Failures",
        "Multiple Source IPs",
        "Multiple Countries",
        "Unusual Login Hours",
    }

    for alert in alerts:
        assert isinstance(alert, SecurityAlert)
        assert alert.account == "user_010"
        assert alert.detection_time is not None
        assert alert.severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert alert.evidence
        assert alert.explanation
        assert alert.recommended_action

    assert by_rule["Multiple Source IPs"].status == "Needs Review"
    assert by_rule["Multiple Countries"].status == "Needs Review"
    assert by_rule["Unusual Login Hours"].status == "Needs Review"
    assert by_rule["Brute Force"].status == "Confirmed Threat"
    assert by_rule["Successful Login After Failures"].status == "Confirmed Threat"


def test_configurable_rule_thresholds() -> None:
    """Custom RuleConfig thresholds override default detection limits."""
    events = _make_events(
        [
            (f"2026-01-05T12:0{i}:00Z", "user_020", "198.51.100.10", "SA", "FAILED")
            for i in range(4)
        ]
    )
    features = extract_features(events)

    assert apply_rules(features) == []

    strict_config = RuleConfig(brute_force_failures=4)
    alerts = apply_rules(features, config=strict_config)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "Brute Force"
