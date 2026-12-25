"""Configurable rule-based security detection engine for SecureLog AI."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any

import pandas as pd

from securelog.features import extract_features
from securelog.timezones import off_hours_mask

WINDOW_MINUTES = 10


@dataclass(frozen=True)
class RuleConfig:
    """Configurable thresholds for security detection rules."""

    brute_force_failures: int = 10
    success_after_failures: int = 5
    multiple_source_ips: int = 3
    travel_window_minutes: int = 60
    off_hours_events: int = 1
    password_spraying_accounts: int = 5


@dataclass(frozen=True)
class SecurityAlert:
    """Structured security alert emitted by the rule engine."""

    account: str
    detection_time: pd.Timestamp
    rule_name: str
    severity: str
    status: str
    evidence: dict[str, Any]
    explanation: str
    recommended_action: str
    event_ids: tuple[str, ...] = ()


def _evaluate_window_row(row: Any, cfg: RuleConfig) -> list[SecurityAlert]:
    """Evaluate all detection rules against a single aggregated feature window."""
    alerts: list[SecurityAlert] = []
    account = str(row.account)
    detection_time = pd.Timestamp(row.window_start)
    failures = int(row.failures_count)
    successes = int(row.successes_count)
    distinct_ips = int(row.distinct_source_ips)
    off_hours = int(row.off_hours_activity)

    if failures >= cfg.brute_force_failures:
        alerts.append(
            SecurityAlert(
                account=account,
                detection_time=detection_time,
                rule_name="Brute Force",
                severity="HIGH",
                status="Confirmed Threat",
                evidence={
                    "failures_count": failures,
                    "threshold": cfg.brute_force_failures,
                    "distinct_source_ips": distinct_ips,
                },
                explanation=(
                    f"Account '{account}' experienced {failures} failed login attempts "
                    f"within a 10-minute window (threshold: {cfg.brute_force_failures})."
                ),
                recommended_action=(
                    "Temporarily lock or rate-limit the account, block offending source IPs, "
                    "and verify with the account owner."
                ),
            )
        )

    if failures >= cfg.success_after_failures and successes >= 1:
        alerts.append(
            SecurityAlert(
                account=account,
                detection_time=detection_time,
                rule_name="Successful Login After Failures",
                severity="CRITICAL",
                status="Confirmed Threat",
                evidence={
                    "failures_count": failures,
                    "successes_count": successes,
                    "threshold": cfg.success_after_failures,
                },
                explanation=(
                    f"Account '{account}' recorded {successes} successful login(s) "
                    f"after {failures} failed attempts in the same 10-minute window."
                ),
                recommended_action=(
                    "Revoke active sessions immediately, force a password reset, "
                    "and enforce MFA verification."
                ),
            )
        )

    if distinct_ips >= cfg.multiple_source_ips:
        alerts.append(
            SecurityAlert(
                account=account,
                detection_time=detection_time,
                rule_name="Multiple Source IPs",
                severity="MEDIUM",
                status="Needs Review",
                evidence={
                    "distinct_source_ips": distinct_ips,
                    "threshold": cfg.multiple_source_ips,
                },
                explanation=(
                    f"Account '{account}' was accessed from {distinct_ips} distinct source IPs "
                    f"within 10 minutes, which may indicate credential sharing, VPN switching, or compromise."
                ),
                recommended_action=(
                    "Review source IP reputation and confirm with the user whether "
                    "multiple networks or VPNs were used."
                ),
            )
        )

    if off_hours >= cfg.off_hours_events:
        alerts.append(
            SecurityAlert(
                account=account,
                detection_time=detection_time,
                rule_name="Unusual Login Hours",
                severity="LOW",
                status="Needs Review",
                evidence={
                    "off_hours_activity": off_hours,
                    "threshold": cfg.off_hours_events,
                },
                explanation=(
                    f"Account '{account}' had {off_hours} login event(s) outside local "
                    f"working hours, requiring human verification before treating as an attack."
                ),
                recommended_action=(
                    "Check whether the user was working overtime or across time zones; "
                    "escalate only if combined with other anomalies."
                ),
            )
        )

    return alerts


def apply_rules(
    features_df: pd.DataFrame,
    config: RuleConfig | None = None,
) -> list[SecurityAlert]:
    """Evaluate the per-account rules on fixed feature windows.

    Bursts that straddle a window boundary are split here; use ``detect_alerts``
    on raw events for full detection.
    """
    if features_df.empty:
        return []

    cfg = config or RuleConfig()
    alerts: list[SecurityAlert] = []
    for row in features_df.itertuples(index=False):
        alerts.extend(_evaluate_window_row(row, cfg))
    return alerts


@dataclass
class _Incident:
    """Overlapping sliding windows that matched the same rule."""

    first: int
    last: int
    detected_at: pd.Timestamp
    peak: SimpleNamespace
    score: int
    triggers: list[int]


def _record_match(
    incidents: list[_Incident], first: int, last: int, row: SimpleNamespace, score: int
) -> None:
    """Extend the latest incident when windows overlap, otherwise open a new one."""
    if incidents and first <= incidents[-1].last:
        incident = incidents[-1]
        incident.last = last
        incident.triggers.append(last)
        if score > incident.score:
            incident.peak, incident.score = row, score
    else:
        incidents.append(_Incident(first, last, row.window_start, row, score, [last]))


def _drop_from_counter(counter: Counter, key: str) -> None:
    counter[key] -= 1
    if counter[key] == 0:
        del counter[key]


def _detect_account_incidents(
    events: list[Any], cfg: RuleConfig, window: pd.Timedelta
) -> list[SecurityAlert]:
    """Run burst rules over a sliding window of one account's sorted events."""
    matches: dict[str, list[_Incident]] = {
        "Brute Force": [],
        "Successful Login After Failures": [],
        "Multiple Source IPs": [],
    }
    ips: Counter = Counter()
    failures = successes = first = 0

    for last, event in enumerate(events):
        failed = event.outcome == "FAILED"
        failures += failed
        successes += not failed
        ips[event.source_ip] += 1
        while event.timestamp_utc - events[first].timestamp_utc >= window:
            old = events[first]
            old_failed = old.outcome == "FAILED"
            failures -= old_failed
            successes -= not old_failed
            _drop_from_counter(ips, old.source_ip)
            first += 1

        scores = {
            "Brute Force": failures if failed and failures >= cfg.brute_force_failures else 0,
            # Only a success that comes after the failures counts.
            "Successful Login After Failures": (
                failures if not failed and failures >= cfg.success_after_failures else 0
            ),
            "Multiple Source IPs": len(ips) if len(ips) >= cfg.multiple_source_ips else 0,
        }
        if not any(scores.values()):
            continue
        row = SimpleNamespace(
            account=event.account,
            window_start=event.timestamp_utc,
            failures_count=failures,
            successes_count=successes,
            distinct_source_ips=len(ips),
            off_hours_activity=0,
        )
        for rule, score in scores.items():
            if score:
                _record_match(matches[rule], first, last, row, score)

    alerts: list[SecurityAlert] = []
    for rule, incidents in matches.items():
        for incident in incidents:
            involved = events[incident.first : incident.last + 1]
            if rule == "Brute Force":
                involved = [e for e in involved if e.outcome == "FAILED"]
            elif rule == "Successful Login After Failures":
                involved = [e for e in involved if e.outcome == "FAILED"] + [
                    events[i] for i in incident.triggers
                ]
            alert = next(
                a for a in _evaluate_window_row(incident.peak, cfg) if a.rule_name == rule
            )
            alerts.append(
                replace(
                    alert,
                    detection_time=incident.detected_at,
                    event_ids=tuple(str(e.event_id) for e in involved),
                )
            )
    return alerts


def _detect_impossible_travel(
    successes: list[Any], cfg: RuleConfig
) -> list[SecurityAlert]:
    """Find successful logins to one account from different countries too close together.

    Failed logins are ignored: an attacker guessing from abroad is not travel.
    """
    window = pd.Timedelta(minutes=cfg.travel_window_minutes)
    incidents: list[_Incident] = []
    countries: Counter = Counter()
    first = 0
    for last, event in enumerate(successes):
        countries[event.country] += 1
        while event.timestamp_utc - successes[first].timestamp_utc >= window:
            _drop_from_counter(countries, successes[first].country)
            first += 1
        if len(countries) >= 2:
            row = SimpleNamespace(window_start=event.timestamp_utc)
            _record_match(incidents, first, last, row, len(countries))

    alerts: list[SecurityAlert] = []
    for incident in incidents:
        involved = successes[incident.first : incident.last + 1]
        account = str(involved[0].account)
        visited = list(dict.fromkeys(str(e.country) for e in involved))
        alerts.append(
            SecurityAlert(
                account=account,
                detection_time=incident.detected_at,
                rule_name="Impossible Travel",
                severity="HIGH",
                status="Needs Review",
                evidence={
                    "countries": visited,
                    "source_ips": list(dict.fromkeys(str(e.source_ip) for e in involved))[:20],
                    "window_minutes": cfg.travel_window_minutes,
                },
                explanation=(
                    f"Account '{account}' logged in successfully from {', '.join(visited)} "
                    f"less than {cfg.travel_window_minutes} minutes apart."
                ),
                recommended_action=(
                    "Verify travel or corporate VPN usage with the user; if unconfirmed, "
                    "suspend sessions and reset credentials."
                ),
                event_ids=tuple(str(e.event_id) for e in involved),
            )
        )
    return alerts


def _detect_password_spraying(
    failures: list[Any], cfg: RuleConfig, window: pd.Timedelta
) -> list[SecurityAlert]:
    """Find one source IP failing against many accounts within the sliding window."""
    incidents: list[_Incident] = []
    accounts: Counter = Counter()
    first = 0
    for last, event in enumerate(failures):
        accounts[event.account] += 1
        while event.timestamp_utc - failures[first].timestamp_utc >= window:
            _drop_from_counter(accounts, failures[first].account)
            first += 1
        if len(accounts) >= cfg.password_spraying_accounts:
            row = SimpleNamespace(window_start=event.timestamp_utc)
            _record_match(incidents, first, last, row, len(accounts))

    alerts: list[SecurityAlert] = []
    for incident in incidents:
        involved = failures[incident.first : incident.last + 1]
        targets = sorted({str(e.account) for e in involved})
        source_ip = str(involved[0].source_ip)
        alerts.append(
            SecurityAlert(
                # Parsed account names never contain spaces, so this label cannot collide.
                account=f"{len(targets)} accounts",
                detection_time=incident.detected_at,
                rule_name="Password Spraying",
                severity="HIGH",
                status="Needs Review",
                evidence={
                    "source_ip": source_ip,
                    "targeted_accounts": len(targets),
                    "threshold": cfg.password_spraying_accounts,
                    "accounts": targets[:20],
                },
                explanation=(
                    f"Source IP {source_ip} failed to log in to {len(targets)} different "
                    f"accounts in a short period, which matches password spraying."
                ),
                recommended_action=(
                    "Block the source IP unless it is a known shared office or VPN address, "
                    "then check the targeted accounts for successful logins from it."
                ),
                event_ids=tuple(str(e.event_id) for e in involved),
            )
        )
    return alerts


def detect_alerts(
    events_df: pd.DataFrame,
    config: RuleConfig | None = None,
) -> list[SecurityAlert]:
    """Detect all rule-based threats in validated events (outcome SUCCESS/FAILED).

    Burst rules use a sliding 10-minute window, so attacks cannot hide on a window
    boundary, and one continuous attack yields one alert per rule.
    """
    if events_df.empty:
        return []

    cfg = config or RuleConfig()
    window = pd.Timedelta(minutes=WINDOW_MINUTES)
    work = events_df.copy()
    work["timestamp_utc"] = pd.to_datetime(work["timestamp_utc"], utc=True)
    work = work.sort_values(["timestamp_utc", "event_id"], kind="mergesort")

    by_account: dict[str, list[Any]] = {}
    failures_by_ip: dict[str, list[Any]] = {}
    ids_by_window: dict[tuple[str, pd.Timestamp], list[str]] = {}
    windows = work["timestamp_utc"].dt.floor(f"{WINDOW_MINUTES}min")
    off_hours = off_hours_mask(work["timestamp_utc"], work["country"])
    for event, window_start, is_off_hours in zip(work.itertuples(index=False), windows, off_hours):
        by_account.setdefault(event.account, []).append(event)
        if event.outcome == "FAILED":
            failures_by_ip.setdefault(event.source_ip, []).append(event)
        if is_off_hours:
            key = (str(event.account), window_start)
            ids_by_window.setdefault(key, []).append(str(event.event_id))

    alerts: list[SecurityAlert] = []
    for account_events in by_account.values():
        alerts.extend(_detect_account_incidents(account_events, cfg, window))
        successes = [e for e in account_events if e.outcome == "SUCCESS"]
        alerts.extend(_detect_impossible_travel(successes, cfg))
    for ip_failures in failures_by_ip.values():
        alerts.extend(_detect_password_spraying(ip_failures, cfg, window))

    # Off-hours logins need no burst detection, so fixed windows only group them.
    for alert in apply_rules(extract_features(work, window_minutes=WINDOW_MINUTES), cfg):
        if alert.rule_name == "Unusual Login Hours":
            ids = ids_by_window[(alert.account, alert.detection_time)]
            alerts.append(replace(alert, event_ids=tuple(ids)))

    return sorted(alerts, key=lambda a: (a.detection_time, a.account, a.rule_name))
