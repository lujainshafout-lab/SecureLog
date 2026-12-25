"""Synthetic authentication log generator for SecureLog AI."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import ipaddress
import random
from typing import Any

import pandas as pd

from securelog import PROJECT_ROOT

DEFAULT_RAW_PATH = PROJECT_ROOT / "data" / "raw" / "auth_logs.csv"
DEFAULT_GROUND_TRUTH_PATH = PROJECT_ROOT / "data" / "ground_truth" / "auth_ground_truth.csv"

EVENT_COLUMNS = [
    "event_id",
    "timestamp_utc",
    "account",
    "source_ip",
    "country",
    "outcome",
]
GROUND_TRUTH_COLUMNS = [
    "event_id",
    "scenario",
    "is_attack",
]

# RFC 5737 documentation-only IPv4 ranges
DOC_NETWORKS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

HOME_COUNTRIES = ("SA", "AE", "US", "GB", "DE", "FR", "CA", "SG")
# UTC offsets used to place normal logins in local working hours (January, no DST).
HOME_UTC_OFFSETS = {
    "SA": 3,
    "AE": 4,
    "US": -5,
    "GB": 0,
    "DE": 1,
    "FR": 1,
    "CA": -5,
    "SG": 8,
}
DISTANT_COUNTRY_MAP = {
    "SA": "BR",
    "AE": "JP",
    "US": "AU",
    "GB": "JP",
    "DE": "BR",
    "FR": "AU",
    "CA": "JP",
    "SG": "BR",
}


@dataclass(frozen=True)
class AccountProfile:
    """Synthetic user account profile with baseline login attributes."""

    account: str
    home_ip: str
    home_country: str
    work_start_hour: int


def _doc_ip_pool(network_index: int, start_host: int = 10, end_host: int = 250) -> list[str]:
    """Return usable host IP strings from one of the RFC 5737 documentation networks."""
    network = DOC_NETWORKS[network_index]
    hosts = list(network.hosts())
    return [str(ip) for ip in hosts[start_host - 1 : end_host]]


def _build_accounts(rng: random.Random, num_accounts: int) -> list[AccountProfile]:
    """Create synthetic user accounts with non-PII identifiers and baseline profiles."""
    home_ip_pool = _doc_ip_pool(0, 10, 240) + _doc_ip_pool(1, 10, 240)
    rng.shuffle(home_ip_pool)

    accounts: list[AccountProfile] = []
    for idx in range(1, num_accounts + 1):
        accounts.append(
            AccountProfile(
                account=f"user_{idx:03d}",
                home_ip=home_ip_pool[idx - 1],
                home_country=rng.choice(HOME_COUNTRIES),
                work_start_hour=rng.randint(6, 10),
            )
        )
    return accounts


def _random_normal_timestamp(
    rng: random.Random,
    start_time: datetime,
    day_offset: int,
    work_start_hour: int,
    utc_offset: int,
) -> datetime:
    """Sample a realistic UTC login timestamp weighted toward local working hours."""
    day_base = start_time + timedelta(days=day_offset)
    if rng.random() < 0.82:
        hour = (work_start_hour + rng.randint(0, 9)) % 24
    else:
        hour = rng.randint(0, 23)
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    hour = (hour - utc_offset) % 24
    return day_base + timedelta(hours=hour, minutes=minute, seconds=second)


def _make_record(
    timestamp: datetime,
    account: str,
    source_ip: str,
    country: str,
    outcome: str,
    scenario: str,
    is_attack: bool,
) -> dict[str, Any]:
    """Construct a single combined event record prior to splitting."""
    return {
        "timestamp_dt": timestamp,
        "timestamp_utc": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "account": account,
        "source_ip": source_ip,
        "country": country,
        "outcome": outcome,
        "scenario": scenario,
        "is_attack": is_attack,
    }


def _generate_normal_events(
    rng: random.Random,
    accounts: list[AccountProfile],
    start_time: datetime,
    num_days: int,
) -> list[dict[str, Any]]:
    """Generate baseline normal login traffic across all accounts and days."""
    records: list[dict[str, Any]] = []
    for profile in accounts:
        for day_offset in range(num_days):
            daily_logins = rng.choices([0, 1, 2, 3], weights=[0.15, 0.45, 0.30, 0.10])[0]
            for _ in range(daily_logins):
                ts = _random_normal_timestamp(
                    rng,
                    start_time,
                    day_offset,
                    profile.work_start_hour,
                    HOME_UTC_OFFSETS[profile.home_country],
                )
                outcome = "FAILED" if rng.random() < 0.06 else "SUCCESS"
                records.append(
                    _make_record(
                        timestamp=ts,
                        account=profile.account,
                        source_ip=profile.home_ip,
                        country=profile.home_country,
                        outcome=outcome,
                        scenario="normal",
                        is_attack=False,
                    )
                )
    return records


def _generate_brute_force(
    rng: random.Random,
    accounts: list[AccountProfile],
    attacker_ips: list[str],
    start_time: datetime,
    num_days: int,
) -> list[dict[str, Any]]:
    """Generate rapid repeated failed login bursts against single target accounts."""
    records: list[dict[str, Any]] = []
    targets = rng.sample(accounts, k=min(3, len(accounts)))
    for idx, target in enumerate(targets):
        attack_start = start_time + timedelta(
            days=rng.randint(1, max(1, num_days - 2)),
            hours=rng.randint(0, 22),
            minutes=rng.randint(0, 50),
        )
        attacker_ip = attacker_ips[idx]
        attacker_country = rng.choice(["RU", "CN", "BR"])
        attempts = rng.randint(25, 35)
        current_ts = attack_start
        for _ in range(attempts):
            current_ts += timedelta(seconds=rng.randint(2, 8))
            records.append(
                _make_record(
                    timestamp=current_ts,
                    account=target.account,
                    source_ip=attacker_ip,
                    country=attacker_country,
                    outcome="FAILED",
                    scenario="brute_force",
                    is_attack=True,
                )
            )
    return records


def _generate_password_spraying(
    rng: random.Random,
    accounts: list[AccountProfile],
    attacker_ips: list[str],
    start_time: datetime,
    num_days: int,
) -> list[dict[str, Any]]:
    """Generate low-rate failed login attempts from one IP across many accounts."""
    records: list[dict[str, Any]] = []
    for idx in range(2):
        spray_start = start_time + timedelta(
            days=rng.randint(2, max(2, num_days - 1)),
            hours=rng.randint(1, 20),
            minutes=rng.randint(0, 45),
        )
        attacker_ip = attacker_ips[idx]
        attacker_country = rng.choice(["NL", "RU", "BR"])
        targets = rng.sample(accounts, k=min(20, len(accounts)))
        current_ts = spray_start
        for target in targets:
            current_ts += timedelta(seconds=rng.randint(12, 35))
            records.append(
                _make_record(
                    timestamp=current_ts,
                    account=target.account,
                    source_ip=attacker_ip,
                    country=attacker_country,
                    outcome="FAILED",
                    scenario="password_spraying",
                    is_attack=True,
                )
            )
    return records


def _generate_impossible_travel(
    rng: random.Random,
    accounts: list[AccountProfile],
    attacker_ips: list[str],
    start_time: datetime,
    num_days: int,
) -> list[dict[str, Any]]:
    """Generate geographically impossible consecutive successful logins."""
    records: list[dict[str, Any]] = []
    targets = rng.sample(accounts, k=min(4, len(accounts)))
    for idx, target in enumerate(targets):
        legit_ts = start_time + timedelta(
            days=rng.randint(1, max(1, num_days - 2)),
            hours=(rng.randint(8, 17) - HOME_UTC_OFFSETS[target.home_country]) % 24,
            minutes=rng.randint(0, 40),
        )
        records.append(
            _make_record(
                timestamp=legit_ts,
                account=target.account,
                source_ip=target.home_ip,
                country=target.home_country,
                outcome="SUCCESS",
                scenario="normal",
                is_attack=False,
            )
        )
        anomalous_ts = legit_ts + timedelta(minutes=rng.randint(6, 18))
        distant_country = DISTANT_COUNTRY_MAP[target.home_country]
        records.append(
            _make_record(
                timestamp=anomalous_ts,
                account=target.account,
                source_ip=attacker_ips[idx],
                country=distant_country,
                outcome="SUCCESS",
                scenario="impossible_travel",
                is_attack=True,
            )
        )
    return records


def _generate_success_after_failures(
    rng: random.Random,
    accounts: list[AccountProfile],
    attacker_ips: list[str],
    start_time: datetime,
    num_days: int,
) -> list[dict[str, Any]]:
    """Generate multiple failed logins followed closely by a successful compromise."""
    records: list[dict[str, Any]] = []
    targets = rng.sample(accounts, k=min(4, len(accounts)))
    for idx, target in enumerate(targets):
        current_ts = start_time + timedelta(
            days=rng.randint(1, max(1, num_days - 1)),
            hours=rng.randint(0, 22),
            minutes=rng.randint(0, 45),
        )
        attacker_ip = attacker_ips[idx]
        attacker_country = rng.choice(["CN", "RU", "BR"])
        num_failures = rng.randint(6, 10)
        for _ in range(num_failures):
            current_ts += timedelta(seconds=rng.randint(4, 15))
            records.append(
                _make_record(
                    timestamp=current_ts,
                    account=target.account,
                    source_ip=attacker_ip,
                    country=attacker_country,
                    outcome="FAILED",
                    scenario="success_after_failures",
                    is_attack=True,
                )
            )
        current_ts += timedelta(seconds=rng.randint(10, 30))
        records.append(
            _make_record(
                timestamp=current_ts,
                account=target.account,
                source_ip=attacker_ip,
                country=attacker_country,
                outcome="SUCCESS",
                scenario="success_after_failures",
                is_attack=True,
            )
        )
    return records


def generate_datasets(
    num_days: int = 14,
    num_accounts: int = 50,
    seed: int = 42,
    start_time: datetime | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Generate synthetic authentication events and separate ground truth DataFrames."""
    rng = random.Random(seed)
    base_time = start_time or datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    accounts = _build_accounts(rng, num_accounts)
    attacker_pool = _doc_ip_pool(2, 10, 240)
    rng.shuffle(attacker_pool)

    records: list[dict[str, Any]] = []
    records.extend(_generate_normal_events(rng, accounts, base_time, num_days))
    records.extend(_generate_brute_force(rng, accounts, attacker_pool[0:5], base_time, num_days))
    records.extend(_generate_password_spraying(rng, accounts, attacker_pool[5:10], base_time, num_days))
    records.extend(_generate_impossible_travel(rng, accounts, attacker_pool[10:16], base_time, num_days))
    records.extend(
        _generate_success_after_failures(rng, accounts, attacker_pool[16:22], base_time, num_days)
    )

    records.sort(key=lambda item: (item["timestamp_dt"], item["account"], item["source_ip"]))

    for idx, record in enumerate(records, start=1):
        record["event_id"] = f"EVT-{idx:06d}"

    full_df = pd.DataFrame(records)
    events_df = full_df[EVENT_COLUMNS].copy()
    ground_truth_df = full_df[GROUND_TRUTH_COLUMNS].copy()
    return events_df, ground_truth_df


def generate_logs(
    raw_output_path: Path = DEFAULT_RAW_PATH,
    ground_truth_output_path: Path = DEFAULT_GROUND_TRUTH_PATH,
    num_days: int = 14,
    num_accounts: int = 50,
    seed: int = 42,
) -> dict[str, Any]:
    """Generate synthetic login logs and ground truth CSV files on disk."""
    events_df, ground_truth_df = generate_datasets(
        num_days=num_days,
        num_accounts=num_accounts,
        seed=seed,
    )

    raw_output_path = Path(raw_output_path)
    ground_truth_output_path = Path(ground_truth_output_path)
    raw_output_path.parent.mkdir(parents=True, exist_ok=True)
    ground_truth_output_path.parent.mkdir(parents=True, exist_ok=True)

    events_df.to_csv(raw_output_path, index=False)
    ground_truth_df.to_csv(ground_truth_output_path, index=False)

    attack_count = int(ground_truth_df["is_attack"].sum())
    normal_count = int(len(ground_truth_df) - attack_count)
    scenario_counts = ground_truth_df["scenario"].value_counts().to_dict()

    return {
        "raw_path": raw_output_path,
        "ground_truth_path": ground_truth_output_path,
        "total_events": len(events_df),
        "normal_events": normal_count,
        "attack_events": attack_count,
        "scenario_counts": scenario_counts,
    }


def main() -> int:
    """Run the synthetic log generator using default project paths."""
    summary = generate_logs()
    print(f"Raw events written to: {summary['raw_path']}")
    print(f"Ground truth written to: {summary['ground_truth_path']}")
    print(f"Total events: {summary['total_events']}")
    print(f"Normal events: {summary['normal_events']}")
    print(f"Attack events: {summary['attack_events']}")
    print(f"Scenario breakdown: {summary['scenario_counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
