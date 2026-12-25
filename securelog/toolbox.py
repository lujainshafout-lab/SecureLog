"""Tools behind the web app's tools page: practice logs, model training, self-test."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
from typing import Any

import pandas as pd

from securelog import PROJECT_ROOT
from securelog.features import extract_features
from securelog.model import CUSTOM_MODEL_PATH, predict_anomalies, save_model, train_model
from securelog.rules import SecurityAlert

MIN_TRAINING_DAYS = 10
MIN_TRAINING_WINDOWS = 100
MAX_FLAGGED_SHARE = 0.2
TESTS_DIR = PROJECT_ROOT / "tests"
TEST_TIMEOUT_SECONDS = 300
PARALLEL_TEST_FILES = 3


class TrainingError(Exception):
    """A log that cannot be used for training, named by its key in the ``errors`` texts."""


def compare_with_truth(
    truth: pd.DataFrame, alerts: list[SecurityAlert]
) -> tuple[list[dict[str, Any]], int]:
    """Count attack events covered by urgent alerts, and urgent alerts with no attack."""
    urgent = [alert for alert in alerts if alert.severity in ("HIGH", "CRITICAL")]
    covered = {event_id for alert in urgent for event_id in alert.event_ids}
    attacks = truth[truth["is_attack"].astype(bool)]
    attack_ids = set(attacks["event_id"])
    rows = [
        {
            "scenario": str(scenario),
            "total": len(group),
            "caught": int(group["event_id"].isin(covered).sum()),
        }
        for scenario, group in attacks.groupby("scenario")
    ]
    false_alarms = sum(attack_ids.isdisjoint(alert.event_ids) for alert in urgent)
    return rows, false_alarms


def train_on_events(events: pd.DataFrame, output_path: Path = CUSTOM_MODEL_PATH) -> dict[str, int]:
    """Train the model on a user's own log and save it apart from the original model."""
    features = extract_features(events)
    times = pd.to_datetime(events["timestamp_utc"], utc=True)
    days = (times.max().floor("D") - times.min().floor("D")).days + 1
    if days < MIN_TRAINING_DAYS or len(features) < MIN_TRAINING_WINDOWS:
        raise TrainingError("train_short")
    try:
        bundle, splits, _ = train_model(features, output_path=None)
    except ValueError as exc:  # No logins in the days used for learning or for tuning
        raise TrainingError("train_short") from exc

    # When nearly all logins look the same, the threshold would mark ordinary ones as rare.
    flagged = predict_anomalies(bundle, splits.validation)["is_anomaly"].mean()
    if flagged > MAX_FLAGGED_SHARE:
        raise TrainingError("train_uniform")

    # Replace the file in one step so a check running now never reads half a model.
    unfinished = output_path.with_suffix(".tmp")
    save_model(bundle, unfinished)
    os.replace(unfinished, output_path)
    return {"days": days, "logins": len(events)}


def _run_test_file(path: Path) -> dict[str, Any]:
    """Run one test file in its own process and read the counts from its summary."""
    with tempfile.TemporaryDirectory(prefix="securelog-test-") as folder:
        try:
            done = subprocess.run(
                [
                    sys.executable, "-m", "pytest", str(path), "-q", "--color=no",
                    "-p", "no:cacheprovider", f"--basetemp={Path(folder) / 'run'}",
                ],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=TEST_TIMEOUT_SECONDS,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired:
            return {"state": "failed", "passed": 0, "failed": 1}
    summary = (done.stdout.strip().splitlines() or [""])[-1]
    counts = {word: int(number) for number, word in re.findall(r"(\d+) (passed|failed|error)", summary)}
    if done.returncode != 0:
        print(done.stdout + done.stderr, file=sys.stderr)
    return {
        "state": "passed" if done.returncode == 0 else "failed",
        "passed": counts.get("passed", 0),
        "failed": counts.get("failed", 0) + counts.get("error", 0),
    }


@dataclass
class SelfTest:
    """Runs the project's test files in the background, one run at a time."""

    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    running: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self) -> bool:
        """Start a run. Returns False when the test files are not installed."""
        files = sorted(TESTS_DIR.glob("test_*.py"))
        if not files:
            return False
        with self._lock:
            if self.running:
                return True
            self.running = True
            self.results = {f.stem: {"state": "waiting", "passed": 0, "failed": 0} for f in files}
        threading.Thread(target=self._run, args=(files,), daemon=True).start()
        return True

    def _run(self, files: list[Path]) -> None:
        def run_one(path: Path) -> None:
            try:
                result = _run_test_file(path)
            except OSError as exc:
                print(f"[ERROR] {path.name}: {exc}", file=sys.stderr)
                result = {"state": "failed", "passed": 0, "failed": 1}
            with self._lock:
                self.results[path.stem] = result

        try:
            with ThreadPoolExecutor(max_workers=PARALLEL_TEST_FILES) as pool:
                list(pool.map(run_one, files))
        finally:
            with self._lock:
                self.running = False

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.running,
                "files": [{"name": name, **result} for name, result in self.results.items()],
            }
