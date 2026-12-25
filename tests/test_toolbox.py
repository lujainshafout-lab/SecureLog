"""Tests for practice logs, training on a user's log, and the self-test runner."""

from collections.abc import Iterator
from http.client import HTTPConnection
import json
from pathlib import Path
import threading
import time

import pandas as pd
import pytest

from securelog import evaluation, model, toolbox, web
from securelog.generator import generate_datasets
from securelog.model import load_model
from securelog.rules import detect_alerts
from securelog.toolbox import SelfTest, TrainingError, compare_with_truth, train_on_events


@pytest.fixture(scope="module")
def events() -> pd.DataFrame:
    return generate_datasets(seed=7)[0]


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[web.AppServer]:
    """A server whose custom model lives in a temporary folder."""
    custom = tmp_path / "custom.joblib"
    monkeypatch.setattr(web, "CUSTOM_MODEL_PATH", custom)
    monkeypatch.setattr(model, "CUSTOM_MODEL_PATH", custom)
    app = web.create_server(0)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    yield app
    app.shutdown()
    app.server_close()


def _call(app: web.AppServer, method: str, path: str, body: str | None = None) -> tuple[int, str]:
    port = app.server_address[1]
    connection = HTTPConnection("127.0.0.1", port, timeout=60)
    data = body.encode("utf-8") if body is not None else None
    connection.request(method, path, data, {"Origin": f"http://127.0.0.1:{port}"})
    reply = connection.getresponse()
    text = reply.read().decode("utf-8")
    connection.close()
    return reply.status, text


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_new_practice_attacks_are_all_caught(seed: int) -> None:
    events, truth = generate_datasets(seed=seed)
    rows, false_alarms = compare_with_truth(truth, detect_alerts(events))
    assert len(rows) == 4
    assert all(row["caught"] == row["total"] > 0 for row in rows)
    assert false_alarms == 0


def test_comparison_reports_misses_and_false_alarms() -> None:
    events, truth = generate_datasets(seed=1)
    alerts = detect_alerts(events)
    rows, _ = compare_with_truth(truth, [])
    assert all(row["caught"] == 0 for row in rows)
    nothing_planted = truth.assign(is_attack=False)
    urgent = [a for a in alerts if a.severity in ("HIGH", "CRITICAL")]
    assert compare_with_truth(nothing_planted, alerts) == ([], len(urgent))


def test_training_saves_a_working_model(events: pd.DataFrame, tmp_path: Path) -> None:
    path = tmp_path / "custom.joblib"
    assert train_on_events(events, path) == {"days": 14, "logins": len(events)}
    assert load_model(path).threshold < 0
    assert [p.name for p in tmp_path.iterdir()] == ["custom.joblib"]


def test_unsuitable_logs_are_refused_and_keep_the_old_model(
    events: pd.DataFrame, tmp_path: Path
) -> None:
    path = tmp_path / "custom.joblib"
    path.write_text("old model")
    with pytest.raises(TrainingError, match="train_short"):
        train_on_events(events[events["timestamp_utc"] < "2026-01-05"], path)
    with pytest.raises(TrainingError, match="train_short"):
        train_on_events(events.iloc[[0, -1]], path)

    same = pd.DataFrame(
        {
            "event_id": [f"E{i}" for i in range(280)],
            "timestamp_utc": pd.date_range("2026-01-01T09:00Z", periods=14).repeat(20),
            "account": [f"u{i % 20}" for i in range(280)],
            "source_ip": "192.0.2.1",
            "country": "SA",
            "outcome": "SUCCESS",
        }
    )
    with pytest.raises(TrainingError, match="train_uniform"):
        train_on_events(same, path)
    assert path.read_text() == "old model"


def test_evaluation_does_not_overwrite_the_saved_model(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object) -> None:
        raise AssertionError("evaluation must not save a model")

    monkeypatch.setattr(model, "save_model", refuse)
    evaluation.compare_detectors_on_test_split(*generate_datasets())


def test_practice_log_page_and_download(server: web.AppServer) -> None:
    status, text = _call(server, "POST", "/practice?lang=en", '{"days": 10, "accounts": 30}')
    assert status == 200
    page = json.loads(text)["url"].split("?")[0]
    _, html = _call(server, "GET", page + "?lang=en")
    assert "Did it catch the planted attacks?" in html
    assert "no attack behind them: 0" in html
    _, log = _call(server, "GET", page + "/log.csv")
    assert _call(server, "POST", "/check", log)[0] == 200


@pytest.mark.parametrize("body", ["", "x", "[]", "{}", '{"days": 1000, "accounts": 50}'])
def test_practice_rejects_bad_numbers(server: web.AppServer, body: str) -> None:
    status, text = _call(server, "POST", "/practice?lang=en", body)
    assert status == 400
    assert "5 to 30 days" in json.loads(text)["error"]


def test_train_use_and_reset_from_the_site(server: web.AppServer, events: pd.DataFrame) -> None:
    status, text = _call(server, "POST", "/train?lang=en", events.to_csv(index=False))
    assert status == 200 and "14 days" in text
    assert model.active_model_path() == model.CUSTOM_MODEL_PATH
    assert "your own model" in _call(server, "GET", "/tools?lang=en")[1]
    assert _call(server, "POST", "/train/reset")[0] == 200
    assert model.active_model_path() == model.DEFAULT_MODEL_PATH

    few = events.head(5).to_csv(index=False)
    status, text = _call(server, "POST", "/train?lang=en", few)
    assert status == 400 and "too small" in text


def test_self_test_reports_passes_and_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "test_good.py").write_text("def test_a(): pass\ndef test_b(): pass\n")
    (tmp_path / "test_bad.py").write_text("def test_a(): assert False\n")
    monkeypatch.setattr(toolbox, "TESTS_DIR", tmp_path)
    runner = SelfTest()
    assert runner.start()
    deadline = time.monotonic() + 60
    while runner.status()["running"] and time.monotonic() < deadline:
        time.sleep(0.1)
    results = {item.pop("name"): item for item in runner.status()["files"]}
    assert results["test_good"] == {"state": "passed", "passed": 2, "failed": 0}
    assert results["test_bad"] == {"state": "failed", "passed": 0, "failed": 1}


def test_self_test_without_test_files(
    server: web.AppServer, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(toolbox, "TESTS_DIR", tmp_path)
    status, text = _call(server, "POST", "/selftest?lang=en")
    assert status == 400 and "missing" in text


def test_every_test_file_has_a_readable_name() -> None:
    files = {path.stem for path in toolbox.TESTS_DIR.glob("test_*.py")}
    assert files == set(web.TEXT["ar"]["test_names"])
