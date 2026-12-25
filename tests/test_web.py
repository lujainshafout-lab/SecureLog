"""Tests for the local web app, translations, and login map."""

from collections.abc import Iterator
from http.client import HTTPConnection
import json
from pathlib import Path
import string
import tempfile
import threading

import pandas as pd
import pytest

from securelog import web
from securelog.features import extract_features
from securelog.generator import generate_datasets
from securelog.i18n import TEXT, headline
from securelog.model import train_model
from securelog.report import build_activity_map
from securelog.rules import detect_alerts

HEADER = "event_id,timestamp_utc,account,source_ip,country,outcome\n"
ATTACK = HEADER + "".join(
    f"E{i},2026-01-05T10:00:{i:02d}Z,<b>bob</b>,203.0.113.9,SA,FAILED\n" for i in range(12)
)


@pytest.fixture(scope="module")
def server() -> Iterator[web.AppServer]:
    app = web.create_server(0)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    yield app
    app.shutdown()
    app.server_close()


def _request(
    app: web.AppServer, method: str, path: str, body: bytes | None = None, **headers: str
) -> tuple[int, str, dict[str, str]]:
    port = app.server_address[1]
    connection = HTTPConnection("127.0.0.1", port, timeout=60)
    if method == "POST":
        headers = {"Origin": f"http://127.0.0.1:{port}", **headers}
    connection.request(method, path, body=body, headers=headers)
    reply = connection.getresponse()
    text = reply.read().decode("utf-8")
    connection.close()
    return reply.status, text, dict(reply.getheaders())


def _upload(app: web.AppServer, content: str | bytes, lang: str = "en") -> tuple[int, dict]:
    data = content.encode("utf-8") if isinstance(content, str) else content
    status, text, _ = _request(app, "POST", f"/check?lang={lang}", data)
    return status, json.loads(text)


@pytest.mark.parametrize("lang", ["ar", "en"])
@pytest.mark.parametrize("path", ["/", "/guide", "/tools", "/result/example"])
def test_pages_open_in_both_languages(server: web.AppServer, path: str, lang: str) -> None:
    status, html, headers = _request(server, "GET", f"{path}?lang={lang}")
    assert status == 200
    assert f'lang="{lang}" dir="{"rtl" if lang == "ar" else "ltr"}"' in html
    assert "script-src 'self'" in headers["Content-Security-Policy"]
    assert "http://" not in html and "https://" not in html  # Nothing loads from outside


def test_upload_shows_escaped_result_in_both_languages(server: web.AppServer) -> None:
    status, reply = _upload(server, ATTACK)
    assert status == 200
    _, english, _ = _request(server, "GET", reply["url"])
    assert "1 alert needs attention now" in english
    assert "&lt;b&gt;bob" in english and "<b>bob" not in english
    _, arabic, _ = _request(server, "GET", reply["url"].replace("lang=en", "lang=ar"))
    assert headline(1, "ar") in arabic
    assert "&lt;b&gt;bob" in arabic and "<b>bob" not in arabic

    _, alerts, headers = _request(server, "GET", reply["url"].split("?")[0] + "/alerts.csv")
    assert "Brute Force" in alerts
    assert "attachment" in headers["Content-Disposition"]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"", "empty"),
        (b"event_id,account\n1,bob\n", "timestamp_utc, source_ip"),
        (HEADER.encode(), "no logins"),
        (HEADER.encode() + b"E1,bad,bob,192.0.2.1,SA,SUCCESS\n", "line 2"),
        (b"PK\x03\x04\xff\xfe\x00\x81", "not a readable CSV"),
    ],
)
def test_bad_files_explain_the_problem(
    server: web.AppServer, content: bytes, expected: str
) -> None:
    status, reply = _upload(server, content)
    assert status == 400
    assert expected in reply["error"]


def test_clean_file_shows_no_urgent_alerts(
    server: web.AppServer, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A log where even the model finds nothing must still open."""
    model = tmp_path / "model.joblib"
    train_model(extract_features(generate_datasets()[0]), output_path=model)
    monkeypatch.setattr(web, "active_model_path", lambda: model)
    status, reply = _upload(server, HEADER + "E1,2026-01-05T09:00:00Z,bob,192.0.2.1,SA,SUCCESS\n")
    assert status == 200
    status, html, _ = _request(server, "GET", reply["url"])
    assert status == 200
    assert "No urgent alerts" in html


def test_unreadable_lines_are_not_counted_as_checked(server: web.AppServer) -> None:
    _, reply = _upload(server, ATTACK + "BAD,yesterday,bob,1.2.3,usa,OK\n")
    _, html, _ = _request(server, "GET", reply["url"])
    assert "12 login events checked" in html
    assert "were not checked: 1." in html


def test_too_large_upload_is_refused_before_reading(server: web.AppServer) -> None:
    size = str(web.DEFAULT_MAX_FILE_SIZE_BYTES + 1)
    status, text, _ = _request(server, "POST", "/check?lang=en", **{"Content-Length": size})
    assert status == 400
    assert "50 MB" in text


def test_other_sites_cannot_use_the_server(server: web.AppServer) -> None:
    assert server.server_address[0] == "127.0.0.1"
    assert _request(server, "GET", "/result/example", Host="evil.example")[0] == 403
    evil = {"Origin": "http://evil.example"}
    assert _request(server, "POST", "/check", b"x", **evil)[0] == 403


def test_unknown_paths_and_expired_results(server: web.AppServer) -> None:
    assert _request(server, "GET", "/../README.md")[0] == 404
    status, html, _ = _request(server, "GET", "/result/unknown?lang=en")
    assert status == 404
    assert "no longer available" in html


def test_only_latest_results_are_kept() -> None:
    app = web.create_server(0)
    try:
        ids = [app.keep(web.example_result()) for _ in range(web.MAX_KEPT_RESULTS + 1)]
        assert app.find(ids[0]) is None
        assert app.find(ids[-1]) is not None
    finally:
        app.server_close()


def test_busy_port_moves_to_the_next(server: web.AppServer) -> None:
    busy = server.server_address[1]
    other = web.create_server(busy)
    try:
        assert other.server_address[1] != busy
    finally:
        other.server_close()


def test_uploaded_file_is_deleted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    web.check_upload(ATTACK.encode())
    assert list(tmp_path.iterdir()) == []


def test_sample_file_can_be_checked(server: web.AppServer) -> None:
    _, sample, _ = _request(server, "GET", "/sample.csv")
    assert _upload(server, sample)[0] == 200


def test_translations_have_the_same_keys_and_placeholders() -> None:
    def shape(value: object) -> object:
        if isinstance(value, dict):
            return {key: shape(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [shape(item) for item in value]
        return sorted({name for _, name, _, _ in string.Formatter().parse(str(value)) if name})

    assert shape(TEXT["ar"]) == shape(TEXT["en"])


@pytest.mark.parametrize(
    ("count", "start"),
    [(1, "تنبيه واحد"), (2, "تنبيهان"), (5, "5 تنبيهات"), (14, "14 تنبيهًا"), (100, "100 تنبيه ")],
)
def test_arabic_headline_grammar(count: int, start: str) -> None:
    assert headline(count, "ar").startswith(start)


def test_login_map_counts_and_marks_urgent_hours() -> None:
    events = pd.DataFrame(
        [
            {
                "event_id": f"E{i}",
                "timestamp_utc": f"2026-01-05T10:00:{i:02d}Z",
                "account": "bob",
                "source_ip": "203.0.113.9",
                "country": "SA",
                "outcome": "FAILED",
            }
            for i in range(12)
        ]
    )
    late = events.iloc[:1].assign(event_id="L", timestamp_utc="2026-03-01T09:00:00Z")
    urgent = [a for a in detect_alerts(events) if a.severity == "HIGH"]
    cells = build_activity_map(events, urgent)["days"][0]["cells"]
    assert cells[10] == {"hour": 10, "count": 12, "level": 4, "alert": 0}
    assert cells[9]["level"] == 0 and cells[9]["alert"] is None

    long_map = build_activity_map(pd.concat([events, late]), urgent)
    assert long_map["shortened"] and len(long_map["days"]) == 31
