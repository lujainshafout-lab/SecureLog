"""Local web app: check a login log in the browser. Listens on this computer only."""

from __future__ import annotations

from collections import OrderedDict
import csv
from dataclasses import dataclass
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import tempfile
import threading
import traceback
from typing import Any
from urllib.parse import parse_qs, urlsplit
import webbrowser

import pandas as pd

from securelog.evaluation import EvaluationReport, compare_detectors_on_test_split
from securelog.generator import generate_datasets
from securelog.i18n import LANGUAGES, TEXT, problem_text, rule_name
from securelog.model import (
    CUSTOM_MODEL_PATH,
    DEFAULT_MODEL_PATH,
    active_model_path,
    load_model,
)
from securelog.parser import DEFAULT_MAX_FILE_SIZE_BYTES, ParseResult, ParsingError, parse_logs
from securelog.pipeline import AnalysisResult, analyze_events
from securelog.report import (
    alerts_to_csv,
    build_activity_map,
    render_report,
    split_by_urgency,
    template_environment,
)
from securelog.toolbox import SelfTest, TrainingError, compare_with_truth, train_on_events

DEFAULT_PORT = 8765
MAX_KEPT_RESULTS = 5
EXAMPLE_ID = "example"
PRACTICE_DAYS = (5, 30)
PRACTICE_ACCOUNTS = (20, 200)

SCRIPTS = {"/app.js", "/tools.js"}


@dataclass
class CheckResult:
    """Everything needed to show one result again in either language."""

    events: pd.DataFrame
    analysis: AnalysisResult
    total_rows: int
    parsing_errors: list[ParsingError]
    evaluation: EvaluationReport | None = None
    truth: pd.DataFrame | None = None  # Known only for generated practice logs


class CheckError(Exception):
    """A problem with the chosen file, named by its key in the ``errors`` texts."""

    def __init__(self, key: str, error: ParsingError | None = None) -> None:
        super().__init__(key)
        self.key = key
        self.error = error

    def message(self, lang: str) -> str:
        detail = line = ""
        if self.error is not None:
            line = str(self.error.line_number)
            detail = (
                self.error.message.partition(": ")[2]
                if self.key == "columns"
                else problem_text(self.error, lang)
            )
        return TEXT[lang]["errors"][self.key].format(detail=detail, line=line)


def parse_upload(content: bytes) -> ParseResult:
    """Validate uploaded CSV bytes. No copy is kept on disk."""
    with tempfile.TemporaryDirectory(prefix="securelog-") as folder:
        path = Path(folder) / "upload.csv"
        path.write_bytes(content)
        try:
            parsed = parse_logs(path)
        except (UnicodeDecodeError, csv.Error) as exc:
            raise CheckError("not_csv") from exc
        except ValueError as exc:
            raise CheckError("too_big") from exc

    if parsed.total_rows == 0:
        if not parsed.parsing_errors:
            raise CheckError("no_data")
        first = parsed.parsing_errors[0]
        raise CheckError("empty" if first.field == "file" else "columns", first)
    if parsed.valid_rows == 0:
        raise CheckError("no_rows", parsed.parsing_errors[0])
    return parsed


def check_upload(content: bytes) -> CheckResult:
    """Validate and analyze an uploaded log."""
    parsed = parse_upload(content)
    return CheckResult(
        events=parsed.valid_events,
        analysis=analyze_events(parsed.valid_events, active_model_path()),
        total_rows=parsed.total_rows,
        parsing_errors=parsed.parsing_errors,
    )


def practice_result(days: int, accounts: int) -> CheckResult:
    """Generate a new random practice log and analyze it."""
    events, truth = generate_datasets(
        num_days=days, num_accounts=accounts, seed=secrets.randbelow(2**31)
    )
    return CheckResult(
        events=events,
        analysis=analyze_events(events, active_model_path()),
        total_rows=len(events),
        parsing_errors=[],
        truth=truth,
    )


@lru_cache(maxsize=1)
def example_result() -> CheckResult:
    """Analyze the built-in practice data once."""
    events, truth = generate_datasets()
    evaluation = None
    if DEFAULT_MODEL_PATH.is_file():
        evaluation = compare_detectors_on_test_split(
            events, truth, bundle=load_model(DEFAULT_MODEL_PATH)
        )
    return CheckResult(
        events=events,
        analysis=analyze_events(events, DEFAULT_MODEL_PATH),
        total_rows=len(events),
        parsing_errors=[],
        evaluation=evaluation,
        truth=truth,
    )


class AppServer(ThreadingHTTPServer):
    """Threaded server that keeps the latest results in memory."""

    daemon_threads = True
    # On Windows, address reuse would let two copies share one port.
    allow_reuse_address = False

    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self._results: OrderedDict[str, CheckResult] = OrderedDict()
        self._lock = threading.Lock()
        self.training = threading.Lock()
        self.self_test = SelfTest()

    def keep(self, result: CheckResult) -> str:
        result_id = secrets.token_urlsafe(12)
        with self._lock:
            self._results[result_id] = result
            while len(self._results) > MAX_KEPT_RESULTS:
                self._results.popitem(last=False)
        return result_id

    def find(self, result_id: str) -> CheckResult | None:
        if result_id == EXAMPLE_ID:
            return example_result()
        with self._lock:
            return self._results.get(result_id)


class Handler(BaseHTTPRequestHandler):
    """Routes for the home page, guide, results, and uploads."""

    server: AppServer
    server_version = "SecureLog"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the console quiet."""

    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _send(
        self, status: int, body: str, kind: str = "text/html", filename: str | None = None
    ) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    def _page(self, status: int, template: str, lang: str, title: str, **values: Any) -> None:
        html = template_environment().get_template(template).render(
            t=TEXT[lang], lang=lang, site=True, title=title, **values
        )
        self._send(status, html)

    def _home(self, status: int, lang: str, error: str = "") -> None:
        example = example_result()
        urgent, _ = split_by_urgency(example.analysis.alerts)
        self._page(
            status,
            "home.html",
            lang,
            TEXT[lang]["home_title"],
            error=error,
            activity=build_activity_map(example.events, urgent),
            example_total=example.total_rows,
            example_urgent=len(urgent),
        )

    def _language(self, query: str) -> str:
        lang = parse_qs(query).get("lang", ["ar"])[0]
        return lang if lang in LANGUAGES else "ar"

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        lang = self._language(url.query)
        # Rejecting other host names stops outside websites from reading results.
        if self.headers.get("Host") not in self._allowed_hosts():
            self._send(403, "Forbidden", "text/plain")
            return
        try:
            self._route(url.path, lang)
        except Exception:
            traceback.print_exc()
            self._send(500, TEXT[lang]["errors"]["failed"], "text/plain")

    def _route(self, path: str, lang: str) -> None:
        parts = path.strip("/").split("/")
        if path == "/":
            self._home(200, lang)
        elif path == "/guide":
            attacks = [(rule_name(rule, lang), *rest) for rule, *rest in TEXT[lang]["attacks"]]
            self._page(200, "guide.html", lang, TEXT[lang]["guide_title"], attacks=attacks)
        elif path == "/tools":
            self._page(
                200,
                "tools.html",
                lang,
                TEXT[lang]["tools_title"],
                days=PRACTICE_DAYS,
                accounts=PRACTICE_ACCOUNTS,
                custom_model=CUSTOM_MODEL_PATH.is_file(),
                model_exists=active_model_path().is_file(),
            )
        elif path == "/selftest":
            self._self_test_status(lang)
        elif path in SCRIPTS:
            script = Path(__file__).with_name(path[1:]).read_text(encoding="utf-8")
            self._send(200, script, "text/javascript")
        elif path == "/sample.csv":
            sample = example_result().events.to_csv(index=False, lineterminator="\n")
            self._send(200, sample, "text/csv", "securelog_sample.csv")
        elif parts[0] == "result" and len(parts) in (2, 3):
            result = self.server.find(parts[1])
            if result is None:
                self._home(404, lang, TEXT[lang]["errors"]["gone"])
            elif len(parts) == 2:
                self._send(200, self._report(result, parts[1], lang))
            elif parts[2] == "alerts.csv":
                self._send(
                    200, alerts_to_csv(result.analysis.alerts), "text/csv", "security_alerts.csv"
                )
            elif parts[2] == "log.csv":
                log = result.events.to_csv(index=False, lineterminator="\n")
                self._send(200, log, "text/csv", "practice_log.csv")
            else:
                self._send(404, "Not found", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def _report(self, result: CheckResult, result_id: str, lang: str) -> str:
        truth_rows, false_alarms = ([], 0)
        if result.truth is not None:
            truth_rows, false_alarms = compare_with_truth(result.truth, result.analysis.alerts)
        return render_report(
            total_events=result.total_rows,
            normal_events=len(result.events) - result.analysis.suspicious_events,
            suspicious_events=result.analysis.suspicious_events,
            alerts=result.analysis.alerts,
            parsing_errors=result.parsing_errors,
            evaluation_report=result.evaluation,
            anomalies=result.analysis.unexplained_anomalies,
            events=result.events,
            lang=lang,
            csv_link=f"/result/{result_id}/alerts.csv",
            log_link=f"/result/{result_id}/log.csv" if result.truth is not None else None,
            truth_rows=truth_rows,
            false_alarms=false_alarms,
            site=True,
        )

    def _json(self, status: int, **values: Any) -> None:
        self._send(status, json.dumps(values, ensure_ascii=False), "application/json")

    def do_POST(self) -> None:
        # The body may be left unread below, so do not reuse the connection.
        self.close_connection = True
        url = urlsplit(self.path)
        lang = self._language(url.query)
        origins = {f"http://{host}" for host in self._allowed_hosts()}
        if (
            self.headers.get("Host") not in self._allowed_hosts()
            or self.headers.get("Origin") not in origins
        ):
            self._send(403, "Forbidden", "text/plain")
            return
        actions = {
            "/check": self._check,
            "/practice": self._practice,
            "/train": self._train,
            "/train/reset": self._reset_model,
            "/selftest": self._start_self_test,
        }
        action = actions.get(url.path)
        if action is None:
            self._send(404, "Not found", "text/plain")
            return
        try:
            action(lang)
        except (CheckError, TrainingError) as exc:
            text = exc.message(lang) if isinstance(exc, CheckError) else (
                TEXT[lang]["errors"][str(exc)]
            )
            self._json(400, error=text)
        except Exception:
            traceback.print_exc()
            self._json(500, error=TEXT[lang]["errors"]["failed"])

    def _body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if length < 0:
            raise CheckError("not_csv")
        if length > DEFAULT_MAX_FILE_SIZE_BYTES:
            raise CheckError("too_big")
        return self.rfile.read(length)

    def _check(self, lang: str) -> None:
        result_id = self.server.keep(check_upload(self._body()))
        self._json(200, url=f"/result/{result_id}?lang={lang}")

    def _practice(self, lang: str) -> None:
        try:
            options = json.loads(self._body())
            days, accounts = int(options["days"]), int(options["accounts"])
        except (ValueError, KeyError, TypeError) as exc:
            raise CheckError("bad_numbers") from exc
        if not (
            PRACTICE_DAYS[0] <= days <= PRACTICE_DAYS[1]
            and PRACTICE_ACCOUNTS[0] <= accounts <= PRACTICE_ACCOUNTS[1]
        ):
            raise CheckError("bad_numbers")
        result_id = self.server.keep(practice_result(days, accounts))
        self._json(200, url=f"/result/{result_id}?lang={lang}#truth")

    def _train(self, lang: str) -> None:
        events = parse_upload(self._body()).valid_events
        with self.server.training:
            learned = train_on_events(events, CUSTOM_MODEL_PATH)
        self._json(200, message=TEXT[lang]["train_done"].format(**learned))

    def _reset_model(self, lang: str) -> None:
        with self.server.training:
            CUSTOM_MODEL_PATH.unlink(missing_ok=True)
        self._json(200, message=TEXT[lang]["train_reset_done"])

    def _start_self_test(self, lang: str) -> None:
        if not self.server.self_test.start():
            raise CheckError("no_tests")
        self._self_test_status(lang)

    def _self_test_status(self, lang: str) -> None:
        status = self.server.self_test.status()
        names = TEXT[lang]["test_names"]
        for item in status["files"]:
            item["name"] = names.get(item["name"], item["name"])
        self._json(200, **status)


def create_server(port: int = DEFAULT_PORT) -> AppServer:
    """Bind to the port, or to one of the next nine when it is taken."""
    if port == 0:
        return AppServer(0)
    for candidate in range(port, port + 10):
        try:
            return AppServer(candidate)
        except OSError:
            continue
    raise OSError(f"Ports {port}-{port + 9} are all in use.")


def serve(port: int = DEFAULT_PORT, open_browser: bool = True) -> int:
    """Run the web app until Ctrl+C."""
    try:
        server = create_server(port)
    except (OSError, OverflowError) as exc:
        print(f"[ERROR] Could not start SecureLog: {exc}")
        return 1
    address = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"SecureLog is running at {address}")
    print("Keep this window open while you use it. Press Ctrl+C to stop.", flush=True)
    if open_browser:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()
    return 0
