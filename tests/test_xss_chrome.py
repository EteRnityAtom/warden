import asyncio
import html
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

import pytest

from warden import xss_chrome


def _metered_xss_chrome_env(monkeypatch, browsers):
    """The environment a metered xss-chrome job would launch with."""
    from warden.adapters.attack import xss_chrome_argv
    from warden.core import Controller, Job, Scope

    if browsers is None:
        monkeypatch.delenv("PLAYWRIGHT_BROWSERS_PATH", raising=False)
    else:
        monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", browsers)
    target = "http://127.0.0.1:8899/js-sq?q=1"
    controller = Controller(Scope(["127.0.0.1"]), True)  # metered, not native
    job = Job("browser-path", "xss-chrome", target, xss_chrome_argv(target, {}, 3))
    job.meter = SimpleNamespace(job_bucket=SimpleNamespace(rate=1), rate_limited=False,
                                environment=lambda: {}, close=AsyncMock())
    job.meter_url = "http://127.0.0.1:9"
    spawn = AsyncMock(side_effect=RuntimeError("stop before launch"))

    async def scenario():
        try:
            with patch("warden.core.asyncio.create_subprocess_exec", spawn):
                with pytest.raises(RuntimeError, match="stop before launch"):
                    await controller._run_once(job, 1)
        finally:
            await controller.close()
            if job.tool_workspace is not None:
                job.tool_workspace.cleanup()

    asyncio.run(scenario())
    environment = spawn.call_args.kwargs["env"]
    # The job is metered, so the scratch home replaced the operator's home.
    assert environment["HOME"] == environment["XDG_DATA_HOME"] != str(Path.home())
    return job, environment


def test_a_metered_xss_chrome_job_keeps_playwright_on_the_installed_browsers(monkeypatch, tmp_path):
    installed = str(tmp_path / "ms-playwright")
    job, environment = _metered_xss_chrome_env(monkeypatch, installed)
    assert environment["PLAYWRIGHT_BROWSERS_PATH"] == installed


def test_a_metered_xss_chrome_job_defaults_to_the_operator_browser_folder(monkeypatch):
    job, environment = _metered_xss_chrome_env(monkeypatch, None)
    assert environment["PLAYWRIGHT_BROWSERS_PATH"] == str(Path.home() / ".cache" / "ms-playwright")


def test_classify_names_each_reflection_context():
    assert xss_chrome.classify("<p>WX1</p>", "WX1")[0] == "html"
    assert xss_chrome.classify('<input value="WX1">', "WX1")[0] == "attr_dq"
    assert xss_chrome.classify("<input value='WX1'>", "WX1")[0] == "attr_sq"
    assert xss_chrome.classify("<input value=WX1>", "WX1")[0] == "attr_unquoted"
    assert xss_chrome.classify('<a href="WX1">x</a>', "WX1")[0] == "url_attr"
    assert xss_chrome.classify('<script>var a = "WX1";</script>', "WX1")[0] == "js_dq"
    assert xss_chrome.classify("<script>var a = 'WX1';</script>", "WX1")[0] == "js_sq"
    assert xss_chrome.classify("<script>var a = `WX1`;</script>", "WX1")[0] == "js_template"
    assert xss_chrome.classify("<script>var a = WX1;</script>", "WX1")[0] == "js_code"
    assert xss_chrome.classify("<!-- WX1 -->", "WX1")[0] == "comment"
    assert xss_chrome.classify("<p>nothing</p>", "WX1")[0] == "absent"


def test_classify_ignores_a_closed_script_block():
    body = "<script>run()</script><p>WX1</p>"
    assert xss_chrome.classify(body, "WX1")[0] == "html"


def test_every_context_has_a_payload_with_a_token_and_a_source():
    library = xss_chrome.load_payloads()
    for context in xss_chrome.CONTEXTS:
        assert library[context], context
        for entry in library[context]:
            assert "{{T}}" in entry["payload"], entry
            assert entry["source"].startswith("https://portswigger.net/"), entry


class _GuardPage:
    def __init__(self):
        self.pattern = None
        self.handler = None

    def route(self, pattern, handler):
        self.pattern = pattern
        self.handler = handler


class _GuardRoute:
    def __init__(self, url):
        self.request = SimpleNamespace(url=url)
        self.outcome = ""

    def continue_(self):
        self.outcome = "continue"

    def abort(self):
        self.outcome = "abort"


def test_route_guard_allows_only_same_origin_and_inline_requests():
    page = _GuardPage()
    xss_chrome.install_route_guard(page, "https://lab.invalid:8443/start?q=1")
    assert page.pattern == "**/*"

    def outcome(url):
        route = _GuardRoute(url)
        page.handler(route)
        return route.outcome

    assert outcome("https://lab.invalid:8443/app.js") == "continue"
    assert outcome("http://lab.invalid:8443/app.js") == "abort"
    assert outcome("https://lab.invalid/app.js") == "abort"
    assert outcome("https://evil.invalid/app.js") == "abort"
    assert outcome("data:image/png;base64,AA==") == "continue"
    assert outcome("blob:https://lab.invalid:8443/abc") == "continue"
    assert outcome("about:blank") == "continue"
    assert outcome("ws://lab.invalid:8443/socket") == "abort"


def test_browser_arguments_keep_the_sandbox_for_non_root_runs():
    assert xss_chrome.browser_arguments(None, root=False) == ["--disable-dev-shm-usage"]
    assert "--no-sandbox" in xss_chrome.browser_arguments(None, root=True)
    proxied = xss_chrome.browser_arguments("http://127.0.0.1:9", root=False)
    assert "--ignore-certificate-errors" in proxied
    assert "--no-sandbox" not in proxied


def test_discover_forms_skips_cross_origin_actions():
    body = ('<form method="post" action="https://lab.invalid/login"><input name="q"></form>'
            '<form method="post" action="https://evil.invalid/steal"><input name="q"></form>'
            '<form method="post" action="/local"><input name="q"></form>')
    forms = xss_chrome.discover_forms(body, "https://lab.invalid/page")
    assert [form["action"] for form in forms] == [
        "https://lab.invalid/login", "https://lab.invalid/local"]


def test_canary_fetch_follows_only_same_origin_redirects(monkeypatch):
    import httpx

    args = SimpleNamespace(proxy=None, insecure=False)

    def client_class(locations):
        class FakeClient:
            def __init__(self, *args, **kwargs):
                self.seen = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url):
                self.seen.append(url)
                location = locations.get(url)
                if location:
                    return httpx.Response(302, headers={"location": location},
                                          request=httpx.Request("GET", url))
                return httpx.Response(200, text="ok", request=httpx.Request("GET", url))

        return FakeClient

    good = client_class({"https://lab.invalid/start": "/next"})
    monkeypatch.setattr(httpx, "Client", good)
    assert xss_chrome.canary_fetch("https://lab.invalid/start", args, 5) == "ok"

    bad = client_class({"https://lab.invalid/start": "https://evil.invalid/next"})
    monkeypatch.setattr(httpx, "Client", bad)
    with pytest.raises(ValueError, match="left the target origin"):
        xss_chrome.canary_fetch("https://lab.invalid/start", args, 5)


def test_encoding_variants_keep_the_action_and_name_the_variant():
    variants = dict(xss_chrome.encodings("js_dq", '";alert({{T}})//'))
    assert variants["raw"] == '";alert({{T}})//'
    assert "\\u0061lert(" in variants["js_unicode"]
    # Markup does not decode a JS escape, so HTML contexts get no variants.
    assert [name for name, _value in xss_chrome.encodings("html", "<b>x</b>")] == ["raw"]
    assert [name for name, _value in xss_chrome.encodings("html", "<svg onload=alert(1)>")] == ["raw"]


def test_a_payload_family_starts_with_its_own_context():
    library = xss_chrome.load_payloads()
    assert xss_chrome.payloads_for("js_code", library)[0]["payload"] == "alert('{{T}}')"
    # A context with no family of its own must still get HTML attempts.
    library.pop("attr_dq")
    assert xss_chrome.payloads_for("attr_dq", library)[0]["payload"].startswith("<script>")


def _browser_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(args=["--no-sandbox"])
            browser.close()
        return True
    except Exception:  # noqa: BLE001 - any launch failure means "no browser here"
        return False


@pytest.fixture()
def echo_server():
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, body: str):
            payload = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):  # noqa: N802 - the server calls this name
            value = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0]
            self.server.seen.append(value)
            if self.server.escape:
                value = html.escape(value, quote=True)
            self._reply(self.server.template.format(value=value))

        def do_POST(self):  # noqa: N802 - the server calls this name
            length = int(self.headers.get("Content-Length") or 0)
            form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"),
                            keep_blank_values=True)
            value = (form.get("q") or [""])[0]
            self.server.posted.append(value)
            self._reply(self.server.post_template.format(value=value))

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []
    server.posted = []
    server.escape = False
    server.template = '<html><body><p>{value}</p></body></html>'
    server.post_template = '<html><body><p>{value}</p></body></html>'
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def tls_echo_server(tmp_path):
    """The same echo page behind HTTPS with a certificate no client trusts."""
    import ssl
    import subprocess

    certificate, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-keyout", str(key), "-out", str(certificate),
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, capture_output=True)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - the server calls this name
            value = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0]
            body = f"<html><body><p>{value}</p></body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_the_browser_accepts_the_meter_authority_on_https(tls_echo_server, capsys):
    from warden.core import Scope
    from warden.meter import RequestMeter, SharedGovernor

    async def scenario():
        meter = RequestMeter(SharedGovernor(50, 50), Scope(["127.0.0.1"]), 50,
                             lambda kind, **data: None, upstream_tls=False)
        proxy = await meter.start()
        try:
            code = await asyncio.to_thread(
                xss_chrome.main,
                ["--url", f"https://127.0.0.1:{tls_echo_server.server_port}/echo?q=1",
                 "--max-payloads", "4", "--timeout", "10", "--proxy", proxy,
                 "--insecure"])
        finally:
            await meter.close()
        return code, meter.requests

    code, admitted = asyncio.run(scenario())
    records = _records(capsys.readouterr().out)
    assert code == 0
    assert len(records) == 1, records
    assert admitted >= 2, admitted


def _records(output: str) -> list[dict]:
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_a_raw_reflection_gives_one_confirmed_dialog(echo_server, capsys):
    url = f"http://127.0.0.1:{echo_server.server_port}/echo?q=1"
    code = xss_chrome.main(["--url", url, "--max-payloads", "4", "--timeout", "10"])
    records = _records(capsys.readouterr().out)
    assert code == 0
    assert len(records) == 1, records
    record = records[0]
    assert record["type"] == "FINDING"
    assert record["parameter"] == "q"
    assert record["context"] == "html"
    assert record["confidence"] == "confirmed"
    assert record["proof"].startswith("dialog:alert(WX")
    assert record["payload"].startswith("<script>alert(")


@pytest.mark.parametrize("context,quote", (("attr_dq", '"'), ("attr_sq", "'")))
@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_an_attribute_context_confirms(echo_server, capsys, context, quote):
    echo_server.template = (f'<html><body><input name="q" value={quote}{{value}}{quote}>'
                            "</body></html>")
    url = f"http://127.0.0.1:{echo_server.server_port}/echo?q=1"
    code = xss_chrome.main(["--url", url, "--max-payloads", "8", "--timeout", "10"])
    records = _records(capsys.readouterr().out)
    assert code == 0
    assert len(records) == 1, records
    record = records[0]
    assert record["context"] == context, record
    assert record["confidence"] == "confirmed"
    assert record["proof"].startswith("dialog:alert(WX")
    assert record["parameter"] == "q"
    assert record["payload"].startswith(quote), record


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_a_double_quoted_javascript_string_context_confirms(echo_server, capsys):
    echo_server.template = '<html><body><script>var q = "{value}";</script></body></html>'
    url = f"http://127.0.0.1:{echo_server.server_port}/echo?q=1"
    code = xss_chrome.main(["--url", url, "--max-payloads", "8", "--timeout", "10"])
    records = _records(capsys.readouterr().out)
    assert code == 0
    assert len(records) == 1, records
    record = records[0]
    assert record["context"] == "js_dq", record
    assert record["confidence"] == "confirmed"
    assert record["proof"].startswith("dialog:alert(WX")


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_a_single_quoted_javascript_string_context_confirms(echo_server, capsys):
    echo_server.template = "<html><body><script>var q = '{value}';</script></body></html>"
    url = f"http://127.0.0.1:{echo_server.server_port}/echo?q=1"
    code = xss_chrome.main(["--url", url, "--max-payloads", "8", "--timeout", "10"])
    records = _records(capsys.readouterr().out)
    assert code == 0
    assert len(records) == 1, records
    record = records[0]
    assert record["context"] == "js_sq", record
    assert record["confidence"] == "confirmed"
    assert record["proof"].startswith("dialog:alert(WX")
    assert record["payload"].startswith("';"), record


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_an_escaped_reflection_is_never_reported(echo_server, capsys):
    # The parameter is reflected, so the scanner tests it; the page encodes it,
    # so the browser must never open a dialog.
    echo_server.escape = True
    url = f"http://127.0.0.1:{echo_server.server_port}/echo?q=1"
    code = xss_chrome.main(["--url", url, "--max-payloads", "4", "--timeout", "10"])
    assert code == 0
    assert _records(capsys.readouterr().out) == []


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_the_browser_reaches_the_page_through_the_warden_meter(echo_server, capsys):
    from warden.core import Scope
    from warden.meter import RequestMeter, SharedGovernor

    events = []

    async def scenario():
        meter = RequestMeter(SharedGovernor(50, 50), Scope(["127.0.0.1"]), 50,
                             lambda kind, **data: events.append(kind))
        proxy = await meter.start()
        try:
            code = await asyncio.to_thread(
                xss_chrome.main,
                ["--url", f"http://127.0.0.1:{echo_server.server_port}/echo?q=1",
                 "--max-payloads", "4", "--timeout", "10", "--proxy", proxy])
        finally:
            await meter.close()
        return code, meter.requests

    code, admitted = asyncio.run(scenario())
    records = _records(capsys.readouterr().out)
    assert code == 0
    assert len(records) == 1, records
    # The canary fetch and every browser navigation must pass the meter; a
    # loopback bypass would confirm on traffic the daemon never counted.
    assert "request_admitted" in events
    assert admitted >= 2, admitted


def test_the_readiness_probe_answers_inside_a_running_loop():
    # Readiness runs in the daemon's event loop, where Playwright's sync API
    # raises "using Playwright Sync API inside the asyncio loop".
    async def ask():
        return xss_chrome.browser_status()

    status = asyncio.run(ask())
    assert isinstance(status, str)
    assert "asyncio loop" not in status


def test_the_readiness_probe_reports_a_missing_playwright_package(monkeypatch):
    def missing(name):
        raise ModuleNotFoundError("No module named 'playwright'")

    monkeypatch.setattr(xss_chrome, "find_spec", missing)
    status = xss_chrome.browser_status()
    assert status.startswith("playwright is not installed")


def test_xss_chrome_readiness_returns_a_reason_without_playwright(monkeypatch):
    from warden.core import Controller, Scope
    from warden.planning import readiness

    def missing(name):
        raise ModuleNotFoundError("No module named 'playwright'")

    monkeypatch.setattr(xss_chrome, "find_spec", missing)
    controller = Controller(Scope(["lab.invalid"]), True)
    row = readiness(controller, "xss-chrome")
    assert row["ready"] is False
    assert any("playwright is not installed" in reason for reason in row["reasons"])


def test_xss_chrome_argv_allows_unlimited_parameter_and_payload_budgets():
    from warden.adapters.attack import xss_chrome_argv

    command = xss_chrome_argv("https://lab.test/?q=1",
                              {"max_params": 0, "max_payloads": 0}, 100)
    assert command[command.index("--max-params") + 1] == "0"
    assert command[command.index("--max-payloads") + 1] == "0"
    explicit = xss_chrome_argv("https://lab.test/?q=1",
                               {"max_params": 5000, "max_payloads": 50000}, 100)
    assert explicit[explicit.index("--max-params") + 1] == "5000"
    assert explicit[explicit.index("--max-payloads") + 1] == "50000"


def test_negative_xss_chrome_budgets_are_rejected():
    for flag in ("--max-params", "--max-payloads"):
        with pytest.raises(SystemExit) as exit_info:
            xss_chrome.main(["--url", "http://lab.invalid/?q=1", flag, "-1"])
        assert exit_info.value.code == 2


def test_scan_zero_parameter_budget_tests_every_query_and_form_parameter(monkeypatch):
    calls = []

    def confirm(browser, name, canary, args, library, *, tested, url="", action=""):
        calls.append((name, action))
        return None, tested + 1

    monkeypatch.setattr(xss_chrome, "confirm", confirm)
    monkeypatch.setattr(xss_chrome, "canary_fetch", lambda *args, **kwargs: "")
    monkeypatch.setattr(xss_chrome, "discover_forms", lambda *args, **kwargs: [
        {"action": "http://lab.test/post", "names": ["f1", "f2"]}])
    args = SimpleNamespace(params=None, max_params=0, max_payloads=0,
                           stop_after_first=False, skip_forms=False, timeout=1,
                           proxy=None, insecure=False)
    query = "&".join(f"p{number}=1" for number in range(60))
    xss_chrome.scan(object(), f"http://lab.test/?a=1&b=2&{query}", args, {})
    assert len([call for call in calls if not call[1]]) == 62
    assert [name for name, action in calls if action] == ["f1", "f2"]


def test_confirm_zero_payload_budget_tries_every_payload_encoding(monkeypatch):
    attempts = []

    class Browser:
        def new_context(self):
            return SimpleNamespace(new_page=lambda: SimpleNamespace(), close=lambda: None)

    monkeypatch.setattr(xss_chrome, "canary_fetch", lambda *args, **kwargs: "WXTOKEN")
    monkeypatch.setattr(xss_chrome, "classify", lambda body, canary: ("html", "snippet"))
    monkeypatch.setattr(xss_chrome, "payloads_for",
                        lambda context, library: [{"payload": "<b>{{T}}</b>"}])
    monkeypatch.setattr(xss_chrome, "encodings",
                        lambda context, payload: [("raw", payload)])
    monkeypatch.setattr(xss_chrome, "install_route_guard", lambda *args, **kwargs: None)

    def probe(page, target, canary, timeout, **kwargs):
        attempts.append(target)
        return {"proof": "", "dialogs": 0}

    monkeypatch.setattr(xss_chrome, "probe", probe)
    args = SimpleNamespace(max_payloads=0, timeout=1, proxy=None, insecure=False)
    record, tested = xss_chrome.confirm(Browser(), "q", "WXTOKEN", args, {}, tested=0,
                                        url="http://lab.test/?q=1")
    assert record is None and tested == len(attempts) == 2


def test_a_bare_url_is_rejected_only_when_forms_are_skipped(capsys):
    with pytest.raises(SystemExit) as exit_info:
        xss_chrome.main(["--url", "http://127.0.0.1/echo", "--skip-forms"])
    assert exit_info.value.code == 2
    assert "must carry a query parameter" in capsys.readouterr().err


def test_discover_forms_keeps_only_post_fields():
    body = ('<form method="get" action="/search"><input name="s"></form>'
            '<form method="POST" action="/save">'
            '<input name="q" type="text"><textarea name="body"></textarea>'
            '<input name="op" type="submit"><input type="hidden" name="id"></form>')
    forms = xss_chrome.discover_forms(body, "http://lab.test/page")
    assert forms == [{"action": "http://lab.test/save", "names": ["q", "body", "id"]}]


def test_the_spec_launches_the_module_with_the_scoped_url():
    from warden.adapters.registry import get

    command = get("xss-chrome").build_cmd("https://lab.test/?q=1", {"rate": 1}, 100)
    assert command[:4] == [sys.executable, "-u", "-m", "warden.xss_chrome"]
    assert command[command.index("--url") + 1] == "https://lab.test/?q=1"
    # A page URL with no query string is valid now: POST forms are a surface too.
    assert get("xss-chrome").build_cmd("https://lab.test/contact", {"rate": 1}, 100)


def test_the_cli_and_tui_give_the_xss_tool_a_short_entry_point():
    from warden.cli import parser
    from warden.tui import WardenApp

    args = parser().parse_args(["xss", "http://127.0.0.1:8899/post", "--max-payloads", "5"])
    assert args.cmd == "xss" and args.target.endswith("/post") and args.max_payloads == 5
    command = WardenApp._parse_command("xss http://127.0.0.1:8899/post max_payloads=5")
    assert command == {"cmd": "run", "tool": "xss-chrome",
                       "target": "http://127.0.0.1:8899/post",
                       "options": {"max_payloads": 5}}


@pytest.mark.skipif(not _browser_available(), reason="Playwright and Chromium are required")
def test_a_post_form_field_confirms(echo_server, capsys):
    echo_server.template = ('<html><body><form method="post" action="/save">'
                            '<input name="q"></form></body></html>')
    url = f"http://127.0.0.1:{echo_server.server_port}/form"
    code = xss_chrome.main(["--url", url, "--max-payloads", "8", "--timeout", "10"])
    records = _records(capsys.readouterr().out)
    assert code == 0
    assert len(records) == 1, records
    record = records[0]
    assert record["method"] == "POST"
    assert record["parameter"] == "q"
    assert record["form_action"].endswith("/save")
    assert record["context"] == "html"
    assert record["proof"].startswith("dialog:alert(WX")
    assert echo_server.posted, "the form field must reach the server"
