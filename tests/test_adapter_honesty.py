"""argv drift and readiness honesty measured against the installed binaries."""

import asyncio
import http.server
import socketserver
import threading

import pytest

from warden.adapters import attack
from warden.catalog import inventory
from warden.core import Controller, Rejected, Scope


class Wildcard(http.server.BaseHTTPRequestHandler):
    """Answers every path with one fixed redirect body."""

    body = b'<html><body>moved to the www host</body></html>'

    def do_GET(self):
        self.send_response(301)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


class PerPath(http.server.BaseHTTPRequestHandler):
    """Answers every path with a different length, as a real site would."""

    def do_GET(self):
        body = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve(handler):
    server = socketserver.TCPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


@pytest.fixture(autouse=True)
def no_cached_probe():
    attack._testssl_flags.cache_clear()
    yield
    attack._testssl_flags.cache_clear()


def fake_binary(tmp_path, name, help_text, executable=True):
    path = tmp_path / name
    path.write_text(f"#!/bin/sh\ncat <<'EOF'\n{help_text}\nEOF\n")
    path.chmod(0o700 if executable else 0o600)
    return path


def test_testssl_drops_a_timeout_the_installed_help_does_not_list(tmp_path, monkeypatch):
    binary = fake_binary(tmp_path, "testssl", "Usage: testssl [options]\n--openssl-timeout  seconds\n"
                                            "--openssl  path\n--quiet\n--warnings  batch")
    monkeypatch.setattr(attack.shutil, "which", lambda name: str(binary))
    monkeypatch.setattr(attack, "testssl_openssl", lambda: "/usr/bin/openssl")

    command = attack.testssl_argv("https://127.0.0.1:8443/", {}, 1)

    assert "--openssl-timeout" in command
    assert "--socket-timeout" not in command


def test_testssl_keeps_a_timeout_the_installed_help_lists(tmp_path, monkeypatch):
    binary = fake_binary(tmp_path, "testssl", "Usage: testssl [options]\n--socket-timeout  seconds\n"
                                            "--openssl-timeout  seconds")
    monkeypatch.setattr(attack.shutil, "which", lambda name: str(binary))
    monkeypatch.setattr(attack, "testssl_openssl", lambda: "/usr/bin/openssl")

    command = attack.testssl_argv("https://127.0.0.1:8443/", {}, 1)

    assert command.count("--socket-timeout") == 1
    assert command.count("--openssl-timeout") == 1


def test_unreadable_testssl_help_passes_no_optional_timeout(tmp_path, monkeypatch):
    binary = fake_binary(tmp_path, "testssl", "")
    monkeypatch.setattr(attack.shutil, "which", lambda name: str(binary))
    monkeypatch.setattr(attack, "testssl_openssl", lambda: "/usr/bin/openssl")

    command = attack.testssl_argv("https://127.0.0.1:8443/", {}, 1)

    assert "--socket-timeout" not in command and "--openssl-timeout" not in command
    assert command[-3:] == ["-p", "-s", "127.0.0.1:8443"]


def test_testssl_native_timeout_is_omitted_when_the_build_lacks_it(tmp_path, monkeypatch):
    from warden.adapters.native_options import apply

    binary = fake_binary(tmp_path, "testssl", "Usage: testssl [options]\n--openssl-timeout  seconds")
    monkeypatch.setattr(attack.shutil, "which", lambda name: str(binary))
    command = apply("testssl", ["testssl", "-p"], {"native_timeout": 9})

    assert "--socket-timeout" not in command


def test_wildcard_lengths_are_constant_for_a_wildcard_host():
    from warden.local_fetch import wildcard_lengths

    server, port = serve(Wildcard)
    try:
        lengths = asyncio.run(wildcard_lengths(None, None, f"http://127.0.0.1:{port}"))
    finally:
        server.shutdown()
    assert lengths == [len(Wildcard.body)] * 2


def test_gobuster_wildcard_abort_names_the_length_to_exclude():
    from warden.core import _gobuster_wildcard_size

    stderr = ["2026/12/12 08:05:02 the server returns a status code that matches the "
              "provided options for non existing urls. "
              "https://app.coderabbit.ai/e0841073-763f-4969-844d-2a09e8362a1f => 200 "
              "(Length: 41322). Please exclude the response length or the status code"]
    assert _gobuster_wildcard_size('gobuster', stderr) == 41322
    assert _gobuster_wildcard_size('ffuf', stderr) is None
    assert _gobuster_wildcard_size('gobuster', ['Progress: 1 / 2']) is None


def test_wildcard_retry_rebuild_keeps_the_meter_proxy(tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\nlogin\n")
    controller = Controller(Scope(["app.coderabbit.ai"]), True,
                            native_mode=True, meter_http=True)
    _options, command = controller._prepare(
        "gobuster", "https://app.coderabbit.ai",
        {"wordlist": str(wordlist), "filter_size": "41322"},
        meter_proxy="http://127.0.0.1:9")
    assert command[command.index("--exclude-length") + 1] == "41322"
    assert command[command.index("--proxy") + 1] == "http://127.0.0.1:9"


def test_wildcard_lengths_are_empty_when_each_path_differs():
    from warden.local_fetch import wildcard_lengths

    server, port = serve(PerPath)
    try:
        lengths = asyncio.run(wildcard_lengths(None, None, f"http://127.0.0.1:{port}"))
    finally:
        server.shutdown()
    assert lengths == []


def test_smoke_names_the_launch_path_for_tools_without_a_spec_adapter():
    async def scenario():
        controller = Controller(Scope(["127.0.0.1/32"]), True, 1, 1)
        try:
            with pytest.raises(Rejected, match="run-source"):
                await controller.smoke("gitleaks", "lab.invalid", {})
            with pytest.raises(Rejected, match="launch-bbot"):
                await controller.smoke("bbot", "lab.invalid", {})
            with pytest.raises(Rejected, match="run-trickest"):
                await controller.smoke("trickest-cli", "lab.invalid", {})
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_a_managed_bin_install_reports_present_without_path(tmp_path, monkeypatch):
    from warden.environment import managed_bin

    monkeypatch.setattr("warden.environment.data_root", lambda: tmp_path)
    on_path = tmp_path / "path"
    on_path.mkdir()
    monkeypatch.setenv("PATH", str(on_path))

    installed = managed_bin() / "gobuster"
    installed.parent.mkdir(parents=True)
    installed.write_text("#!/bin/sh\n")
    installed.chmod(0o700)

    rows = {row["name"]: row for row in inventory()}
    assert rows["gobuster"]["present"] is True
    assert rows["amass"]["present"] is False

    loose = on_path / "amass"
    loose.write_text("#!/bin/sh\n")
    loose.chmod(0o700)
    assert {row["name"]: row for row in inventory()}["amass"]["present"] is True


def test_inventory_names_the_verification_route_and_operator_inputs():
    rows = {row["name"]: row for row in inventory()}

    assert rows["gitleaks"]["verify_with"] == "run-source"
    assert rows["bbot"]["verify_with"] == "launch-bbot"
    assert rows["trickest-cli"]["verify_with"] == "run-trickest"
    assert rows["gobuster"]["verify_with"] == "smoke"
    assert rows["dmarc-recon"]["required_inputs"] == ["dmarc_db"]
    assert rows["gobuster"]["required_inputs"] == []
