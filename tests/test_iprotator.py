import asyncio
import time

import pytest

from warden.core import Controller, Rejected, Scope
from warden.iprotator import (IpRotator, MubengGateway, ProxyEntry, _exit_ip,
                              parse_proxy_lines)


class FakeGateway:
    """Loopback gateway stand-in: no binary, no sockets, no network."""

    def __init__(self, port: int = 41234):
        self.port = port
        self.state = "stopped"
        self._running = False
        self.started_at = None
        self.last_error = ""
        self.pools = []
        self.jobs = []

    @property
    def running(self) -> bool:
        return self._running

    @property
    def proxy(self) -> str:
        return f"http://127.0.0.1:{self.port}" if self._running else ""

    def preflight(self) -> str:
        return ""

    async def start(self, proxies):
        self.pools.append(list(proxies))
        self._running = True
        self.state = "running"
        self.started_at = self.started_at or time.time()
        return self.view()

    async def stop(self):
        self._running = False
        self.state = "stopped"
        return self.view()

    def update_pool(self, proxies):
        self.pools.append(list(proxies))
        return self._running

    def report(self, ok):
        self.jobs.append(ok)

    def view(self):
        return {"engine": "mubeng", "state": self.state, "running": self._running,
                "proxy": self.proxy, "proxies": len(self.pools[-1]) if self.pools else 0,
                "rotate_after": 1, "method": "random", "pid": 111 if self._running else None,
                "restarts": 0, "jobs_ok": sum(self.jobs), "jobs_failed": len(self.jobs) - sum(self.jobs),
                "https_egress": "validated proxy per job",
                "last_error": self.last_error}


class FakeProcess:
    def __init__(self):
        self.pid = 4321
        self.returncode = None
        self.terminated = False

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def kill(self):
        self.returncode = -9

    async def wait(self):
        return self.returncode


def running_controller(*, native_mode: bool = False) -> tuple[Controller, FakeGateway]:
    controller = Controller(Scope(["lab.invalid"]), True, native_mode=native_mode)
    gateway = FakeGateway()
    controller.rotator.gateway = gateway
    controller.rotator.pool = {
        "http://8.8.8.8:3128": ProxyEntry(proxy="http://8.8.8.8:3128", latency_ms=50),
        "http://1.1.1.1:8080": ProxyEntry(proxy="http://1.1.1.1:8080", latency_ms=5),
    }
    controller.rotator.state = "running"
    gateway._running = True
    return controller, gateway


def test_parse_proxy_lines_keeps_only_public_explicit_endpoints():
    text = "\n".join([
        "1.1.1.1:8080",
        "http://8.8.8.8:3128",
        "socks5://[2606:4700:4700::1111]:1080",
        "10.0.0.1:80",
        "127.0.0.1:3128",
        "999.1.1.1:1",
        "1.1.1.1:8080",
        "hostname.example:8080",
        "# comment",
    ])
    assert parse_proxy_lines(text) == [
        "http://1.1.1.1:8080",
        "http://8.8.8.8:3128",
        "socks5://[2606:4700:4700::1111]:1080",
    ]


def test_exit_ip_accepts_json_or_plain_text_and_rejects_non_global():
    assert _exit_ip('{"ip": "8.8.4.4"}') == "8.8.4.4"
    assert _exit_ip("8.8.4.4\n") == "8.8.4.4"
    assert _exit_ip('{"ip": "10.0.0.1"}') == ""
    assert _exit_ip("not-an-ip") == ""


def test_rotator_harvests_validates_and_starts_the_mubeng_gateway():
    async def scenario():
        async def fetch(row):
            if "broken" in row["url"]:
                raise OSError("source unavailable")
            return "1.1.1.1:8080\n8.8.8.8:3128\n"

        async def validate(proxy):
            if "8.8.8.8" in proxy:
                raise OSError("proxy did not answer")
            return {"proxy": proxy, "exit_ip": "8.8.4.4", "latency_ms": 12}

        gateway = FakeGateway()
        rotator = IpRotator(
            sources=(("good", "https://fixture.invalid/good", "http"),
                     ("broken", "https://fixture.invalid/broken", "http")),
            fetcher=fetch, validator=validate, interval=600, gateway=gateway)
        rotator.start()
        for _ in range(600):
            if rotator.gateway_ready:
                break
            await asyncio.sleep(0.005)
        assert set(rotator.pool) == {"http://1.1.1.1:8080"}
        assert rotator.candidates == 2 and rotator.dead == 1
        assert gateway.pools and gateway.pools[0] == ["http://1.1.1.1:8080"]
        assert rotator.next_proxy() == "http://127.0.0.1:41234"
        assert rotator.next_proxy(secure=True) == "http://1.1.1.1:8080"
        assert rotator.pool["http://1.1.1.1:8080"].uses == 1
        rotator.report("http://127.0.0.1:41234", True)
        assert gateway.jobs == [True]
        view = rotator.view()
        assert view["engine"] == "mubeng"
        assert view["proxy"] == "http://127.0.0.1:41234"
        assert view["gateway_ready"] is True
        assert view["gateway"]["https_egress"] == "validated proxy per job"
        assert view["pool_size"] == 1 and view["available"] is True
        assert [row["name"] for row in view["sources"]] == ["good", "broken"]
        assert view["sources"][0]["added"] == 1
        assert "unavailable" in view["sources"][1]["error"]
        stopped = await rotator.stop()
        assert stopped["state"] == "stopped" and stopped["running"] is False
        assert gateway.running is False

    asyncio.run(scenario())


def test_rotator_keeps_the_previous_pool_when_validation_returns_nothing():
    async def scenario():
        calls = {"count": 0}

        async def fetch(row):
            return "1.1.1.1:8080\n"

        async def validate(proxy):
            calls["count"] += 1
            if calls["count"] > 1:
                raise OSError("all dead now")
            return {"proxy": proxy, "exit_ip": "8.8.4.4", "latency_ms": 5}

        rotator = IpRotator(sources=(("one", "https://fixture.invalid/list", "http"),),
                            fetcher=fetch, validator=validate, interval=600,
                            gateway=FakeGateway())
        await rotator.refresh()
        assert len(rotator.pool) == 1
        await rotator.refresh()
        assert len(rotator.pool) == 1
        assert "previous validated pool" in rotator.last_error
        assert rotator.sources[0]["error"] == ""

    asyncio.run(scenario())


def test_mubeng_command_uses_a_loopback_listener_and_private_pool_file(tmp_path):
    async def scenario():
        commands = []
        process = FakeProcess()

        async def spawn(command, log_path):
            commands.append(list(command))
            return process

        async def probe(proxy):
            assert proxy == "http://127.0.0.1:43123"
            return "8.8.4.4"

        gateway = MubengGateway(binary="/usr/local/bin/mubeng", data_dir=tmp_path,
                                port=43123, spawn=spawn, probe=probe,
                                version_probe=lambda binary: "mubeng version 0.23.0")
        view = await gateway.start(["http://1.1.1.1:8080", "http://8.8.8.8:3128",
                                    "http://1.1.1.1:8080"])
        assert view["running"] is True and view["pid"] == 4321
        assert view["proxy"] == "http://127.0.0.1:43123"
        assert view["exit_ip"] == "8.8.4.4"
        assert view["https_egress"] == "validated proxy per job"
        command = commands[0]
        assert command[0] == "/usr/local/bin/mubeng"
        assert command[1:3] == ["-a", "127.0.0.1:43123"]
        assert "-f" in command and str(tmp_path / "proxies.txt") in command
        assert command[command.index("-r") + 1] == "1"
        assert command[command.index("-m") + 1] == "random"
        assert "--rotate-on-error" in command and "--watch" in command
        pool = (tmp_path / "proxies.txt").read_text(encoding="utf-8")
        assert pool == "http://1.1.1.1:8080\nhttp://8.8.8.8:3128\n"
        assert (tmp_path / "proxies.txt").stat().st_mode & 0o777 == 0o600
        gateway.update_pool(["http://9.9.9.9:80"])
        assert (tmp_path / "proxies.txt").read_text(encoding="utf-8") == "http://9.9.9.9:80\n"
        assert len(commands) == 1, "a pool refresh must not restart the listener"
        stopped = await gateway.stop()
        assert stopped["state"] == "stopped" and stopped["running"] is False

    asyncio.run(scenario())


def test_mubeng_fallback_directory_is_reused_and_cleaned(monkeypatch):
    def unavailable():
        raise RuntimeError("no writable data root")

    monkeypatch.setattr("warden.environment.data_root", unavailable)
    gateway = MubengGateway(binary="/usr/local/bin/mubeng")
    gateway.write_pool(["http://1.1.1.1:8080"])
    first = gateway._proxies_path
    assert first is not None and first.read_text(encoding="utf-8") == "http://1.1.1.1:8080\n"
    gateway.write_pool(["http://8.8.8.8:3128"])
    assert gateway._proxies_path == first
    assert first.read_text(encoding="utf-8") == "http://8.8.8.8:3128\n"
    root = first.parent
    assert root.name.startswith("warden-mubeng-")
    asyncio.run(gateway.stop())
    assert not root.exists()
    assert gateway._proxies_path is None


def test_mubeng_gateway_reports_a_missing_binary_and_stops_cleanly():
    gateway = MubengGateway(resolver=lambda: None)
    assert "mubeng was not found" in gateway.preflight()
    rotator = IpRotator(sources=(), gateway=gateway)
    view = rotator.start()
    assert view["state"] == "failed" and "mubeng" in view["last_error"]
    assert view["running"] is False
    assert asyncio.run(rotator.stop())["state"] == "stopped"


def test_controller_uses_gateway_for_http_and_a_validated_proxy_for_https():
    controller, gateway = running_controller()
    options, _command = controller._prepare("httpx", "https://lab.invalid/", {"rotate_ip": True})
    assert options["proxy"] == "http://127.0.0.1:41234"
    assert options["secure_proxy"] == "http://1.1.1.1:8080"
    assert options.get("rotate_ip") is None
    low = controller.rotator.pool["http://1.1.1.1:8080"]
    assert low.uses == 1
    retried, _command = controller._prepare("httpx", "https://lab.invalid/", options)
    assert retried["proxy"] == options["proxy"]
    assert retried["secure_proxy"] == options["secure_proxy"]
    assert low.uses == 1
    empty = Controller(Scope(["lab.invalid"]), True)
    with pytest.raises(Rejected, match="IP rotator"):
        empty._prepare("httpx", "https://lab.invalid/", {"rotate_ip": True})


def test_native_rotation_never_uses_the_tls_intercepting_gateway():
    controller, _gateway = running_controller(native_mode=True)
    options, _command = controller._prepare("httpx", "https://lab.invalid/", {"rotate_ip": True})
    assert options["proxy"] in {"http://1.1.1.1:8080", "http://8.8.8.8:3128"}
    assert options["secure_proxy"] in {"http://1.1.1.1:8080", "http://8.8.8.8:3128"}
    assert "127.0.0.1:41234" not in options["proxy"]


def test_rotator_survives_every_source_failing():
    async def scenario():
        async def fetch(row):
            raise OSError("blocked")

        gateway = FakeGateway()
        rotator = IpRotator(
            sources=(("only", "https://fixture.invalid/list", "http"),),
            fetcher=fetch, interval=600, gateway=gateway)
        rotator.start()
        for _ in range(200):
            if any(row["error"] for row in rotator.sources):
                break
            await asyncio.sleep(0.005)
        assert rotator.pool == {}
        assert rotator.next_proxy() is None
        assert rotator.next_proxy(secure=True) is None
        assert rotator.sources[0]["error"]
        assert gateway.running is False
        assert "no live proxies" in rotator.last_error
        await rotator.stop()

    asyncio.run(scenario())
