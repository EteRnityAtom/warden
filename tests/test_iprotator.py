import asyncio
import hashlib
import json
import time
from types import SimpleNamespace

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
                "https_egress": "mubeng gateway (CONNECT)",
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
    gateway.state = "running"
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
        assert rotator.next_proxy() == "http://127.0.0.1:41234"
        rotator.report("http://127.0.0.1:41234", True)
        assert gateway.jobs == [True]
        view = rotator.view()
        assert view["engine"] == "mubeng"
        assert view["proxy"] == "http://127.0.0.1:41234"
        assert view["gateway_ready"] is True
        assert view["gateway"]["https_egress"] == "mubeng gateway (CONNECT)"
        assert view["pool_size"] == 1 and view["available"] is True
        assert [row["name"] for row in view["sources"]] == ["good", "broken"]
        assert view["sources"][0]["added"] == 1
        assert "unavailable" in view["sources"][1]["error"]
        stopped = await rotator.stop()
        assert stopped["state"] == "stopped" and stopped["running"] is False
        assert gateway.running is False

    asyncio.run(scenario())


def test_manual_refresh_updates_running_gateway_pool_without_restart():
    async def scenario():
        phase = {"list": "1.1.1.1:8080\n"}

        async def fetch(row):
            return phase["list"]

        async def validate(proxy):
            return {"proxy": proxy, "exit_ip": "8.8.4.4", "latency_ms": 5}

        gateway = FakeGateway()
        rotator = IpRotator(sources=(("one", "https://fixture.invalid/list", "http"),),
                            fetcher=fetch, validator=validate, interval=600, gateway=gateway)
        rotator.start()
        for _ in range(600):
            if rotator.gateway_ready:
                break
            await asyncio.sleep(0.005)
        assert gateway.pools == [["http://1.1.1.1:8080"]]

        phase["list"] = "9.9.9.9:80\n"
        view = rotator.refresh_soon()
        assert view["refreshing"] is True
        await rotator.manual_task

        assert set(rotator.pool) == {"http://9.9.9.9:80"}
        assert gateway.pools == [["http://1.1.1.1:8080"], ["http://9.9.9.9:80"]]
        assert gateway.running is True and rotator.gateway_ready is True
        assert rotator.state == "running"
        await rotator.stop()

    asyncio.run(scenario())


def test_manual_refresh_on_stopped_rotator_does_not_start_gateway():
    async def scenario():
        async def fetch(row):
            return "9.9.9.9:80\n"

        async def validate(proxy):
            return {"proxy": proxy, "exit_ip": "8.8.4.4", "latency_ms": 5}

        gateway = FakeGateway()
        rotator = IpRotator(sources=(("one", "https://fixture.invalid/list", "http"),),
                            fetcher=fetch, validator=validate, interval=600, gateway=gateway)
        rotator.refresh_soon()
        await rotator.manual_task
        assert set(rotator.pool) == {"http://9.9.9.9:80"}
        assert gateway.pools == [] and gateway.running is False
        assert rotator.state == "stopped"

    asyncio.run(scenario())


def test_gateway_is_not_ready_while_mubeng_is_still_starting():
    async def scenario():
        async def fetch(row):
            return "1.1.1.1:8080\n"

        async def validate(proxy):
            return {"proxy": proxy, "exit_ip": "8.8.4.4", "latency_ms": 5}

        gateway = FakeGateway()
        rotator = IpRotator(sources=(("one", "https://fixture.invalid/list", "http"),),
                            fetcher=fetch, validator=validate, interval=600, gateway=gateway)
        await rotator.refresh()
        rotator.state = "running"
        gateway._running = True
        gateway.state = "starting"
        assert rotator.gateway_ready is False
        assert rotator.next_proxy() is None
        gateway.state = "running"
        assert rotator.gateway_ready is True
        assert rotator.next_proxy() == "http://127.0.0.1:41234"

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

        async def fetch_ca(proxy):
            assert proxy == "http://127.0.0.1:43123"
            return "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

        gateway = MubengGateway(binary="/usr/local/bin/mubeng", data_dir=tmp_path,
                                port=43123, spawn=spawn, probe=probe,
                                ca_fetcher=fetch_ca,
                                version_probe=lambda binary: "mubeng version 0.23.0")
        view = await gateway.start(["http://1.1.1.1:8080", "http://8.8.8.8:3128",
                                    "http://1.1.1.1:8080"])
        assert view["running"] is True and view["pid"] == 4321
        assert view["proxy"] == "http://127.0.0.1:43123"
        assert view["exit_ip"] == "8.8.4.4"
        assert view["https_egress"] == "mubeng gateway (CONNECT)"
        ca_bundle = tmp_path / "mubeng-ca.pem"
        assert gateway.ca_bundle == ca_bundle
        assert "BEGIN CERTIFICATE" in ca_bundle.read_text(encoding="ascii")
        assert ca_bundle.stat().st_mode & 0o777 == 0o600
        command = commands[0]
        assert command[0] == "/usr/local/bin/mubeng"
        assert command[1:3] == ["-a", "127.0.0.1:43123"]
        assert "-f" in command and str(tmp_path / "proxies.txt") in command
        assert command[command.index("-r") + 1] == "1"
        assert command[command.index("-m") + 1] == "random"
        assert command[command.index("-t") + 1] == "8s"
        assert "--rotate-on-error" in command and "--watch" in command
        pool = (tmp_path / "proxies.txt").read_text(encoding="utf-8")
        assert pool == "http://1.1.1.1:8080\nhttp://8.8.8.8:3128\n"
        assert (tmp_path / "proxies.txt").stat().st_mode & 0o777 == 0o600
        gateway.update_pool(["http://9.9.9.9:80"])
        assert (tmp_path / "proxies.txt").read_text(encoding="utf-8") == "http://9.9.9.9:80\n"
        assert len(commands) == 1, "a pool refresh must not restart the listener"
        stopped = await gateway.stop()
        assert stopped["state"] == "stopped" and stopped["running"] is False
        assert gateway.ca_bundle is None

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


def test_controller_uses_the_mubeng_gateway_for_http_and_https():
    controller, gateway = running_controller()
    options, _command = controller._prepare("httpx", "https://lab.invalid/", {"rotate_ip": True})
    assert options["proxy"] == "http://127.0.0.1:41234"
    assert options["secure_proxy"] == "http://127.0.0.1:41234"
    assert options["rotate_ip"] is True
    assert all(entry.uses == 0 for entry in controller.rotator.pool.values())
    retried, _command = controller._prepare("httpx", "https://lab.invalid/", options)
    assert retried["proxy"] == options["proxy"]
    assert retried["secure_proxy"] == options["secure_proxy"]
    assert all(entry.uses == 0 for entry in controller.rotator.pool.values())
    empty = Controller(Scope(["lab.invalid"]), True)
    with pytest.raises(Rejected, match="IP rotator"):
        empty._prepare("httpx", "https://lab.invalid/", {"rotate_ip": True})


def test_native_rotation_also_uses_the_mubeng_gateway_only():
    controller, _gateway = running_controller(native_mode=True)
    options, _command = controller._prepare("httpx", "https://lab.invalid/", {"rotate_ip": True})
    assert options["proxy"] == "http://127.0.0.1:41234"
    assert options["secure_proxy"] == "http://127.0.0.1:41234"
    assert "1.1.1.1" not in options["proxy"] and "8.8.8.8" not in options["proxy"]
    # A caller-supplied proxy cannot replace the running gateway.
    injected, command = controller._prepare(
        "httpx", "https://lab.invalid/",
        {"rotate_ip": True, "proxy": "http://127.0.0.1:5555",
         "secure_proxy": "http://127.0.0.1:5555"})
    assert injected["proxy"] == "http://127.0.0.1:41234"
    assert injected["secure_proxy"] == "http://127.0.0.1:41234"
    assert "5555" not in " ".join(command)
    controller.rotator.state = "stopped"
    with pytest.raises(Rejected, match="IP rotator"):
        controller._prepare("httpx", "https://lab.invalid/",
                            {"rotate_ip": True, "proxy": "http://127.0.0.1:41234"})


def test_rotated_job_checkpoint_does_not_persist_the_runtime_gateway_proxy(tmp_path):
    from warden.store.checkpoints import CheckpointStore

    controller, _gateway = running_controller()
    store = CheckpointStore(tmp_path / 'checkpoints.sqlite', owner_id='owner-a',
                            pid=10, clock=lambda: 1000.0)
    store.open()
    store.claim_owner()
    store.create_run(run_id='run-1', kind='pipeline', target='lab.invalid',
                     spec={'target': 'lab.invalid', 'nodes': []},
                     scope_sha256=hashlib.sha256(b'lab.invalid').hexdigest(),
                     nodes=[{'node_id': 'probe', 'tool': 'httpx',
                             'target': 'lab.invalid', 'resume_mode': 'restart'}])
    store.add_inputs('run-1', 'probe', ['lab.invalid'])
    input_id = store.inputs_for_node('run-1', 'probe')[0]['input_id']
    controller.checkpoints = store
    options, command = controller._prepare('httpx', 'https://lab.invalid/',
                                           {'rotate_ip': True})
    job = SimpleNamespace(id='job-1', tool='httpx', target='https://lab.invalid/',
                          options=options, command=command, profile='unauth',
                          state='queued', reason='', checkpoint_token=None,
                          checkpoint_run_id=None, checkpoint_node_id=None)
    controller._checkpoint_start_job(job, 'run-1', 'probe', input_id)
    assert job.checkpoint_token
    stored = store.get_job('job-1')
    assert stored['state'] == 'queued'
    saved = json.loads(stored['options_json'])
    assert saved.get('rotate_ip') is True
    assert 'proxy' not in saved and 'secure_proxy' not in saved


def test_passive_provider_collectors_use_the_gateway_without_the_scope_meter():
    controller, _gateway = running_controller()
    assert controller._metered("subfinder", {"rotate_ip": True}) is False
    assert controller._metered("gau", {"rotate_ip": True}) is False
    assert controller._metered("ctfr", {"rotate_ip": True}) is False
    for tool, target in (("subfinder", "lab.invalid"), ("gau", "lab.invalid"),
                         ("ctfr", "lab.invalid")):
        options, command = controller._prepare(tool, target, {"rotate_ip": True})
        assert options["proxy"] == "http://127.0.0.1:41234"
        assert options["secure_proxy"] == "http://127.0.0.1:41234"
        if tool in {"subfinder", "gau"}:
            assert any("http://127.0.0.1:41234" in part for part in command), command


def test_rotation_rejects_exact_args_and_tools_without_a_verified_route():
    controller, _gateway = running_controller()
    with pytest.raises(Rejected, match="exact_args cannot use it"):
        controller._prepare("httpx", "https://lab.invalid/",
                            {"rotate_ip": True, "exact_args": ["httpx", "-u", "{url}"]})
    with pytest.raises(Rejected, match="cannot be routed through mubeng"):
        controller._prepare("dnsx", "lab.invalid", {"rotate_ip": True})


def test_strict_rotation_marks_metered_nodes_and_skips_unrouteable_tools():
    from warden.pipelines import apply_strict_rotation

    controller = Controller(Scope(["lab.invalid"]), True)
    spec = {"nodes": [
        {"id": "subs", "tool": "subfinder", "input": "target", "options": {}},
        {"id": "ct", "tool": "ctfr", "input": "target", "options": {}},
        {"id": "dns", "tool": "dnsx", "input": {"from": ["subs"], "kind": "asset"},
         "options": {}},
        {"id": "probe", "tool": "httpx", "input": {"from": ["dns"], "kind": "asset"},
         "options": {}},
        {"id": "urls", "tool": "gau", "input": {"from": ["probe"], "kind": "endpoint"},
         "options": {}},
        {"id": "local", "tool": "url-triage", "input": {"from": ["urls"], "kind": "endpoint"},
         "options": {}},
        {"id": "tls", "tool": "cero", "input": {"from": ["probe"], "kind": "endpoint"},
         "options": {}},
        {"id": "rooted", "tool": "dnsx", "input": "target", "options": {}},
        {"id": "subtake", "tool": "subzy", "input": {"from": ["rooted"], "kind": "asset"},
         "options": {}},
    ]}
    _, skipped = apply_strict_rotation(controller, spec)
    nodes = {node["id"]: node for node in spec["nodes"]}
    options = {node["id"]: node["options"] for node in spec["nodes"]}
    assert options["subs"].get("rotate_ip") is True
    assert options["ct"].get("rotate_ip") is True
    assert options["probe"].get("rotate_ip") is True
    assert options["urls"].get("rotate_ip") is True
    assert "rotate_ip" not in options["local"]
    assert set(skipped) == {"tls", "dns", "rooted"}
    assert "mubeng" in skipped["tls"] and "mubeng" in skipped["dns"]
    # dnsx is skipped; httpx reads its live upstream directly instead of an
    # empty skipped stage, and a stage that only received the seed gets it back.
    assert nodes["probe"]["input"]["from"] == ["subs"]
    assert nodes["subtake"]["input"]["from"] == []
    assert nodes["subtake"]["input"].get("include_target") is True
    assert "rooted" not in {ref for node in spec["nodes"]
                             for ref in (node.get("input") if isinstance(node.get("input"), dict) else {}).get("from", [])}


def test_strict_rotation_does_not_probe_unresolved_generated_names():
    from warden.pipelines import apply_strict_rotation

    controller = Controller(Scope(["lab.invalid"]), True)
    spec = {"nodes": [
        {"id": "subs", "tool": "subfinder", "input": "target", "options": {}},
        {"id": "perms", "tool": "alterx",
         "input": {"from": ["subs"], "kind": "asset"}, "options": {}},
        {"id": "perms2", "tool": "dnsgen",
         "input": {"from": ["subs"], "kind": "asset"}, "options": {}},
        {"id": "dns", "tool": "dnsx",
         "input": {"from": ["subs", "perms", "perms2"], "kind": "asset"},
         "options": {}},
        {"id": "probe", "tool": "httpx",
         "input": {"from": ["dns"], "kind": "asset"}, "options": {}},
    ]}
    _, skipped = apply_strict_rotation(controller, spec)
    nodes = {node["id"]: node for node in spec["nodes"]}
    assert nodes["probe"]["input"]["from"] == ["subs"]
    assert nodes["probe"]["options"].get("rotate_ip") is True
    assert {"dns", "perms", "perms2"} <= set(skipped)
    assert "generates names" in skipped["perms"]


def test_proxy_validation_rejects_success_for_missing_host(monkeypatch):
    import warden.iprotator as iprotator

    async def probe_ok(proxy, timeout=8.0):
        return "8.8.4.4"

    async def fabricated(proxy, timeout=8.0):
        return True

    async def honest(proxy, timeout=8.0):
        return False

    monkeypatch.setattr(iprotator, "_probe_exit", probe_ok)
    monkeypatch.setattr(iprotator, "_invented_response", fabricated)
    rotator = IpRotator(sources=())
    with pytest.raises(ValueError, match="missing host"):
        asyncio.run(rotator._http_validate("http://198.51.100.10:3128"))
    monkeypatch.setattr(iprotator, "_invented_response", honest)
    result = asyncio.run(rotator._http_validate("http://198.51.100.10:3128"))
    assert result["proxy"] == "http://198.51.100.10:3128"
    assert result["exit_ip"] == "8.8.4.4"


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
        assert rotator.sources[0]["error"]
        assert gateway.running is False
        assert "no live proxies" in rotator.last_error
        await rotator.stop()

    asyncio.run(scenario())
