"""Live egress-IP rotation through a local mubeng proxy server.

Warden harvests community proxy lists from GitHub, validates every candidate
through the proxy itself, and hands only proxies with a global exit IP to a
loopback ``mubeng`` gateway. mubeng rotates both plain HTTP requests and
HTTPS CONNECT tunnels per request, and every rotated request goes through that
gateway. Warden never rotates a job's egress without an explicit opt-in.

Public proxies are untrusted infrastructure: they can observe traffic and the
mubeng gateway terminates TLS before forwarding it. The gateway stays bound to
loopback only, and the meter trusts only the gateway certificate authority
while destination verification remains enabled inside the meter for any
non-gateway upstream.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_SOURCE_BYTES = 2_000_000
MAX_CANDIDATES = 4_000
MAX_POOL = 500
CHECK_URL = "http://api.ipify.org?format=json"
USER_AGENT = "Warden-IPRotator/1.0 (authorized recon)"
MUBENG_MODULE = "github.com/mubeng/mubeng"
MUBENG_VERSION = "v0.23.0"
MUBENG_INSTALL_HINT = (
    "mubeng was not found; run 'bash warden.sh setup --profile extended' (or "
    f"'go install {MUBENG_MODULE}@{MUBENG_VERSION}') and start the rotator again."
)
WARNING = ("Public proxies are untrusted and can observe traffic. mubeng rotates HTTP and "
           "HTTPS requests through the loopback gateway; HTTPS is terminated by the gateway "
           "and forwarded through a validated proxy. Use rotation only for authorized, "
           "low-sensitivity recon.")

# Each entry names a public repository and the raw file that repository
# publishes. A failed source is reported in the console and does not stop the
# others. Lines may be ``ip:port`` or ``scheme://ip:port``.
DEFAULT_SOURCES = (
    ("TheSpeedX/PROXY-List", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "http"),
    ("clarketm/proxy-list", "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt", "http"),
    ("monosans/proxy-list", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", "http"),
    ("proxifly/free-proxy-list", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", "http"),
    ("ShiftyTR/Proxy-List", "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt", "http"),
    ("mmpx12/proxy-list", "https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt", "http"),
    ("roosterkid/openproxylist", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt", "http"),
    ("zloi-user/hideip.me", "https://raw.githubusercontent.com/zloi-user/hideip.me/main/http.txt", "http"),
    ("hookzof/socks5_list", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt", "socks5"),
    ("vakhov/fresh-proxy-list", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt", "http"),
    ("jetkai/proxy-list", "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt", "http"),
    ("prxchk/proxy-list", "https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt", "http"),
)

PROXY_LINE = re.compile(r"^(?:(?P<scheme>https?|socks5)://)?(?P<host>\[[0-9A-Fa-f:]+\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):(?P<port>[0-9]{1,5})/?$")
EXIT_IP = re.compile(r"(?<![0-9A-Fa-f:.])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:]{2,})(?![0-9A-Fa-f:.])")


class GatewayError(RuntimeError):
    """The loopback mubeng gateway could not be started or reached."""


def _normalize(host: str, port: str, scheme: str) -> str | None:
    try:
        address = ipaddress.ip_address(host.strip("[]"))
        number = int(port)
    except ValueError:
        return None
    if not 1 <= number <= 65535 or not address.is_global:
        return None
    if scheme not in {"http", "https", "socks5"}:
        return None
    text = f"[{address}]" if address.version == 6 else str(address)
    return f"{scheme}://{text}:{number}"


def parse_proxy_lines(text: str, *, scheme: str = "http", limit: int = MAX_CANDIDATES) -> list[str]:
    """Return unique, globally routable proxies from one list body.

    Only explicit host/port pairs are accepted. Hostnames, localhost, private,
    loopback, reserved and malformed addresses are skipped so a list cannot
    turn Warden into a request relay for its own machine.
    """
    if not isinstance(text, str) or not isinstance(limit, int) or limit <= 0:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines()[:limit * 4]:
        line = line.strip().strip('"\'')
        if not line or line.startswith(("#", "//")):
            continue
        match = PROXY_LINE.fullmatch(line)
        if match is None:
            continue
        proxy = _normalize(match.group("host"), match.group("port"),
                           (match.group("scheme") or scheme).lower())
        if proxy is None or proxy in seen:
            continue
        seen.add(proxy)
        found.append(proxy)
        if len(found) >= limit:
            break
    return found


def _exit_ip(payload: str) -> str:
    text = payload.strip()[:2048]
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        value = data.get("ip") or data.get("origin") or data.get("query")
        if isinstance(value, str):
            text = value.split(",", 1)[0].strip()
    for candidate in EXIT_IP.findall(text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.is_global:
            return str(address)
    return ""


def mubeng_binary() -> str | None:
    """Resolve the reviewed engine from PATH, then Warden's managed bin dir."""
    found = shutil.which("mubeng")
    if found:
        return found
    try:
        from .environment import managed_bin

        candidate = managed_bin() / "mubeng"
    except Exception:  # noqa: BLE001 - resolution must not break startup
        return None
    return str(candidate) if candidate.is_file() else None


def free_loopback_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


async def _probe_exit(proxy: str, timeout: float = 8.0) -> str:
    """Fetch the check URL through ``proxy`` and return its validated exit IP."""
    import httpx

    async with httpx.AsyncClient(proxy=proxy, timeout=httpx.Timeout(timeout),
                                 verify=True, trust_env=False,
                                 follow_redirects=False) as client:
        response = await client.get(CHECK_URL,
                                    headers={"User-Agent": USER_AGENT,
                                             "Accept": "application/json,text/plain"})
        payload = response.text[:2048] if response.status_code == 200 else ""
    if response.status_code != 200:
        raise ValueError(f"proxy check returned HTTP {response.status_code}")
    exit_ip = _exit_ip(payload)
    if not exit_ip:
        raise ValueError("proxy check returned no valid exit IP")
    return exit_ip


MISSING_HOST_URL = "http://warden-proxy-check.invalid/"


async def _invented_response(proxy: str, timeout: float = 8.0) -> bool:
    """True when ``proxy`` answers a reserved nonexistent host with HTTP < 500.

    An honest forward proxy fails DNS resolution for ``.invalid``. Some free
    proxies instead answer every request with their own page or an error
    cache; treating that as target evidence marked dead hosts live.
    """
    import httpx

    try:
        async with httpx.AsyncClient(proxy=proxy, timeout=httpx.Timeout(timeout),
                                     verify=True, trust_env=False,
                                     follow_redirects=False) as client:
            response = await client.get(MISSING_HOST_URL,
                                        headers={"User-Agent": USER_AGENT,
                                                 "Accept": "text/plain,*/*;q=0.5"})
            return response.status_code < 500
    except Exception:  # noqa: BLE001 - a working proxy fails DNS here
        return False


@dataclass
class ProxyEntry:
    proxy: str
    exit_ip: str = ""
    latency_ms: int = 0
    first_seen: float = field(default_factory=time.time)
    last_checked: float = 0.0
    uses: int = 0
    successes: int = 0
    failures: int = 0

    def view(self) -> dict:
        return {"proxy": self.proxy, "exit_ip": self.exit_ip,
                "latency_ms": self.latency_ms, "uses": self.uses,
                "successes": self.successes, "failures": self.failures,
                "last_checked": self.last_checked}


class MubengGateway:
    """A loopback mubeng proxy server fed with Warden's validated live pool.

    ``spawn`` and ``probe`` are injectable so tests never launch a binary or use
    the network. The listen port is allocated once and reused across restarts,
    so a proxy URL already assigned to a running job stays valid.
    """

    def __init__(self, *, binary: str | None = None, data_dir: Path | str | None = None,
                 host: str = "127.0.0.1", port: int | None = None,
                 rotate_after: int = 1, method: str = "random", timeout: str = "8s",
                 resolver=None, spawn=None, probe=None, version_probe=None,
                 ca_fetcher=None, startup_timeout: float = 30.0):
        if host != "127.0.0.1":
            raise ValueError("the mubeng gateway must bind 127.0.0.1")
        self._binary = binary
        self.resolver = resolver or mubeng_binary
        self.data_dir = Path(data_dir) if data_dir is not None else None
        self.host = host
        self.port = port
        self.rotate_after = max(1, min(1000, int(rotate_after)))
        self.method = method if method in {"random", "sequent"} else "random"
        self.timeout = timeout
        self.spawn = spawn
        self.probe = probe
        self.version_probe = version_probe
        self.ca_fetcher = ca_fetcher
        self.startup_timeout = max(2.0, float(startup_timeout))
        self.process = None
        self.state = "stopped"
        self.last_error = ""
        self.started_at: float | None = None
        self.restarts = 0
        self.exit_ip = ""
        self.version = ""
        self.jobs_ok = 0
        self.jobs_failed = 0
        self._pool_size = 0
        self._proxies_path: Path | None = None
        self._log_path: Path | None = None
        self._temporary_root: Path | None = None
        self.ca_bundle: Path | None = None

    @property
    def running(self) -> bool:
        return self.process is not None and self.process.returncode is None

    @property
    def proxy(self) -> str:
        return f"http://{self.host}:{self.port}" if self.port else ""

    def preflight(self) -> str:
        """Return an actionable error when the engine is missing."""
        if self._binary:
            return ""
        found = self.resolver()
        if not found:
            return MUBENG_INSTALL_HINT
        self._binary = found
        return ""

    def _paths(self) -> tuple[Path, Path, Path]:
        root = self.data_dir
        if root is None:
            try:
                from .environment import data_root

                root = data_root() / "mubeng"
            except Exception:  # noqa: BLE001 - keep rotation usable off-platform
                if self._temporary_root is None:
                    self._temporary_root = Path(tempfile.mkdtemp(prefix="warden-mubeng-"))
                root = self._temporary_root
        root.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            root.chmod(0o700)
        return root, root / "proxies.txt", root / "mubeng.log"

    def write_pool(self, proxies) -> int:
        """Replace the mubeng pool file in place, preserving the watched inode."""
        _root, pool_path, _log_path = self._paths()
        entries: list[str] = []
        seen: set[str] = set()
        for item in proxies:
            if not isinstance(item, str):
                continue
            value = item.strip()
            if not value or value in seen:
                continue
            seen.add(value)
            entries.append(value)
        if not entries:
            return 0
        descriptor = os.open(pool_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write("\n".join(entries) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        with contextlib.suppress(OSError):
            pool_path.chmod(0o600)
        self._proxies_path = pool_path
        self._log_path = pool_path.with_name("mubeng.log")
        self._pool_size = len(entries)
        return len(entries)

    def command(self) -> list[str]:
        if not self._binary or not self.port or self._proxies_path is None:
            raise GatewayError("mubeng gateway has not been prepared")
        return [self._binary, "-a", f"{self.host}:{self.port}",
                "-f", str(self._proxies_path),
                "-r", str(self.rotate_after), "-m", self.method,
                "-t", self.timeout, "--rotate-on-error", "--max-errors", "3",
                "--watch"]

    async def _version(self) -> str:
        binary = self._binary or ""
        if not binary:
            return ""
        try:
            if self.version_probe is not None:
                value = self.version_probe(binary)
                text = value if isinstance(value, str) else (
                    f"{getattr(value, 'stdout', '') or ''}{getattr(value, 'stderr', '') or ''}")
            else:
                result = await asyncio.to_thread(
                    subprocess.run, [binary, "--version"], stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=8, check=False)
                text = f"{result.stdout or ''}{result.stderr or ''}"
        except Exception:  # noqa: BLE001 - the version banner is cosmetic
            return ""
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return (lines[0] if lines else "")[:120]

    def _tail(self, limit: int = 800) -> str:
        if self._log_path is None:
            return ""
        try:
            with open(self._log_path, "rb") as stream:
                stream.seek(0, os.SEEK_END)
                stream.seek(max(0, stream.tell() - limit))
                text = stream.read().decode("utf-8", "replace").strip()
        except OSError:
            return ""
        return f": {text}" if text else ""

    async def _spawn(self) -> None:
        command = self.command()
        if self.spawn is not None:
            self.process = await self.spawn(command, self._log_path)
            return
        assert self._log_path is not None
        with open(self._log_path, "wb") as log:
            self.process = await asyncio.create_subprocess_exec(
                *command, stdin=asyncio.subprocess.DEVNULL, stdout=log,
                stderr=asyncio.subprocess.STDOUT, cwd=str(self._log_path.parent),
                start_new_session=True)

    async def _probe_once(self) -> str:
        if self.probe is not None:
            return await self.probe(self.proxy)
        return await _probe_exit(self.proxy, timeout=8.0)

    async def _load_ca(self) -> None:
        """Save mubeng's CA bundle so the meter can verify its HTTPS certificates."""
        if self.ca_fetcher is not None:
            raw = await self.ca_fetcher(self.proxy)
        else:
            import httpx

            async with httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(8.0),
                                         follow_redirects=False) as client:
                response = await client.get(f"http://{self.host}:{self.port}/cert")
            if response.status_code != 200 or not response.content or len(response.content) > 65_536:
                raise GatewayError(f"mubeng CA export failed with HTTP {response.status_code}")
            raw = response.content
        if isinstance(raw, str):
            raw = raw.encode("ascii")
        if not isinstance(raw, (bytes, bytearray)) or not raw:
            raise GatewayError("mubeng CA export returned no certificate")
        try:
            text = bytes(raw).decode("ascii")
        except UnicodeDecodeError:
            text = ssl.DER_cert_to_PEM_cert(bytes(raw))
        if "-----BEGIN CERTIFICATE-----" not in text:
            raise GatewayError("mubeng CA export was not a certificate")
        root, _pool, _log = self._paths()
        path = root / "mubeng-ca.pem"
        temporary = path.with_suffix(".pem.tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        self.ca_bundle = path

    async def _wait_ready(self) -> None:
        deadline = time.monotonic() + self.startup_timeout
        last = ""
        while time.monotonic() < deadline:
            if not self.running:
                raise GatewayError("mubeng exited before the gateway was ready" + self._tail())
            try:
                self.exit_ip = await self._probe_once()
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - a slow proxy is expected data
                last = f"{type(exc).__name__}: {exc}"[:200]
            await asyncio.sleep(0.35)
        raise GatewayError(
            f"mubeng did not proxy a request within {int(self.startup_timeout)}s"
            f" ({last})" + self._tail())

    async def _terminate(self) -> None:
        process, self.process = self.process, None
        if process is None:
            return
        if getattr(process, "returncode", None) is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError, OSError):
                    process.kill()
                with contextlib.suppress(Exception):
                    await process.wait()

    async def start(self, proxies) -> dict:
        live = [item for item in proxies if isinstance(item, str) and item.strip()]
        if not live:
            raise GatewayError("no live proxies are available for mubeng")
        if not self.running:
            problem = self.preflight()
            if problem:
                raise GatewayError(problem)
            if self.port is None:
                self.port = free_loopback_port(self.host)
            if not self.version:
                self.version = await self._version()
        if self.write_pool(live) == 0:
            raise GatewayError("no live proxies are available for mubeng")
        if self.running:
            return self.view()
        if self.started_at is not None:
            self.restarts += 1
        self.state = "starting"
        self.last_error = ""
        self.exit_ip = ""
        try:
            await self._spawn()
            await self._wait_ready()
            await self._load_ca()
        except BaseException as exc:
            self.last_error = str(exc)[:500]
            await self._terminate()
            self.state = "failed"
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise
        self.state = "running"
        self.started_at = time.time()
        return self.view()

    def update_pool(self, proxies) -> bool:
        if not self.running:
            return False
        return self.write_pool(proxies) > 0

    def report(self, ok: bool) -> None:
        if ok:
            self.jobs_ok += 1
        else:
            self.jobs_failed += 1

    def _discard_temporary_root(self) -> None:
        root, self._temporary_root = self._temporary_root, None
        if root is None:
            return
        shutil.rmtree(root, ignore_errors=True)
        self._proxies_path = None
        self._log_path = None
        self._pool_size = 0

    async def stop(self) -> dict:
        await self._terminate()
        self._discard_temporary_root()
        self.state = "stopped"
        self.exit_ip = ""
        self.started_at = None
        self.ca_bundle = None
        return self.view()

    def view(self) -> dict:
        return {
            "engine": "mubeng",
            "state": self.state,
            "running": self.running,
            "binary": self._binary or "",
            "version": self.version,
            "proxy": self.proxy if self.running else "",
            "host": self.host,
            "port": self.port,
            "pid": getattr(self.process, "pid", None) if self.running else None,
            "rotate_after": self.rotate_after,
            "method": self.method,
            "proxies": self._pool_size,
            "restarts": self.restarts,
            "exit_ip": self.exit_ip,
            "https_egress": "mubeng gateway (CONNECT)",
            "ca_bundle": str(self.ca_bundle) if self.ca_bundle else "",
            "jobs_ok": self.jobs_ok,
            "jobs_failed": self.jobs_failed,
            "started_at": self.started_at,
            "last_error": self.last_error,
            "log": str(self._log_path) if self._log_path else "",
        }


class IpRotator:
    """Harvest GitHub lists, validate proxies, and drive the mubeng gateway.

    ``fetcher``, ``validator`` and ``gateway`` are injectable so tests never use
    the network. ``fetcher(source)`` and ``validator(proxy)`` are async.
    """

    def __init__(self, *, event=None, sources=DEFAULT_SOURCES, check_url: str = CHECK_URL,
                 interval: int = 600, concurrency: int = 200, timeout: float = 5.0,
                 max_candidates: int = MAX_CANDIDATES, max_pool: int = MAX_POOL,
                 fetcher=None, validator=None, gateway=None):
        self.event = event or (lambda kind, **data: None)
        self.sources = tuple({"name": name, "url": url, "scheme": scheme,
                              "candidates": 0, "added": 0, "error": ""}
                             for name, url, scheme in sources)
        self.check_url = check_url
        self.interval = max(60, int(interval))
        self.concurrency = max(1, min(200, int(concurrency)))
        self.timeout = max(1.0, float(timeout))
        self.max_candidates = max(1, min(20_000, int(max_candidates)))
        self.max_pool = max(1, min(2_000, int(max_pool)))
        self.fetcher = fetcher or self._http_fetch
        self.validator = validator or self._http_validate
        self.gateway = gateway or MubengGateway()
        self.pool: dict[str, ProxyEntry] = {}
        self.state = "stopped"
        self.candidates = 0
        self.dead = 0
        self.last_refresh: float | None = None
        self.last_error = ""
        self.started_at: float | None = None
        self.task: asyncio.Task | None = None
        self.manual_task: asyncio.Task | None = None
        self._refreshing = False

    @property
    def available(self) -> bool:
        return self.state in {"starting", "running"} and bool(self.pool)

    @property
    def gateway_ready(self) -> bool:
        # running means the mubeng process exists; state becomes running only
        # after the gateway passed its probe and exported its CA bundle.
        return (self.available and self.gateway.running
                and getattr(self.gateway, "state", "running") == "running")

    def next_proxy(self) -> str | None:
        """Return the running mubeng gateway for every rotated request.

        HTTP and HTTPS both use the loopback gateway. There is no per-job pool
        proxy or direct fallback, so a tool cannot bypass mubeng.
        """
        if not self.gateway_ready:
            return None
        return self.gateway.proxy or None

    def report(self, proxy: str, ok: bool) -> None:
        entry = self.pool.get(proxy)
        if entry is not None:
            if ok:
                entry.successes += 1
            else:
                entry.failures += 1
            return
        if proxy and proxy == getattr(self.gateway, "proxy", None):
            self.gateway.report(ok)

    def start(self) -> dict:
        if self.task is not None and not self.task.done():
            return self.view()
        problem = self.gateway.preflight()
        if problem:
            self.state = "failed"
            self.last_error = problem
            self.event("ip_rotator_failed", reason=problem)
            return self.view()
        self.state = "starting"
        self.last_error = ""
        self.started_at = self.started_at or time.time()
        self.task = asyncio.create_task(self._loop())
        self.event("ip_rotator_started", engine="mubeng")
        return self.view()

    async def stop(self) -> dict:
        tasks = [task for task in (self.task, self.manual_task)
                 if task is not None and not task.done()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.task = self.manual_task = None
        await self.gateway.stop()
        self.state = "stopped"
        self.event("ip_rotator_stopped", pool=len(self.pool))
        return self.view()

    def refresh_soon(self) -> dict:
        """Start a one-shot revalidation without blocking the caller's IPC reply."""
        if self._refreshing or (self.manual_task is not None and not self.manual_task.done()):
            return {**self.view(), "refreshing": True}
        if self.state == "stopped":
            self.state = "starting"
        self.started_at = self.started_at or time.time()
        self.manual_task = asyncio.create_task(self._manual_refresh())
        return self.view()

    async def _manual_refresh(self) -> None:
        try:
            await self._harvest()
            # Update mubeng's watched pool file now instead of at the next scheduled sync.
            if self.gateway.running:
                await self._sync_gateway()
        finally:
            if self.task is None or self.task.done():
                self.state = "stopped"

    async def refresh(self) -> dict:
        if self._refreshing:
            return {**self.view(), "refreshing": True}
        await self._harvest()
        return self.view()

    def view(self, limit: int = 200) -> dict:
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("pool limit must be from 1 to 1000")
        entries = sorted(self.pool.values(), key=lambda item: (item.latency_ms, item.proxy))
        gateway = self.gateway.view()
        return {
            "engine": "mubeng",
            "state": self.state,
            "running": self.task is not None and not self.task.done(),
            "available": self.available,
            "gateway_ready": self.gateway_ready,
            "proxy": gateway.get("proxy") or None,
            "pool_size": len(self.pool),
            "pool": [entry.view() for entry in entries[:limit]],
            "pool_truncated": len(entries) > limit,
            "candidates": self.candidates,
            "dead": self.dead,
            "sources": [dict(item) for item in self.sources],
            "check_url": self.check_url,
            "interval": self.interval,
            "last_refresh": self.last_refresh,
            "started_at": self.started_at,
            "next_refresh": (self.last_refresh or time.time()) + self.interval if self.task else None,
            "last_error": self.last_error,
            "refreshing": self._refreshing or (self.manual_task is not None and not self.manual_task.done()),
            "gateway": gateway,
            "warning": WARNING,
        }

    # -- harvesting -----------------------------------------------------
    async def _loop(self) -> None:
        try:
            await self._harvest()
            await self._sync_gateway()
            if self.state == "failed":
                # Leave Start available for an explicit retry instead of a task
                # that looks alive but has no working gateway.
                return
            next_refresh = time.monotonic() + self.interval
            retry_at = 0.0
            while True:
                await asyncio.sleep(2)
                if self.gateway.running:
                    if time.monotonic() >= next_refresh:
                        await self._harvest()
                        await self._sync_gateway()
                        next_refresh = time.monotonic() + self.interval
                elif (self.gateway.started_at is not None
                      and time.monotonic() >= retry_at):
                    # The gateway had become ready before; restore it with the
                    # current validated pool instead of waiting a full interval.
                    await self._sync_gateway()
                    retry_at = time.monotonic() + 10
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - rotation must not stop the daemon
            self.state = "failed"
            self.last_error = f"{type(exc).__name__}: {exc}"[:500]
            self.event("ip_rotator_failed", reason=self.last_error)

    async def _sync_gateway(self) -> None:
        if not self.pool:
            self.last_error = "no live proxies passed validation; mubeng was not started"
            return
        try:
            if self.gateway.running:
                self.gateway.update_pool(list(self.pool))
            else:
                await self.gateway.start(list(self.pool))
            if self.gateway.running:
                self.state = "running"
                self.last_error = ""
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - report and keep the harvester alive
            self.state = "failed"
            self.last_error = f"{type(exc).__name__}: {exc}"[:500]
            self.event("ip_rotator_gateway_failed", reason=self.last_error)

    async def _harvest(self) -> None:
        self._refreshing = True
        try:
            for row in self.sources:
                row.update(candidates=0, added=0, error="")
            batches = await asyncio.gather(
                *(self._fetch_source(row) for row in self.sources), return_exceptions=True)
            candidates: list[str] = []
            seen: set[str] = set()
            by_source: list[set[str]] = []
            for row, batch in zip(self.sources, batches, strict=True):
                if isinstance(batch, BaseException):
                    row["error"] = f"{type(batch).__name__}: {batch}"[:300]
                    by_source.append(set())
                    continue
                row["candidates"] = len(batch)
                by_source.append(set(batch))
                for proxy in batch:
                    if proxy not in seen:
                        seen.add(proxy)
                        candidates.append(proxy)
            self.candidates = len(candidates)
            live, dead = await self._validate(candidates[:self.max_candidates])
            self.dead = dead
            refreshed = {}
            for result in live:
                proxy = result["proxy"]
                entry = self.pool.get(proxy) or ProxyEntry(proxy=proxy)
                entry.exit_ip = result.get("exit_ip", "") or entry.exit_ip
                entry.latency_ms = max(0, int(result.get("latency_ms", 0)))
                entry.last_checked = time.time()
                refreshed[proxy] = entry
            if refreshed:
                # Keep the most recently validated pool, sorted by measured latency.
                self.pool = dict(sorted(refreshed.items(),
                                        key=lambda item: (item[1].latency_ms, item[0]))[:self.max_pool])
                self.last_error = ""
            else:
                # Never hand mubeng an empty file: the previous validated pool is
                # still the best evidence available, so keep it and report the miss.
                self.last_error = ("validation returned no live proxies; "
                                   "keeping the previous validated pool")
                self.event("ip_rotator_empty", candidates=self.candidates)
            live_keys = set(self.pool)
            for row, owned in zip(self.sources, by_source, strict=True):
                row["added"] = len(owned & live_keys)
            self.last_refresh = time.time()
            self.event("ip_rotator_refreshed", pool=len(self.pool), candidates=self.candidates,
                       dead=dead, sources=len(self.sources))
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - keep the previous pool usable
            self.last_error = f"{type(exc).__name__}: {exc}"[:500]
            self.event("ip_rotator_failed", reason=self.last_error)
        finally:
            self._refreshing = False

    async def _fetch_source(self, row: dict) -> list[str]:
        text = await self.fetcher(dict(row))
        if not isinstance(text, str):
            raise ValueError("source returned no text")
        return parse_proxy_lines(text, scheme=row["scheme"], limit=self.max_candidates)

    async def _validate(self, candidates: list[str]) -> tuple[list[dict], int]:
        semaphore = asyncio.Semaphore(self.concurrency)

        async def check(proxy: str):
            async with semaphore:
                try:
                    return await self.validator(proxy)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001 - a dead proxy is expected data
                    return None

        results = await asyncio.gather(*(check(proxy) for proxy in candidates))
        live = [row for row in results if isinstance(row, dict) and row.get("proxy")]
        return live, len(candidates) - len(live)

    # -- default network operations ------------------------------------
    async def _http_fetch(self, row: dict) -> str:
        import httpx

        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0), verify=True,
                                     trust_env=False, follow_redirects=True,
                                     max_redirects=3) as client:
            async with client.stream("GET", row["url"],
                                     headers={"User-Agent": USER_AGENT,
                                              "Accept": "text/plain,*/*;q=0.5"}) as response:
                if response.status_code != 200:
                    raise ValueError(f"HTTP {response.status_code}")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_SOURCE_BYTES:
                        raise ValueError("source exceeded the 2 MB limit")
        return body.decode("utf-8", "replace")

    async def _http_validate(self, proxy: str) -> dict:
        started = time.monotonic()
        exit_ip = await _probe_exit(proxy, timeout=self.timeout)
        if await _invented_response(proxy, timeout=self.timeout):
            raise ValueError("proxy fabricated a response for a missing host")
        return {"proxy": proxy, "exit_ip": exit_ip,
                "latency_ms": int((time.monotonic() - started) * 1000)}
