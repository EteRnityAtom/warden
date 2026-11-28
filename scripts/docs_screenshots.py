#!/usr/bin/env python3
"""Rebuild the README screenshots from a scripted loopback session.

The session this reproduces:

  * a static fixture site on 127.0.0.1:8099 (links, query parameters, a login
    form) served by a thread inside this process;
  * a throwaway daemon on a temporary data root, started with
    ``--no-auto-setup`` so no tool is installed or repaired;
  * five direct jobs (katana, whatweb, httpx, arjun, nmap) against that
    fixture, then the ``loopback-crawl-triage`` pipeline twice: once with a
    bare ``127.0.0.1:8099`` target (planned as HTTPS, which records a single
    URL) and once with an explicit ``http://127.0.0.1:8099/``;
  * the web console over that daemon, captured page by page through Firefox's
    Marionette driver, which waits for the rendered view instead of the load
    event;
  * the TUI attached to the same daemon, exported with Textual's own
    screenshot and converted to PNG.

Nothing outside 127.0.0.1 is contacted. Only the files named in ``IMAGES`` are
written, and only after the capture that produced them succeeded.

    bash warden.sh --python scripts/docs_screenshots.py [--out DIR]

Needs ``firefox`` (Kali ships firefox-esr) for the console pages and
ImageMagick or rsvg-convert for the TUI export.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import http.server
import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

FIXTURE_PORT = 8099
WEB_PORT = 8765
MARIONETTE_PORT = 2828
TUI_SIZE = (158, 52)
CONSOLE_SIZE = (1600, 1000)
RENDER_TIMEOUT = 30

# Console pages in the order the README shows them, with the document title the
# console sets once that view has been routed.
IMAGES = (
    ("mission", "web-console.png", "Mission control"),
    ("scope", "web-scope.png", "Scope & readiness"),
    ("tools", "web-tools.png", "Tools & readiness"),
    ("jobs", "web-jobs.png", "Jobs & output"),
    ("workflows", "web-workflows.png", "Workflow library"),
    ("runs", "web-runs.png", "Workflow runs"),
)

FIXTURE = {
    "index.html": """<!doctype html><html><head><title>Northwind Training Portal</title>
<link rel="stylesheet" href="/assets/site.css"></head>
<body><h1>Northwind Training Portal</h1>
<nav>
<a href="/about.html">About</a>
<a href="/products.html?category=widgets">Products</a>
<a href="/search?q=recon&page=2">Search</a>
<a href="/login.php?next=/dashboard">Sign in</a>
<a href="/api/v1/users?id=1">Directory</a>
<a href="/download?file=report.pdf">Download</a>
<a href="/static/logo.png">Logo</a>
</nav>
<script src="/assets/site.js"></script>
</body></html>
""",
    "about.html": """<!doctype html><html><head><title>About</title></head><body>
<h1>About</h1><a href="/team.html?filter=all">Team</a>
<a href="/contact.html?topic=support">Contact</a>
</body></html>
""",
    "products.html": """<!doctype html><html><head><title>Products</title></head><body>
<h1>Products</h1><a href="/products.html?category=tools&sort=name">Tools</a>
<a href="/products.html?category=widgets&sort=price">Widgets</a>
<a href="/checkout?cart=empty&step=1">Checkout</a>
</body></html>
""",
    "search": """<!doctype html><html><head><title>Search results</title></head><body>
<h1>Results for your query</h1><a href="/search?q=recon&page=3">Next page</a>
</body></html>
""",
    "team.html": """<!doctype html><html><head><title>Team</title></head><body>
<h1>Team</h1><a href="/team.html?filter=engineering&role=lead">Engineering</a>
</body></html>
""",
    "contact.html": """<!doctype html><html><head><title>Contact</title></head><body>
<h1>Contact</h1><form action="/submit.php" method="post"><input name="email"></form>
</body></html>
""",
    "login.php": """<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1><form action="/session" method="post"><input name="user"><input name="pass"></form>
<a href="/login.php?next=/admin&error=1">Retry</a>
</body></html>
""",
    "download": "report placeholder\n",
    "assets/site.css": "body { font-family: system-ui, sans-serif; margin: 2rem; }\n",
    "assets/site.js": "fetch('/api/v1/status?verbose=true');\n",
    "static/logo.png": "PNG placeholder\n",
}

PIPELINE = """version: 1
name: loopback-crawl-triage
target: {target}
max_targets: 30
max_jobs: 24
timeout: 900
nodes:
  - id: crawl
    tool: katana
    input: target
    output: endpoint

  - id: triage-endpoints
    tool: url-triage
    input:
      from: [crawl]
      kind: endpoint
    output: endpoint
    max_targets: 20
    options:
      unique: endpoint

  - id: params
    tool: arjun
    input:
      from: [triage-endpoints]
      kind: endpoint
    on_upstream_failure: skip
    output: endpoint
    max_targets: 3

  - id: triage
    tool: url-triage
    input:
      from: [crawl, params]
      kind: endpoint
    output: endpoint
    max_targets: 30
    options:
      unique: param
"""


class FixtureHandler(http.server.SimpleHTTPRequestHandler):
    """The fixture site: static pages, plus a redirect for the login form."""

    directory: str = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=self.directory, **kwargs)

    def log_message(self, *args):
        pass

    def end_headers(self):
        self.send_header("X-Powered-By", "Northwind 4.2")
        self.send_header("Server", "nginx/1.24.0")
        super().end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self.send_response(302)
        self.send_header("Location", "/")
        self.end_headers()


class FixtureServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # Browsers drop idle keep-alive connections; that is not a failure here.
        if isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def build_fixture(root: Path) -> None:
    for name, body in FIXTURE.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")


def start_fixture(root: Path) -> FixtureServer:
    handler = type("BoundFixtureHandler", (FixtureHandler,), {"directory": str(root)})
    server = FixtureServer(("127.0.0.1", FIXTURE_PORT), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def daemon_env(data_root: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["XDG_DATA_HOME"] = str(data_root)
    env["PYTHONPATH"] = str(ROOT / "src") + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    env["WARDEN_PYTHON"] = sys.executable
    return env


def warden(
    args: list[str], env: dict[str, str], timeout: int = 180
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "warden.cli", *args],
        check=False,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def start_daemon(env: dict[str, str], log: Path) -> subprocess.Popen:
    handle = log.open("w", encoding="utf-8")
    return subprocess.Popen(
        [sys.executable, "-m", "warden.cli", "daemon", "--no-auto-setup"],
        cwd=ROOT,
        env=env,
        stdout=handle,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
    )


def read_status(env: dict[str, str]) -> dict | None:
    result = warden(["status"], env, timeout=30)
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)["result"]
    except (ValueError, KeyError):
        return None


def wait_ready(env: dict[str, str], timeout: int = 60) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        state = read_status(env)
        if state:
            return state
        time.sleep(1)
    raise SystemExit(f"daemon did not answer within {timeout}s")


def run_session(env: dict[str, str], workdir: Path) -> dict:
    for args in (
        ["run", "katana", "http://127.0.0.1:8099/", "--rate", "5"],
        ["run", "whatweb", "http://127.0.0.1:8099/"],
        ["run", "httpx", "http://127.0.0.1:8099/", "--rate", "5"],
        ["run", "arjun", "http://127.0.0.1:8099/search?q=recon", "--rate", "5"],
        ["run", "nmap", "127.0.0.1", "--ports", "8099"],
    ):
        result = warden(args, env, timeout=300)
        print(f"  {' '.join(args[1:3])}: exit {result.returncode}")
        if result.returncode != 0:
            raise SystemExit(
                f"job failed: {' '.join(args)}\n{result.stdout[-2000:]}{result.stderr[-2000:]}"
            )

    for label, target in (
        ("bare", "127.0.0.1:8099"),
        ("http", "http://127.0.0.1:8099/"),
    ):
        spec = workdir / f"pipeline-{label}.yaml"
        spec.write_text(PIPELINE.format(target=target), encoding="utf-8")
        preview = warden(["pipeline-preview", str(spec)], env)
        if preview.returncode != 0:
            raise SystemExit(
                f"pipeline preview failed:\n{preview.stdout[-2000:]}{preview.stderr[-2000:]}"
            )
        run = warden(["run-pipeline", str(spec)], env, timeout=300)
        print(f"  pipeline ({label}): exit {run.returncode}")
        if run.returncode != 0:
            raise SystemExit(
                f"pipeline failed: {target}\n{run.stdout[-2000:]}{run.stderr[-2000:]}"
            )

    # The pipelines run their stages inside the daemon; wait until the session
    # is idle so every capture shows the same finished work.
    deadline = time.time() + 240
    state = wait_ready(env)
    while time.time() < deadline:
        state = wait_ready(env)
        if (
            not state["running_jobs"]
            and not state["queued_jobs"]
            and state["runs"] >= 2
        ):
            break
        time.sleep(3)
    time.sleep(5)
    return wait_ready(env)


def start_web(env: dict[str, str], log: Path) -> tuple[subprocess.Popen, str]:
    handle = log.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-m", "warden.cli", "web", "--port", str(WEB_PORT)],
        cwd=ROOT,
        env=env,
        stdout=handle,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
    )
    deadline = time.time() + 30
    while time.time() < deadline:
        text = log.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if "token=" in line:
                return proc, line.split()[0]
        if proc.poll() is not None:
            raise SystemExit(f"web console exited early:\n{text[-2000:]}")
        time.sleep(0.5)
    raise SystemExit(
        f"web console did not print a token URL within 30s:\n{log.read_text()[-2000:]}"
    )


class Marionette:
    """The small part of Firefox's Marionette protocol this script needs."""

    process: subprocess.Popen | None = None

    def __init__(self, firefox: str, profile: Path):
        self._next_id = 0
        self._sock = socket.create_connection(("127.0.0.1", MARIONETTE_PORT), timeout=5)
        self._sock.settimeout(60)
        self._read_handshake()
        self.request("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {}}})

    @classmethod
    def launch(cls, firefox: str, profile: Path, log: Path) -> Marionette:
        profile.mkdir(parents=True, exist_ok=True)
        handle = log.open("w", encoding="utf-8")
        process = subprocess.Popen(
            [
                firefox,
                "--headless",
                "--marionette",
                "--no-remote",
                "--profile",
                str(profile),
                "about:blank",
            ],
            stdout=handle,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        deadline = time.time() + 60
        while time.time() < deadline:
            if process.poll() is not None:
                raise SystemExit(
                    f"firefox exited with {process.returncode}; log:\n"
                    + log.read_text(encoding="utf-8", errors="replace")[-2000:]
                )
            try:
                driver = cls(firefox, profile)
                driver.process = process
                return driver
            except OSError:
                time.sleep(0.5)
        process.terminate()
        raise SystemExit(
            "firefox did not open its Marionette port; log:\n"
            + log.read_text(encoding="utf-8", errors="replace")[-2000:]
        )

    def _read_handshake(self) -> dict:
        raw = b""
        while not raw.endswith(b"}"):
            raw += self._sock.recv(1)
        _size, _, payload = raw.partition(b":")
        return json.loads(payload or b"{}")

    def _read_frame(self) -> list:
        length = b""
        while True:
            byte = self._sock.recv(1)
            length += byte
            if byte == b":":
                break
        size = int(length[:-1])
        data = b""
        while len(data) < size:
            data += self._sock.recv(size - len(data))
        return json.loads(data)

    def request(self, name: str, params: dict | None = None):
        self._next_id += 1
        payload = json.dumps([0, self._next_id, name, params or {}]).encode()
        self._sock.sendall(str(len(payload)).encode() + b":" + payload)
        message = self._read_frame()
        error = message[2]
        if error:
            raise SystemExit(f"marionette {name}: {error.get('message') or error}")
        return message[3]

    def size(self, width: int, height: int) -> None:
        self.request("WebDriver:SetWindowRect", {"width": width, "height": height})
        inner = self.request(
            "WebDriver:ExecuteScript",
            {"script": "return [window.innerWidth, window.innerHeight]", "args": []},
        )["value"]
        # Headless Firefox still reserves a little chrome; ask for the
        # difference back so the PNG matches the requested canvas.
        self.request(
            "WebDriver:SetWindowRect",
            {
                "width": width + (width - inner[0]),
                "height": height + (height - inner[1]),
            },
        )

    def script(self, source: str):
        return self.request("WebDriver:ExecuteScript", {"script": source, "args": []})[
            "value"
        ]

    def shoot(self, url: str, title: str, out: Path) -> None:
        for _ in range(2):
            self.request("WebDriver:Navigate", {"url": url})
            deadline = time.time() + RENDER_TIMEOUT
            while time.time() < deadline:
                state = self.script(
                    "const text = document.body ? document.body.innerText : '';"
                    "return {ready: document.readyState, title: document.title,"
                    " text: text.slice(0, 4000),"
                    " rows: document.querySelectorAll('table tbody tr').length,"
                    " cards: document.querySelectorAll('.card, .tool-card').length,"
                    " nav: document.querySelectorAll('.nav-item').length}"
                )
                # The console paints its shell first and fills it from the daemon;
                # wait for that first state load, not just for the load event.
                connected = not (
                    "reconnecting" in state["text"]
                    or "No daemon selected" in state["text"]
                )
                if (
                    state["ready"] == "complete"
                    and title in (state["title"] or "")
                    and state["nav"] > 0
                    and connected
                    and (state["rows"] >= 2 or state["cards"] >= 4)
                ):
                    break
                time.sleep(0.5)
            else:
                continue  # one reload usually clears a stale workspace status
            break
        else:
            raise SystemExit(
                f"{title}: the console view did not render within {RENDER_TIMEOUT}s"
            )
        # Readiness and parameter rollups arrive after the first state fetch,
        # so wait until the text stops changing rather than for a fixed delay.
        previous = None
        stable = 0
        deadline = time.time() + 20
        while time.time() < deadline:
            text = self.script("return document.body.innerText")
            stable = stable + 1 if text == previous else 0
            previous = text
            if stable >= 2:
                break
            time.sleep(0.7)
        # Firefox paints its default light scrollbars over the dark console
        # where the webkit rules do not apply; they are not content.
        self.script(
            "const style = document.createElement('style');"
            "style.textContent = '*{scrollbar-width:none!important}';"
            "document.head.appendChild(style); return true;"
        )
        time.sleep(0.8)
        shot = self.request("WebDriver:TakeScreenshot", {"full": False, "hash": False})
        out.write_bytes(base64.b64decode(shot["value"]))
        if out.stat().st_size < 10_000:
            raise SystemExit(
                f"{title}: screenshot looks empty ({out.stat().st_size} bytes)"
            )

    def close(self) -> None:
        try:
            self.request("WebDriver:DeleteSession")
        except (OSError, SystemExit):
            pass
        try:
            self._sock.close()
        except OSError:
            pass
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()


def svg_to_png(svg: Path, png: Path) -> None:
    for command in (
        ["magick", str(svg), str(png)],
        ["convert", "-density", "96", str(svg), str(png)],
        ["rsvg-convert", "-o", str(png), str(svg)],
    ):
        if shutil.which(command[0]):
            result = subprocess.run(
                command, check=False, capture_output=True, text=True, timeout=120
            )
            if result.returncode == 0 and png.exists():
                return
    raise SystemExit("converting the TUI export needs ImageMagick or rsvg-convert")


def export_tui(socket_path: Path, png: Path, svg: Path) -> None:
    from warden.tui import WardenApp

    async def render() -> None:
        app = WardenApp(socket_path)
        async with app.run_test(size=TUI_SIZE) as pilot:
            for _ in range(24):
                await pilot.pause(0.5)
            svg.write_text(app.export_screenshot(), encoding="utf-8")

    asyncio.run(render())
    svg_to_png(svg, png)


def main() -> int:
    # Progress is read while the daemon works; do not hold it in a buffer.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--out", default=str(ROOT / "docs" / "images"), help="image directory"
    )
    parser.add_argument("--firefox", default=None, help="firefox executable to drive")
    parser.add_argument(
        "--data-root",
        default=None,
        help="keep this daemon data root instead of a temp one",
    )
    args = parser.parse_args()

    firefox = shutil.which(args.firefox or "firefox")
    if not firefox:
        raise SystemExit(
            "firefox not found; install firefox-esr or pass --firefox PATH"
        )
    for tool in ("magick", "convert", "rsvg-convert"):
        if shutil.which(tool):
            break
    else:
        raise SystemExit("converting the TUI export needs ImageMagick or rsvg-convert")
    if _port_open(MARIONETTE_PORT):
        raise SystemExit(
            f"port {MARIONETTE_PORT} is already in use; close the other Firefox first"
        )

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    workdir = Path(tempfile.mkdtemp(prefix="warden-docs-"))
    data_root = Path(args.data_root) if args.data_root else workdir / "data"
    data_root.mkdir(parents=True, exist_ok=True)
    fixture_root = workdir / "fixture"
    fixture_root.mkdir(parents=True, exist_ok=True)
    build_fixture(fixture_root)

    server = start_fixture(fixture_root)
    procs: list[subprocess.Popen] = []
    driver: Marionette | None = None
    written: list[Path] = []
    try:
        env = daemon_env(data_root)
        print(f"daemon on {data_root}")
        procs.append(start_daemon(env, workdir / "daemon.log"))
        state = wait_ready(env)
        print(f"  session {state['instance_id']} ready")

        print("running the fixture session")
        state = run_session(env, workdir)
        print(
            "  jobs {jobs}, candidates {candidates}, endpoints {endpoints}, "
            "parameters {parameters}, runs {runs}".format(**state)
        )
        if state["jobs"] < 11 or state["runs"] < 2:
            raise SystemExit(
                "the session did not reach the recorded shape "
                f"(jobs {state['jobs']}, runs {state['runs']}); refusing to capture"
            )

        web_proc, console_url = start_web(env, workdir / "web.log")
        procs.append(web_proc)
        print(f"console {console_url.split('?')[0]}")

        print("capturing console pages")
        driver = Marionette.launch(
            firefox, workdir / "firefox", workdir / "firefox.log"
        )
        driver.size(*CONSOLE_SIZE)
        for route, name, title in IMAGES:
            path = out / name
            driver.shoot(f"{console_url}#{route}", title, path)
            written.append(path)
            print(f"  {name} ({path.stat().st_size // 1024} KiB)")

        print("capturing the TUI")
        tui_png = out / "tui.png"
        export_tui(Path(state["socket_path"]), tui_png, workdir / "tui.svg")
        written.append(tui_png)
        print(f"  tui.png ({tui_png.stat().st_size // 1024} KiB)")
    finally:
        if driver:
            driver.close()
        for proc in reversed(procs):
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        server.shutdown()
        server.server_close()
        if not args.data_root:
            shutil.rmtree(workdir, ignore_errors=True)

    print(f"wrote {len(written)} images to {out}")
    return 0


def _port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


if __name__ == "__main__":
    raise SystemExit(main())
