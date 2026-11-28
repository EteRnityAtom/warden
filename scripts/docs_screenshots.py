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
    screenshot and converted to PNG;
  * the README's tour poster, one frame pulled from ``demo/warden-tour.mp4``
    with ffmpeg, so the still is re-derived from the video instead of being
    kept by hand and drifting away from it.

Nothing outside 127.0.0.1 is contacted. Captures land in a staging directory
beside the output and are moved into place only after every one of them
succeeded, so an interrupted run cannot leave a half-updated set.

    bash warden.sh --python scripts/docs_screenshots.py [--out DIR]

Needs ``firefox`` (Kali ships firefox-esr) for the console pages, ImageMagick or
rsvg-convert for the TUI export, and ``ffmpeg`` to extract the tour still.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import functools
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
from typing import Self

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

FIXTURE_PORT = 8099
WEB_PORT = 8765
MARIONETTE_PORT = 2828
TUI_SIZE = (158, 52)
CONSOLE_SIZE = (1600, 1000)
RENDER_TIMEOUT = 30
EXPECTED_JOBS = 11
EXPECTED_RUNS = 2

# The tour poster: the moment in the recording that shows the web console's
# Jobs & output page for the run the tour's first segment started. The still is
# cut from the committed video on every run, so it cannot show a frame the video
# no longer has.
TOUR_VIDEO = ROOT / "demo" / "warden-tour.mp4"
TOUR_STILL = "warden-tour.png"
TOUR_STILL_AT = 30.0

# Console pages in the README's order, with the document title the console sets
# once that view has been routed.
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

# What the console has to show before a shot is taken: the routed view, the
# live link rather than the reconnect banner, and a filled table or deck.
STATE_JS = """
const text = document.body ? document.body.innerText : '';
return {
  ready: document.readyState,
  title: document.title,
  connected: !text.includes('reconnecting') && !text.includes('No daemon selected'),
  rows: document.querySelectorAll('table tbody tr').length,
  cards: document.querySelectorAll('.card, .tool-card').length,
  nav: document.querySelectorAll('.nav-item').length
}
"""

CONVERTERS = (
    ("magick", "{svg}", "{png}"),
    ("convert", "-density", "96", "{svg}", "{png}"),
    ("rsvg-convert", "-o", "{png}", "{svg}"),
)


class FixtureHandler(http.server.SimpleHTTPRequestHandler):
    """The fixture site: static pages, plus a redirect for the login form."""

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
    server = FixtureServer(
        ("127.0.0.1", FIXTURE_PORT),
        functools.partial(FixtureHandler, directory=str(root)),
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def daemon_env(data_root: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["XDG_DATA_HOME"] = str(data_root)
    env["PYTHONPATH"] = str(ROOT / "src") + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    return env


def spawn(args: list[str], env: dict[str, str], log: Path) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "warden.cli", *args],
        cwd=ROOT,
        env=env,
        stdout=log.open("w", encoding="utf-8"),
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
    )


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


def read_status(env: dict[str, str]) -> dict | None:
    result = warden(["status"], env, timeout=30)
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)["result"]
    except (ValueError, KeyError):
        return None


def wait_status(env: dict[str, str], what: str, timeout: int, done=None) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        state = read_status(env)
        if state and (done is None or done(state)):
            return state
        time.sleep(1)
    raise SystemExit(f"{what} within {timeout}s")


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
        result = warden(["pipeline-preview", str(spec)], env)
        if result.returncode == 0:
            result = warden(["run-pipeline", str(spec)], env, timeout=300)
        print(f"  pipeline ({label}): exit {result.returncode}")
        if result.returncode != 0:
            raise SystemExit(
                f"pipeline failed: {target}\n{result.stdout[-2000:]}{result.stderr[-2000:]}"
            )

    # The pipelines run their stages inside the daemon; wait until the session
    # is idle so every capture shows the same finished work.
    state = wait_status(
        env,
        "the pipeline session did not finish",
        timeout=240,
        done=lambda s: (
            not s["running_jobs"]
            and not s["queued_jobs"]
            and s["runs"] >= EXPECTED_RUNS
        ),
    )
    time.sleep(2)
    return state


def console_url(proc: subprocess.Popen, log: Path) -> str:
    deadline = time.time() + 30
    while time.time() < deadline:
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if "token=" in line:
                return line.split()[0]
        if proc.poll() is not None:
            raise SystemExit(f"web console exited early:\n{log.read_text()[-2000:]}")
        time.sleep(0.5)
    raise SystemExit(f"web console printed no token URL:\n{log.read_text()[-2000:]}")


class Marionette:
    """The small part of Firefox's Marionette protocol this script needs."""

    def __init__(self, firefox: str, profile: Path, log: Path):
        profile.mkdir(parents=True, exist_ok=True)
        self.process = subprocess.Popen(
            [
                firefox,
                "--headless",
                "--marionette",
                "--no-remote",
                "--profile",
                str(profile),
                "about:blank",
            ],
            stdout=log.open("w", encoding="utf-8"),
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
        self._next_id = 0
        self._sock = self._connect(log)
        self._sock.settimeout(60)
        self._skip_handshake()
        self.request("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {}}})

    def _connect(self, log: Path) -> socket.socket:
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.process.poll() is not None:
                break
            try:
                return socket.create_connection(
                    ("127.0.0.1", MARIONETTE_PORT), timeout=5
                )
            except OSError:
                time.sleep(0.5)
        self.process.terminate()
        raise SystemExit(
            f"firefox did not open its Marionette port:\n"
            f"{log.read_text(encoding='utf-8', errors='replace')[-2000:]}"
        )

    def _skip_handshake(self) -> None:
        raw = b""
        while not raw.endswith(b"}"):
            raw += self._sock.recv(1)

    def _read_frame(self) -> list:
        length = b""
        while not length.endswith(b":"):
            length += self._sock.recv(1)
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
        if message[2]:
            raise SystemExit(f"marionette {name}: {message[2].get('message')}")
        return message[3]

    def script(self, source: str):
        return self.request("WebDriver:ExecuteScript", {"script": source, "args": []})[
            "value"
        ]

    def canvas(self, width: int, height: int) -> None:
        self.request("WebDriver:SetWindowRect", {"width": width, "height": height})
        inner = self.script("return [window.innerWidth, window.innerHeight]")
        # Headless Firefox reserves a little chrome; ask for the difference back
        # so the PNG matches the requested canvas.
        self.request(
            "WebDriver:SetWindowRect",
            {
                "width": width + (width - inner[0]),
                "height": height + (height - inner[1]),
            },
        )

    def _rendered(self, url: str, title: str) -> bool:
        self.request("WebDriver:Navigate", {"url": url})
        deadline = time.time() + RENDER_TIMEOUT
        while time.time() < deadline:
            state = self.script(STATE_JS)
            if (
                state["ready"] == "complete"
                and title in (state["title"] or "")
                and state["nav"] > 0
                and state["connected"]
                and (state["rows"] >= 2 or state["cards"] >= 4)
            ):
                return True
            time.sleep(0.5)
        return False

    def _settled(self) -> None:
        """Wait for the follow-up fetches (readiness, rollups) to stop changing text."""
        previous, stable = None, 0
        deadline = time.time() + 20
        while time.time() < deadline and stable < 2:
            text = self.script("return document.body.innerText")
            stable = stable + 1 if text == previous else 0
            previous = text
            time.sleep(0.7)

    def shoot(self, url: str, title: str, out: Path) -> None:
        # A second navigation usually clears a workspace status the daemon had
        # not refreshed yet.
        if not (self._rendered(url, title) or self._rendered(url, title)):
            raise SystemExit(f"{title}: the console view did not render")
        self._settled()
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
            raise SystemExit(f"{title}: screenshot looks empty")

    def close(self) -> None:
        try:
            self.request("WebDriver:DeleteSession")
        except (OSError, SystemExit):
            pass
        self._sock.close()
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()


def ffmpeg() -> str:
    found = shutil.which("ffmpeg")
    if not found:
        raise SystemExit("extracting the tour still needs ffmpeg on PATH")
    return found


def extract_tour_still(video: Path, png: Path, binary: str) -> None:
    """Cut the poster frame out of the tour video into the staging directory."""
    if not video.exists():
        raise SystemExit(f"the tour video is missing: {video}")
    result = subprocess.run(
        [
            binary,
            "-y",
            "-v",
            "error",
            "-ss",
            str(TOUR_STILL_AT),
            "-i",
            str(video),
            "-frames:v",
            "1",
            str(png),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0 or not png.exists():
        raise SystemExit(
            f"ffmpeg produced no still from {video}:\n{result.stderr[-2000:]}"
        )
    if png.stat().st_size < 10_000:
        raise SystemExit(f"the tour still at {TOUR_STILL_AT}s looks empty")


def converter() -> list[str]:
    for command in CONVERTERS:
        if shutil.which(command[0]):
            return list(command)
    raise SystemExit("converting the TUI export needs ImageMagick or rsvg-convert")


def export_tui(socket_path: Path, png: Path, svg: Path, command: list[str]) -> None:
    from warden.tui import WardenApp

    async def render() -> None:
        app = WardenApp(socket_path)
        async with app.run_test(size=TUI_SIZE) as pilot:
            for _ in range(24):
                await pilot.pause(0.5)
            svg.write_text(app.export_screenshot(), encoding="utf-8")

    asyncio.run(render())
    subprocess.run(
        [part.format(svg=svg, png=png) for part in command],
        check=False,
        capture_output=True,
        timeout=120,
    )
    if not png.exists():
        raise SystemExit(f"{command[0]} produced no PNG from the TUI export")


class StagedImages:
    """Captures land beside the output; the block's exit decides what happens.

    Used as a context manager, the staged files are published when the block
    finishes without an exception and thrown away when it raises, so the published
    set is either the whole new one or the whole old one and no caller has to
    remember the order. The staging directory sits in the output's parent, so every
    move is a rename on one filesystem.
    """

    def __init__(self, out: Path):
        self.out = out
        self.published: list[Path] = []
        out.parent.mkdir(parents=True, exist_ok=True)
        self._staging = tempfile.TemporaryDirectory(prefix=".shots-", dir=out.parent)
        self.directory = Path(self._staging.name)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        try:
            if exc_type is None:
                self.out.mkdir(parents=True, exist_ok=True)
                for staged in sorted(self.directory.iterdir()):
                    target = self.out / staged.name
                    os.replace(staged, target)
                    self.published.append(target)
        finally:
            self._staging.cleanup()

    def stage(self, name: str) -> Path:
        return self.directory / name


def port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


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
    convert = converter()
    ffmpeg_binary = ffmpeg()
    if port_open(MARIONETTE_PORT):
        raise SystemExit(
            f"port {MARIONETTE_PORT} is already in use; close the other Firefox first"
        )

    out = Path(args.out)
    images = StagedImages(out)
    workdir = Path(tempfile.mkdtemp(prefix="warden-docs-"))
    data_root = Path(args.data_root) if args.data_root else workdir / "data"
    data_root.mkdir(parents=True, exist_ok=True)
    fixture_root = workdir / "fixture"
    build_fixture(fixture_root)

    server = start_fixture(fixture_root)
    procs: list[subprocess.Popen] = []
    driver: Marionette | None = None
    try:
        # Leaving this block publishes the captures; raising inside it throws
        # them away, so a partial set cannot reach the output directory.
        with images:
            env = daemon_env(data_root)
            print(f"daemon on {data_root}")
            procs.append(
                spawn(["daemon", "--no-auto-setup"], env, workdir / "daemon.log")
            )
            state = wait_status(env, "the daemon did not answer", timeout=60)
            print(f"  session {state['instance_id']} ready")

            print("running the fixture session")
            state = run_session(env, workdir)
            print(
                "  jobs {jobs}, candidates {candidates}, endpoints {endpoints}, "
                "parameters {parameters}, runs {runs}".format(**state)
            )
            if state["jobs"] < EXPECTED_JOBS or state["runs"] < EXPECTED_RUNS:
                raise SystemExit(
                    "the session did not reach the recorded shape "
                    f"(jobs {state['jobs']}, runs {state['runs']}); refusing to capture"
                )

            web = spawn(["web", "--port", str(WEB_PORT)], env, workdir / "web.log")
            procs.append(web)
            console = console_url(web, workdir / "web.log")
            print(f"console {console.split('?')[0]}")

            print("capturing console pages")
            driver = Marionette(firefox, workdir / "firefox", workdir / "firefox.log")
            driver.canvas(*CONSOLE_SIZE)
            for route, name, title in IMAGES:
                staged = images.stage(name)
                driver.shoot(f"{console}#{route}", title, staged)
                print(f"  {name} ({staged.stat().st_size // 1024} KiB)")

            print("capturing the TUI")
            tui = images.stage("tui.png")
            export_tui(Path(state["socket_path"]), tui, workdir / "tui.svg", convert)
            print(f"  tui.png ({tui.stat().st_size // 1024} KiB)")

            print(f"cutting the tour still at {TOUR_STILL_AT}s")
            tour = images.stage(TOUR_STILL)
            extract_tour_still(TOUR_VIDEO, tour, ffmpeg_binary)
            print(f"  warden-tour.png ({tour.stat().st_size // 1024} KiB)")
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

    print(f"wrote {len(images.published)} images to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
