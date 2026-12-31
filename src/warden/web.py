"""Loopback console for a running Warden daemon.

The browser surface covers the operator loop the CLI and TUI expose: prepare and
launch jobs, monitor schedules, pipelines and recipes, save/export/ingest,
snapshot diffing, candidate verification, coverage marks and custom-tool
management. Every action is translated into the same daemon IPC command the CLI
uses, so scope enforcement, argument validation, cancellation and candidate
policy stay in one place.

Safety properties:

* loopback bind; well-formed Host and same-origin Origin/Sec-Fetch-Site checks
* per-process bearer token, required in the ``X-Warden-Token`` header for every
  mutation (a cookie alone is never sufficient, so cross-site POSTs fail)
* JSON content type, 1 MiB body limit and a closed action allowlist
* direct argument vectors, no HTTP-to-shell interpolation or arbitrary IPC
* explicit workspace, preset, save/export and tool-definition writes only
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import re
import secrets
import socket as socket_module
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .findings import TRIAGE_STATES

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
KINDS = ("asset", "endpoint", "service", "finding_candidate")
COVERAGE_STATUS = ("attempted", "candidate", "tested-clean", "not-applicable",
                   "blocked", "verified")
RECIPES = ("subdomain-web", "subdomain-nuclei", "url-params")
MAX_BODY = 1_048_576
MAX_DRAIN = MAX_BODY + 65_536
TARGET_RESTORE_WAIT = 125
UNSET = object()

INDEX = files('warden').joinpath('data/web-console.html').read_text(encoding='utf-8')
SCRIPT = files('warden').joinpath('data/web-console.js').read_bytes()
FAVICON = (b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
           b'<rect width="32" height="32" rx="7" fill="#0b1118"/>'
           b'<path d="M7 8l5 16 4-10 4 10 5-16" fill="none" stroke="#5ce0b2" '
           b'stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>'
           b'</svg>')


class Dashboard:
    """Local operator console; each request binds to one selected daemon."""

    def __init__(self, socket: Path, host: str = "127.0.0.1", port: int = 0, *,
                 open_browser: bool = False, workspace_manager=None, profiles=None,
                 preset_store=None, allowed_hosts=None, auth_file=None):
        from .console_security import allowed_host_set, write_private_auth_file
        if host not in LOOPBACK_HOSTS:
            raise ValueError("the dashboard binds loopback hosts only")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("port must be an integer between 0 and 65535")
        from .presets import PresetStore
        from .web_sessions import WebSessions

        current = Path(socket).expanduser().resolve()
        self.allowed_hosts = allowed_host_set(allowed_hosts)
        self.auth_file = (Path(auth_file) if auth_file is not None
                          else current.parent / "web.url")
        self.sessions = WebSessions(current, manager=workspace_manager, profiles=profiles)
        self.socket = current if current in self.sessions.profiles.values() else next(iter(self.sessions.profiles.values()), None)
        self.preset_store = preset_store if preset_store is not None else PresetStore()
        self.operation_lock = threading.Lock()
        self.state_lock = threading.RLock()
        self._watch_tasks: set[asyncio.Task] = set()
        self.epoch = 0
        self.token = secrets.token_urlsafe(32)
        self._redaction_tokens = [self.token]
        self.open_browser = open_browser
        self.audit: list[dict] = []
        self.workspace_rows = []
        self.audit_lock = threading.Lock()
        handler = type("WardenHandler", (Handler,), {"dashboard": self})
        server_type = ThreadingHTTPServer
        if host == '::1':
            server_type = type('IPv6LoopbackServer', (ThreadingHTTPServer,), {'address_family': socket_module.AF_INET6})
        self.httpd = server_type((host, port), handler)
        self.httpd.daemon_threads = True
        self.host = host
        self.port = self.httpd.server_address[1]
        display_host = '[' + host + ']' if ':' in host else host
        self.base_url = f"http://{display_host}:{self.port}/"
        self.url = self.base_url + "?token=" + self.token
        try:
            write_private_auth_file(self.auth_file, self.url)
        except (OSError, ValueError):
            self.httpd.server_close()
            raise
        self.thread: threading.Thread | None = None
        self.loop = asyncio.new_event_loop()
        def run_loop():
            try:
                self.loop.run_forever()
            finally:
                self.loop.close()
        self.async_thread = threading.Thread(target=run_loop, name='warden-web-ipc', daemon=True)
        self.async_thread.start()
        self.target_restore = []
        self.target_restore_error = ''
        restore_targets = getattr(self.sessions.manager, 'restore_targets', None)
        if restore_targets is not None:
            future = asyncio.run_coroutine_threadsafe(restore_targets(120), self.loop)
            try:
                self.target_restore = future.result(timeout=TARGET_RESTORE_WAIT) or []
            except TimeoutError:
                self.target_restore_error = (
                    f'target restore did not finish within {TARGET_RESTORE_WAIT:g} seconds; '
                    'it continues in the background')
            except Exception as exc:  # noqa: BLE001 - keep the console available if restore fails
                self.target_restore_error = str(exc)[:300]

    def call(self, coroutine, timeout=120):
        async def bounded():
            return await asyncio.wait_for(coroutine, timeout)

        return asyncio.run_coroutine_threadsafe(bounded(), self.loop).result(timeout + 30)

    def fetch(self, payload: dict, timeout: float = 90, *, socket=UNSET):
        from .daemon import request

        target = self.socket if socket is UNSET else socket
        if target is None:
            raise ValueError('no workspace selected; create a workspace first')
        return self.call(request(target, payload), timeout)

    def select(self, socket):
        from .console_security import write_private_auth_file

        with self.state_lock:
            self.socket = socket
            self.token = secrets.token_urlsafe(32)
            self._redaction_tokens = (self._redaction_tokens + [self.token])[-8:]
            self.epoch += 1
            self.url = self.base_url + "?token=" + self.token
            write_private_auth_file(self.auth_file, self.url)
            return self.token

    def record(self, action: str, ok: bool, result: str, workspace=UNSET) -> None:
        from .redaction import redact

        entry = {"time": time.strftime("%H:%M:%S"), "action": action,
                 "ok": ok,
                 "result": redact(str(result), *self._redaction_tokens)[:1000],
                 'workspace': str(self.socket if workspace is UNSET else workspace)}
        with self.audit_lock:
            self.audit.append(entry)
            del self.audit[:-200]

    def audit_view(self, workspace=UNSET) -> list[dict]:
        with self.audit_lock:
            if workspace is UNSET:
                return list(self.audit)
            return [entry for entry in self.audit if entry['workspace'] == str(workspace)]

    def start(self) -> Dashboard:
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="warden-web", daemon=True)
        self.thread.start()
        if self.open_browser:
            threading.Timer(0.4, webbrowser.open, args=(self.url,)).start()
        return self

    def stop(self) -> None:
        from .console_security import remove_private_auth_file

        remove_private_auth_file(self.auth_file, self.url)
        if self.thread is not None:
            self.httpd.shutdown()
        self.httpd.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)
        async def cancel_pending():
            tasks = [task for task in asyncio.all_tasks() if task is not asyncio.current_task()]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if self.loop.is_running():
            try:
                # Not call(): its wait_for wrapper is itself a pending task, so
                # cancel_pending() cancels it, the concurrent future resolves
                # cancelled and stop() raises on CPython 3.11. Submit the
                # canceller directly and bound the wait on this side.
                asyncio.run_coroutine_threadsafe(cancel_pending(), self.loop).result(20)
            finally:
                manager = self.sessions.manager
                children = [child for child in manager._children.values()
                            if manager._child_running(child)]
                if children:
                    # Closing a client leaves completed managed startups alive.
                    # Keep their child watcher valid until they exit.
                    async def retire():
                        await asyncio.gather(*(manager._wait_child(child) for child in children),
                                             return_exceptions=True)
                        self.loop.stop()
                    asyncio.run_coroutine_threadsafe(retire(), self.loop)
                else:
                    self.loop.call_soon_threadsafe(self.loop.stop)
                    self.async_thread.join(timeout=5)


class Handler(BaseHTTPRequestHandler):
    server_version = "warden-web"
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def handle_one_request(self):
        """Treat a client abort as a closed connection, not a server error.

        A browser tab that navigates away or reloads mid-response resets the
        socket. The stdlib handler only catches socket.timeout, so socketserver
        printed a full ConnectionResetError traceback for every aborted poll.
        """
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def _fetch(self, payload, timeout=90):
        fetch = self.dashboard.fetch
        return fetch(payload, timeout=timeout, socket=getattr(self, 'bound_socket', self.dashboard.socket))

    def _surface_statuses(self, surface, search='', limit=1000):
        """Add HTTP evidence that the running daemon's surface may not carry yet.

        ``search``/``limit`` are the same values already applied to ``surface``
        by the daemon. Every row a merge step adds must satisfy the identical
        predicate, and the merged totals must describe exactly the rows in the
        returned list -- otherwise the console can show a row count and a
        "N of M matching" total that disagree (an OSINT or archive host that
        does not match the active search must never be folded in uncounted).
        """
        return self._merge_osint_hosts(
            self._archive_surface_statuses(surface, search, limit), search, limit)

    @staticmethod
    def _host_matches_search(host, domain, needle, technologies=()):
        """Match a host exactly the way the daemon's surface search does.

        The daemon filters subdomains by host, parent domain or technology
        name, so a merge step that only compared host and domain would drop a
        host the operator searched for by its stack.
        """
        if not needle:
            return True
        if needle in str(host or '').casefold() or needle in str(domain or '').casefold():
            return True
        return any(needle in str(item.get('name') or '').casefold()
                   for item in technologies if isinstance(item, dict))

    def _osint_hosts(self):
        """Hosts the OSINT crawler fetched, with a status when the daemon reports it."""
        cached = getattr(self.dashboard, "_osint_host_cache", None)
        if isinstance(cached, tuple) and len(cached) == 2 and time.time() - cached[0] < 20:
            return cached[1]
        try:
            reply = self._fetch({"cmd": "osint", "limit": 1000}, timeout=20)
        except (ConnectionError, OSError, TimeoutError, ValueError):
            return {}
        result = reply.get("result") if isinstance(reply, dict) else None
        if not isinstance(result, dict):
            return {}
        observed = {}
        rows = result.get("host_rows")
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                host = str(row.get("host") or "").strip().lower().rstrip(".")
                code = row.get("status")
                if host and type(code) is int and 200 <= code <= 500:
                    observed[host] = code
        self.dashboard._osint_host_cache = (time.time(), observed)
        return observed

    def _merge_osint_hosts(self, surface, search='', limit=1000):
        """List hosts the crawler reached as live subdomains.

        An OSINT page fetch is an HTTP observation, so a crawled host is live
        even without an httpx probe. When the daemon reports the status it is
        used directly; otherwise the row is live with an unknown code and the
        console renders a LIVE tag rather than inventing a number.

        A host the crawler found that does not match the active ``search`` is
        never folded in: the daemon already filtered ``surface['subdomains']``
        by that same search, and adding an unrelated row here would inflate
        the reported total past what the returned rows actually show (the
        "N of M matching" mismatch this guards against).
        """
        observed = self._osint_hosts()
        if not observed:
            return surface
        from .domains import registrable_domain

        needle = str(search or '').strip().casefold()
        subdomains = [dict(row) for row in surface.get("subdomains") or [] if isinstance(row, dict)]
        counts = {str(key): value for key, value in (surface.get("subdomain_status_counts") or {}).items()
                  if type(value) is int}
        live = int(surface.get("subdomains_live") or sum(counts.values()))
        total = int(surface.get("subdomains_total") or len(subdomains))
        # A truncated daemon view is not the full inventory, so a host missing
        # from it may still exist: never inflate the reported total there.
        count_total = not surface.get("subdomains_truncated")
        by_host = {str(row.get("host") or "").lower(): row for row in subdomains}
        for host, code in sorted(observed.items()):
            domain = registrable_domain(host)
            if not domain or host == domain:
                continue
            row = by_host.get(host)
            if row is None:
                # A crawled host carries no technology fingerprint here, so this
                # merge can only match it by host or parent domain.
                if not self._host_matches_search(host, domain, needle):
                    continue
                row = {"host": host, "domain": domain, "assets": 0, "services": 0,
                       "endpoints": 0, "findings": 0, "parameters": [], "technologies": [],
                       "asn": [], "waf": [], "priority": 0, "evidence": "osint-crawl"}
                subdomains.append(row)
                by_host[host] = row
                if count_total:
                    total += 1
            if not row.get("live"):
                row["live"] = True
                if count_total:
                    live += 1
            if row.get("status") is None and code is not None:
                row["status"] = code
                if count_total:
                    counts[str(code // 100)] = counts.get(str(code // 100), 0) + 1
        subdomains.sort(key=lambda row: (
            not row.get("live"), row.get("status") or 0,
            str(row.get("domain") or ""), str(row.get("host") or "")))
        truncated = bool(surface.get("subdomains_truncated"))
        surface["subdomains"] = subdomains
        surface["subdomains_total"] = max(total, len(subdomains))
        # Every row now present satisfies the active search by construction (an
        # unmatched OSINT host was skipped above). An untruncated view holds
        # every match, so its matched count is the row count. A truncated view
        # only holds one page while its matched count covers the rows that were
        # cut, so replacing it with the row count would report the page size as
        # the total -- the "N of M matching" mismatch this guards against.
        surface["subdomains_matched"] = (
            len(subdomains) if not truncated
            else max(int(surface.get("subdomains_matched") or 0), len(subdomains)))
        surface["subdomains_truncated"] = truncated or len(subdomains) > limit
        surface["subdomains_live"] = live
        surface["subdomain_status_counts"] = counts
        return surface

    def _archive_surface_statuses(self, surface, search='', limit=1000):
        """Backfill HTTP status for daemons that predate the surface field.

        The daemon owns the canonical surface. An older running daemon omits
        probe status, and restarting it would discard the in-memory result set,
        so read the endpoint records from its SQLite archive instead. The
        archive is rewritten every few seconds and is opened read-only here.
        """
        if surface.get("subdomain_status_counts"):
            return surface
        try:
            status = self._fetch({"cmd": "status"})
        except (ConnectionError, OSError, TimeoutError, ValueError):
            return surface
        archive = ((status.get("result") or {}).get("results_db") or {}).get("path")
        if not isinstance(archive, str) or not archive:
            return surface
        import sqlite3

        statuses = {}
        endpoint_counts = {}
        try:
            db = sqlite3.connect(Path(archive).as_uri() + "?mode=ro", uri=True, timeout=2)
            try:
                for (raw,) in db.execute("SELECT raw FROM candidates WHERE kind = 'endpoint'"):
                    try:
                        record = json.loads(raw) if isinstance(raw, str) else None
                    except (TypeError, ValueError):
                        continue
                    if not isinstance(record, dict):
                        continue
                    host = str(record.get("host") or "").strip().lower()
                    code = record.get("status_code")
                    if host:
                        endpoint_counts[host] = endpoint_counts.get(host, 0) + 1
                        if type(code) is int and 200 <= code <= 500:
                            statuses.setdefault(host, set()).add(code)
            finally:
                db.close()
        except (sqlite3.Error, OSError, ValueError):
            return surface
        if not statuses:
            return surface
        rank = {2: 0, 3: 1, 4: 2, 5: 3}
        best = {host: min(codes, key=lambda code: (rank.get(code // 100, 4), code))
                for host, codes in statuses.items()}
        for key in ("hosts", "endpoints", "technologies"):
            for row in surface.get(key) or []:
                if not isinstance(row, dict):
                    continue
                code = best.get(str(row.get("host", "")).lower())
                if code is not None:
                    row.setdefault("status", code)
        needle = str(search or '').strip().casefold()
        counts = {}
        subdomains = [dict(row) for row in surface.get("subdomains") or [] if isinstance(row, dict)]
        seen_hosts = {str(row.get("host", "")).lower() for row in subdomains}
        total = int(surface.get("subdomains_total") or len(subdomains))
        count_total = not surface.get("subdomains_truncated")
        from .domains import registrable_domain

        technologies = {}
        for item in surface.get("technologies") or []:
            host = str(item.get("host", "")).lower()
            key = (str(item.get("name", "")).casefold(), str(item.get("version", "")).casefold())
            if host:
                technologies.setdefault(host, {})[key] = {
                    "name": item.get("name", ""), "version": item.get("version", "")}
        for host, code in best.items():
            if host in seen_hosts:
                continue
            domain = registrable_domain(host)
            if not domain or host == domain:
                continue
            # Same rule as the OSINT merge: a backfilled host that does not
            # match the active search is left out rather than counted uncounted.
            # Technology names count as a match, exactly as in the daemon.
            if not self._host_matches_search(host, domain, needle,
                                             technologies.get(host, {}).values()):
                continue
            subdomains.append({
                "host": host, "domain": domain, "status": code, "live": True,
                "assets": 0, "services": 0, "endpoints": endpoint_counts.get(host, 0),
                "findings": 0, "parameters": [],
                "technologies": sorted(technologies.get(host, {}).values(),
                                       key=lambda item: (item["name"].casefold(),
                                                         item["version"].casefold())),
                "asn": [], "waf": [], "priority": 0,
            })
            seen_hosts.add(host)
            if count_total:
                total += 1
        for row in subdomains:
            code = best.get(str(row.get("host", "")).lower())
            if code is not None:
                row["status"] = code
                row["live"] = True
                if count_total:
                    counts[str(code // 100)] = counts.get(str(code // 100), 0) + 1
        subdomains.sort(key=lambda row: (
            row.get("status") is None, row.get("status") or 0,
            str(row.get("domain", "")), str(row.get("host", ""))))
        truncated = bool(surface.get("subdomains_truncated"))
        surface["subdomains"] = subdomains
        surface["subdomains_total"] = max(total, len(subdomains))
        # Same rule as the OSINT merge: a truncated view counts hosts beyond
        # this page, so its matched/live totals must not be rebuilt from the
        # rows that happen to be here.
        surface["subdomains_matched"] = (
            len(subdomains) if not truncated
            else max(int(surface.get("subdomains_matched") or 0), len(subdomains)))
        surface["subdomains_truncated"] = truncated or len(subdomains) > limit
        if not truncated:
            surface["subdomains_live"] = sum(counts.values())
            surface["subdomain_status_counts"] = counts
        return surface

    def log_message(self, *args):
        return

    def do_GET(self):
        self._dispatch(body=True)

    def do_HEAD(self):
        self._dispatch(body=False)

    def do_POST(self):
        self._post()

    def do_PUT(self):
        self._reject_mutation(405, "only POST /api/action performs actions")

    def do_DELETE(self):
        self._reject_mutation(405, "only POST /api/action performs actions")

    def _dispatch(self, *, body: bool):
        if not self._host_ok():
            self._send(403, {"error": "unexpected Host header"})
            return
        try:
            parts = urlsplit(self.path)
        except ValueError:
            self._send(400, {'error': 'invalid request URL'})
            return
        query = parse_qs(parts.query, keep_blank_values=True)
        if not self._authorized(query):
            self._send(401, {"error": "missing or invalid dashboard token"})
            return
        if parts.path == '/console.js':
            self._respond(200, {'Content-Type': 'application/javascript; charset=utf-8', 'Content-Length': str(len(SCRIPT))}, SCRIPT if body else b'')
            return
        if parts.path == '/favicon.svg':
            self._respond(200, {'Content-Type': 'image/svg+xml', 'Content-Length': str(len(FAVICON))},
                          FAVICON if body else b'')
            return
        if parts.path in ("/", "/index.html"):
            payload = INDEX.replace('__WARDEN_SESSION_TOKEN__', self.bound_token).encode()
            headers = {"Content-Type": "text/html; charset=utf-8",
                       "Content-Length": str(len(payload)),
                       "Set-Cookie": f"warden_token={self.bound_token}; Path=/; HttpOnly; SameSite=Strict"}
            self._respond(200, headers, payload if body else b"")
            return
        if parts.path == '/api/screenshot':
            try:
                root = screenshot_root(self.dashboard, _text(query, 'workspace'),
                                       getattr(self, 'bound_socket', None))
                payload, content_type = _screenshot_payload(_text(query, 'path'), root)
            except ValueError as exc:
                self._send(400, {'error': str(exc)})
                return
            except OSError:
                self._send(404, {'error': 'screenshot is unavailable'})
                return
            self._respond(200, {'Content-Type': content_type,
                                'Content-Length': str(len(payload)),
                                'Content-Disposition': 'inline'},
                          payload if body else b'')
            return
        try:
            result = self._api_with_retry(parts.path, query)
        except KeyError:
            self._send(404, {"error": "unknown dashboard endpoint"})
            return
        except ValueError as exc:
            self._send(400, {"error": str(exc)})
            return
        except ConnectionError as exc:
            self._send(503, {"error": str(exc)})
            return
        except (OSError, TimeoutError) as exc:
            self._send(503, {"error": type(exc).__name__ + ": " + str(exc)})
            return
        if not body:
            self._respond(200, {}, b"")
            return
        self._send(200, result)

    def _api_with_retry(self, path: str, query):
        """Retry a read-only GET across a daemon restart instead of one 503.

        Scoped deliberately to the GET/read path: ``_dispatch`` is the only
        caller, and it is never reached from a mutation (``do_POST`` goes
        through ``_post`` -> ``_locked_action`` -> ``_action`` directly). A
        connection-refused, connection-reset, broken-pipe, or missing-socket
        error is the signature of a daemon between unbind and rebind during a
        restart; a few hundred milliseconds usually outlasts that gap, which
        turns what would be a console full of individual 503s into one slightly
        slower request. A reply timeout is a different thing -- the daemon is
        up but slow -- and is deliberately not retried here, since doing so
        would just double an already-exhausted wait.
        """
        for delay in (0.15, 0.4, None):
            try:
                return self._api(path, query)
            except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError,
                    ConnectionAbortedError, FileNotFoundError):
                if delay is None:
                    raise
                time.sleep(delay)

    def _api(self, path: str, query):
        if path == "/api/status":
            reply = self._fetch({"cmd": "status"})
        elif path == "/api/jobs":
            payload = {"cmd": "jobs", "limit": _int(query, "limit", 200, 1, 500),
                       "offset": _int(query, "offset", 0, 0, 10_000_000)}
            state = _text(query, "state")
            if state:
                payload["state"] = state
            if _bool(query, "active_first"):
                payload["active_first"] = True
            reply = self._fetch(payload)
        elif path == "/api/candidates":
            payload = {"cmd": "candidates", "offset": _int(query, "offset", 0, 0, 10_000_000),
                       "limit": _int(query, "limit", 100, 1, 200),
                       "params_only": _bool(query, "params_only"),
                       "scripts": _bool(query, "scripts")}
            kind = _text(query, "kind")
            if kind:
                if kind not in KINDS:
                    raise ValueError("invalid candidate kind")
                payload["kind"] = kind
            reply = self._fetch(payload)
        elif path == "/api/screenshots":
            from .screenshots import group_screenshot_rows

            reply = self._fetch({"cmd": "candidates", "offset": 0, "limit": 200,
                                 "kind": "endpoint"})
            if reply.get("ok") and isinstance(reply.get("result"), dict):
                rows = (reply["result"].get("candidates")
                        or reply["result"].get("rows") or [])
                if rows:
                    root = screenshot_root(self.dashboard, _text(query, "workspace"),
                                           getattr(self, "bound_socket", None))
                    reply = {**reply, "result": group_screenshot_rows(rows, root)}
        elif path == "/api/surface":
            surface_limit = _int(query, "limit", 1000, 1, 10000)
            surface_search = _text(query, "search")
            reply = self._fetch({"cmd": "surface", "limit": surface_limit,
                                 "search": surface_search,
                                 "endpoint_limit": _int(query, "endpoint_limit", 200, 1, 10_000),
                                 "endpoint_offset": _int(query, "endpoint_offset", 0, 0, 10_000_000),
                                 "endpoint_search": _text(query, "endpoint_search"),
                                 "parameter_limit": _int(query, "parameter_limit", 0, 0, 1_000_000),
                                 "refresh": _bool(query, "refresh")})
            if reply.get("ok") and isinstance(reply.get("result"), dict):
                reply["result"] = self._surface_statuses(reply["result"], surface_search, surface_limit)
        elif path == "/api/db":
            reply = self._fetch({"cmd": "db"}, timeout=60)
        elif path == "/api/candidate":
            reply = self._fetch({"cmd": "candidate-get",
                                          "index": _int(query, "index", 0, 0, 10_000_000)})
        elif path == "/api/finding-groups":
            payload = {"cmd": "finding-groups", "limit": _int(query, "limit", 200, 1, 500)}
            state = _text(query, "state")
            if state:
                if state not in TRIAGE_STATES:
                    raise ValueError("invalid triage state")
                payload["state"] = state
            reply = self._fetch(payload)
        elif path == "/api/tracking":
            payload = {"cmd": "tracking", "limit": _int(query, "limit", 200, 1, 1000)}
            if _bool(query, "shared_only"):
                payload["shared_only"] = True
            reply = self._fetch(payload)
        elif path == "/api/job-output":
            job = _text(query, "job")
            if not job:
                raise ValueError("job is required")
            reply = self._fetch({"cmd": "tool-output", "job": job,
                                          "offset": _int(query, "offset", 0, 0, 10**15)})
            if reply.get("ok"):
                result = dict(reply["result"])
                result["text"] = base64.b64decode(result.pop("base64", "")).decode("utf-8", "replace")
                return result
        elif path == "/api/events":
            reply = self._fetch({"cmd": "events", "limit": _int(query, "limit", 50, 1, 500)})
        elif path == "/api/runs":
            reply = self._fetch({"cmd": "runs"})
        elif path == "/api/monitors":
            reply = self._fetch({"cmd": "monitors"})
        elif path == "/api/osint":
            payload = {"cmd": "osint", "limit": _int(query, "limit", 200, 1, 1000)}
            kind = _text(query, "kind")
            if kind:
                payload["kind"] = kind
            search = _text(query, "search")
            if search:
                payload["search"] = search
            reply = self._fetch(payload)
        elif path == "/api/iprotator":
            reply = self._fetch({"cmd": "iprotator",
                                 "limit": _int(query, "limit", 200, 1, 1000)})
        elif path == "/api/recipes":
            reply = self._fetch({"cmd": "recipes"})
        elif path == "/api/audit":
            return self.dashboard.audit_view(self.bound_socket)
        elif path == "/api/wordlists":
            reply = self._fetch({"cmd": "wordlists", "search": _text(query, "search"),
                                          "limit": _int(query, "limit", 50, 1, 500)})
        elif path == "/api/tools":
            listing = self._fetch({"cmd": "tool-list"})
            if not listing.get("ok"):
                raise ValueError(str(listing.get("error") or "daemon rejected tool list"))
            ready = self._fetch({"cmd": "readiness"}, timeout=120)
            if not ready.get("ok"):
                raise ValueError(str(ready.get("error") or "daemon rejected readiness"))
            rows = ready["result"]
            custom = listing["result"].get("tools", [])
            return {"custom": custom, "readiness": rows,
                    "groups": _tool_groups(rows, {item.get("name") for item in custom if isinstance(item, dict)})}
        elif path == "/api/custom-tool":
            name = _text(query, "name")
            if not name:
                raise ValueError("name is required")
            listing = self._fetch({'cmd': 'tool-list'})
            if not listing.get('ok'):
                raise ValueError(str(listing.get('error') or 'custom tools unavailable'))
            definition = next((item['definition'] for item in listing['result']['tools'] if item['name'] == name), None)
            if definition is None:
                raise ValueError('unknown custom tool')
            import yaml

            return {'name': name, 'text': yaml.safe_dump(definition, sort_keys=False)}
        elif path == '/api/tool-schema':
            reply = self._fetch({'cmd': 'tool-schema', 'tool': _text(query, 'tool')})
        elif path == '/api/results-sessions':
            # Read from disk, not the daemon: a stopped workspace still has the
            # archives it collected, and that is exactly when they matter.
            from .sessions import list_sessions

            return list_sessions(results_root(self.dashboard, _text(query, 'workspace'),
                                              getattr(self, 'bound_socket', None)))
        elif path == '/api/results-session':
            from .sessions import read_candidates

            return read_candidates(results_root(self.dashboard, _text(query, 'workspace'),
                                                getattr(self, 'bound_socket', None)),
                                   _text(query, 'file'),
                                   _int(query, 'offset', 0, 0, 10 ** 9),
                                   _int(query, 'limit', 100, 1, 500))
        elif path == '/api/coverage':
            reply = self._fetch({'cmd': 'coverage', 'target': _text(query, 'target') or None})
        elif path == '/api/evidence':
            reply = self._fetch({'cmd': 'evidence-list', 'job': _text(query, 'job') or None})
        elif path == '/api/evidence-item':
            reply = self._fetch({'cmd': 'evidence-get', 'id': _text(query, 'id')})
        elif path == '/api/run-progress':
            reply = self._fetch({'cmd': 'run-progress', 'run': _text(query, 'run')})
        elif path == '/api/resume-plan':
            run = _text(query, 'run')
            if not run:
                raise ValueError('run is required')
            reply = self._fetch({'cmd': 'resume-plan', 'run': run,
                                 'fresh_budget': _bool(query, 'fresh_budget'),
                                 'retry_failed': _bool(query, 'retry_failed'),
                                 'timeout': _int(query, 'timeout', None, 0)})
        elif path == '/api/checkpoint-runs':
            reply = self._fetch({'cmd': 'checkpoint-runs',
                                 'limit': _int(query, 'limit', 100, 1, 1000)})
        elif path == '/api/pipeline-schedules':
            reply = self._fetch({'cmd': 'pipeline-schedules'})
        elif path == '/api/targets':
            manager = self.dashboard.sessions.manager
            targets = getattr(manager, 'targets', None)
            if targets is None:
                return {'targets': []}
            return {'targets': self.dashboard.call(targets.list_targets(), 120)}
        elif path == '/api/workspaces':
            if self.dashboard.operation_lock.acquire(blocking=False):
                try:
                    profiles = self.dashboard.call(self.dashboard.sessions.view(self.bound_socket))
                    self.dashboard.workspace_rows = profiles
                    busy = False
                finally:
                    self.dashboard.operation_lock.release()
            else:
                profiles, busy = self.dashboard.workspace_rows, True
            return {'selected': next((name for name, path in list(self.dashboard.sessions.profiles.items()) if path == self.bound_socket), None),
                    'profiles': [{**row, 'selected': row['socket'] == str(self.bound_socket)} for row in profiles], 'busy': busy}
        elif path == '/api/presets':
            return self.dashboard.preset_store.list()
        elif path == '/api/preset':
            return self.dashboard.preset_store.get(_text(query, 'name'))
        elif path == '/api/tool-defaults':
            from .prefix_flags import (DIRECTORY_BRUTEFORCE_TOOLS, default_prefix_flags,
                                       pinned_prefix_flags)
            from .tool_defaults import ToolDefaultStore

            store = ToolDefaultStore()
            tool = _text(query, 'tool')
            return {'tool': tool, 'options': store.get(tool),
                    'default_prefix_flags': default_prefix_flags(tool),
                    'pinned_prefix_flags': pinned_prefix_flags(tool),
                    'directory_bruteforce': tool in DIRECTORY_BRUTEFORCE_TOOLS}
        elif path == '/api/workflow-archetypes':
            from .workflow_archetypes import list_archetypes

            return {'archetypes': list_archetypes()}
        elif path == '/api/param-catalog':
            from .param_catalog import catalog_view

            return catalog_view()
        elif path == '/api/param-attacks':
            from .param_attacks import attack_view

            return attack_view()
        elif path == '/api/tool-compatibility':
            from .compatibility import compatibility_matrix

            return compatibility_matrix()
        elif path == '/api/workflow-bindings':
            from .workflow_bindings import WorkflowBindingStore

            store = WorkflowBindingStore()
            profile = _text(query, 'profile')
            if profile:
                return {'profile': profile, 'binding': store.get(profile)}
            return {'bindings': store.list()}
        elif path == '/api/workflow-binding':
            from .workflow_bindings import WorkflowBindingStore

            profile = _text(query, 'profile')
            if not profile:
                raise ValueError('profile is required')
            return {'profile': profile, 'binding': WorkflowBindingStore().get(profile)}
        else:
            raise KeyError(path)
        if not reply.get("ok"):
            raise ValueError(str(reply.get("error") or "daemon rejected the request"))
        return reply["result"]

    def _reject_mutation(self, status: int, error: str):
        """Reject a mutation without reading its body and close the connection.

        Authentication and content-type are decided from the headers. Reading a
        body before returning 401/403 lets an unauthenticated client make the
        server do work (and can block on a slow upload). Closing immediately is
        the safer tradeoff; `Connection: close` tells a well-behaved client not
        to reuse the socket. The oversized-body branch is the one place a
        bounded drain is still needed so a client finishes uploading and can
        read the 413.
        """
        self.close_connection = True
        self._send(status, {"error": error})

    def _post(self):
        if not self._host_ok():
            self._reject_mutation(403, "unexpected Host header")
            return
        try:
            parts = urlsplit(self.path)
        except ValueError:
            self._reject_mutation(400, 'invalid request URL')
            return
        if parts.path != "/api/action":
            self._reject_mutation(405, "only POST /api/action performs actions")
            return
        # A cookie alone is not accepted: requiring a custom header keeps a
        # cross-site form or fetch from mutating the daemon.
        token = self.headers.get("X-Warden-Token") or ""
        if not self._token_matches(token):
            self._reject_mutation(401, "mutations require the dashboard token header")
            return
        if not self._same_origin():
            self._reject_mutation(403, "mutation requires a same-origin request")
            return
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._reject_mutation(415, "action requests must be application/json")
            return
        raw_length = self.headers.get("Content-Length") or ""
        try:
            length = int(raw_length)
        except ValueError:
            self._reject_mutation(411, "action requests need a Content-Length")
            return
        if not 0 < length <= MAX_BODY:
            # Drain a bounded body before replying. Rejecting immediately closes
            # the socket while the client is still uploading, which many clients
            # report as a connection error instead of the intended 413.
            if 0 < length <= MAX_DRAIN:
                try:
                    self.rfile.read(length)
                except OSError:
                    pass
            self.close_connection = True
            self._send(413, {"error": f"request body must be 1 byte to {MAX_BODY} bytes"})
            return
        try:
            payload = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeError, RecursionError):
            self._send(400, {"error": "request body must be a JSON object"})
            return
        if not isinstance(payload, dict):
            self._send(400, {"error": "request body must be a JSON object"})
            return
        action = payload.get("action")
        if not isinstance(action, str) or action not in ACTIONS:
            self._send(400, {"error": "unknown action"})
            return
        try:
            reply = self._locked_action(action, payload, token)
        except ValueError as exc:
            self.dashboard.record(action, False, str(exc), getattr(self, 'bound_socket', self.dashboard.socket))
            self._send(400, {"error": str(exc)})
            return
        except ConnectionError as exc:
            self.dashboard.record(action, False, str(exc), getattr(self, 'bound_socket', self.dashboard.socket))
            self._send(503, {"error": str(exc)})
            return
        except (OSError, TimeoutError) as exc:
            message = type(exc).__name__ + ": " + str(exc)
            self.dashboard.record(action, False, message, getattr(self, 'bound_socket', self.dashboard.socket))
            self._send(503, {"error": message})
            return
        self._send(200, reply, cookie_token=reply.get('session_token'))

    def _locked_action(self, action, payload, token):
        workspace_action = action.startswith('workspace-') or action == 'target-new'
        if workspace_action:
            # Wait briefly for a routine workspace-list refresh to finish. A
            # real workspace change that holds the lock longer still rejects.
            if not self.dashboard.operation_lock.acquire(timeout=2.0):
                raise ValueError('a workspace operation is already in progress; status and Stop remain available')
        try:
            with self.dashboard.state_lock:
                if not self._token_matches(token):
                    raise ValueError('workspace selection changed; reload this console with its current token')
                self.bound_socket = self.dashboard.socket
            return self._action(action, payload)
        finally:
            if workspace_action:
                self.dashboard.operation_lock.release()

    def _action(self, action: str, payload: dict):
        if action in LOCAL_ACTIONS:
            return self._local_action(action, payload)
        options = _options(payload)
        if action in {"prepare", "run", "smoke", "monitor-start"}:
            from .errors import Rejected
            from .prefix_flags import DIRECTORY_BRUTEFORCE_TOOLS
            from .tool_defaults import save_wordlist_default

            tool_name = payload.get("tool")
            wordlist = options.get("wordlist") if isinstance(options, dict) else None
            if (isinstance(tool_name, str) and tool_name in DIRECTORY_BRUTEFORCE_TOOLS
                    and isinstance(wordlist, str) and wordlist.strip()):
                try:
                    save_wordlist_default(tool_name, wordlist)
                except (Rejected, OSError, ValueError):
                    pass  # launch validation reports the exact wordlist error
        if action in {"prepare", "run", "smoke"}:
            tool = _text_field(payload, "tool", limit=64)
            command = {"prepare": "prepare-run", "run": "run", "smoke": "smoke"}[action]
            options = {**options, "timeout": _int_field(payload, "timeout", 0, 0)}
            body = {"cmd": command, "tool": tool,
                    "target": _text_field(payload, "target", limit=4096),
                    "options": options}
            if action == "run" and payload.get("plan"):
                body["plan"] = _text_field(payload, "plan", limit=128)
            if action == "smoke":
                expected = payload.get("expected", "asset")
                if not isinstance(expected, str) or expected not in KINDS:
                    raise ValueError("expected must be a candidate kind")
                body["expected"] = expected
            timeout = 300 if action == "smoke" else 90
        elif action == "stop-job":
            body = {"cmd": "kill", "job": _text_field(payload, "job", limit=64)}
            timeout = 90
        elif action == "fix":
            body = {"cmd": "fix", "job": _text_field(payload, "job", limit=64)}
            timeout = 120
        elif action == "stop-run":
            body = {"cmd": "run-stop", "run": _text_field(payload, "run", limit=64)}
            timeout = 90
        elif action == "checkpoint-run-delete":
            body = {"cmd": "checkpoint-run-delete",
                    "run": _text_field(payload, "run", limit=64)}
            timeout = 300
        elif action == "resume-run":
            body = {"cmd": "resume-run", "run": _text_field(payload, "run", limit=64),
                    "fresh_budget": _bool_field(payload, "fresh_budget"),
                    "timeout": _int_field(payload, "timeout", None, 0)}
            timeout = 120
        elif action == "save":
            body = {"cmd": "save", "path": _text_field(payload, "path", limit=4096),
                    "force": _bool_field(payload, "force")}
            timeout = 300
        elif action == "export":
            body = {"cmd": "export", "path": _text_field(payload, "path", limit=4096),
                    "format": _choice_field(payload, "format", {"ndjson", "csv", "markdown", "html", "sarif"}, "ndjson"),
                    "params_only": _bool_field(payload, "params_only")}
            kind = _optional_field(payload, "kind", 32)
            if kind:
                if kind not in KINDS:
                    raise ValueError("kind must be a candidate kind")
                body["kind"] = kind
            for name in ("job", "run"):
                value = _optional_field(payload, name, 64)
                if value:
                    body[name] = value
            timeout = 120
        elif action == "ingest":
            body = {"cmd": "ingest", "path": _text_field(payload, "path", limit=4096),
                    "format": (_optional_field(payload, "format", 32) or "auto")}
            timeout = 300
        elif action == "diff":
            body = {"cmd": "diff", "path": _text_field(payload, "path", limit=4096),
                    "limit": _int_field(payload, "limit", 200, 1, 2000)}
            for name in ("against", "kind"):
                value = _optional_field(payload, name, 4096 if name == "against" else 32)
                if value:
                    body[name] = value
            timeout = 120
        elif action == "run-recipe":
            name = _choice_field(payload, "name", set(RECIPES), "url-params")
            tools = _string_list(payload, "tools", 64)
            body = {"cmd": "run-recipe", "name": name,
                    "target": _text_field(payload, "target", limit=4096),
                    "max_hosts": _int_field(payload, "max_hosts", 0, 0),
                    "timeout": _int_field(payload, "timeout", 0, 0),
                    "options": options}
            if tools:
                body["tools"] = tools
            timeout = 120
        elif action in {"run-pipeline", "pipeline-preview"}:
            spec = payload.get("spec")
            if spec is None:
                path = _text_field(payload, "path", limit=4096)
                from .config.inputs import read_document

                try:
                    spec = read_document(Path(path).expanduser())
                    from .cli import resolve_tool_files

                    if isinstance(spec, dict) and isinstance(spec.get('nodes'), list):
                        for node in spec['nodes']:
                            if isinstance(node, dict) and isinstance(node.get('options'), dict):
                                resolve_tool_files(node['options'], Path(path).expanduser().absolute().parent)
                except (OSError, ValueError) as exc:
                    raise ValueError(f"pipeline file: {exc}") from exc
            if not isinstance(spec, (dict, list)):
                raise ValueError("spec must be a pipeline object or list")
            if len(json.dumps(spec)) > 1_000_000:
                raise ValueError("pipeline specification is too large")
            confirm_repairs = _bool_field(payload, "confirm_attack_repairs", False)
            if confirm_repairs and isinstance(spec, dict):
                spec = {**spec, "confirm_attack_repairs": True}
            body = {"cmd": action, "spec": spec}
            timeout = 120
        elif action in {"osint-start", "osint-stop", "osint-clear",
                       "iprotator-start", "iprotator-stop", "iprotator-refresh"}:
            body = {"cmd": action}
            timeout = 90
        elif action == "osint-scan":
            body = {"cmd": "osint-scan"}
            target = _optional_field(payload, "target", 4096)
            if target:
                body["target"] = target
            timeout = 90
        elif action in {"monitor-start", "monitor-stop"}:
            if action == "monitor-start":
                body = {"cmd": "monitor-start", "tool": _text_field(payload, "tool", limit=64),
                        "target": _text_field(payload, "target", limit=4096),
                        "interval": _int_field(payload, "interval", 3600, 1),
                        "options": options}
            else:
                body = {"cmd": "monitor-stop",
                        "monitor": _text_field(payload, "monitor", limit=64)}
            timeout = 90
        elif action == "pipeline-schedule":
            spec = payload.get("spec")
            if not isinstance(spec, dict):
                raise ValueError("spec must be a pipeline object")
            name = _optional_field(payload, "name", 120)
            if _bool_field(payload, "confirm_attack_repairs", False):
                spec = {**spec, "confirm_attack_repairs": True}
            body = {"cmd": "pipeline-schedule", "spec": spec,
                    "interval": _int_field(payload, "interval", 3600, 1)}
            if name:
                body["name"] = name
            timeout = 120
        elif action == "pipeline-unschedule":
            body = {"cmd": "pipeline-unschedule",
                    "schedule": (_optional_field(payload, "schedule", 128)
                                 or _optional_field(payload, "run", 128) or "")}
            if not body["schedule"]:
                raise ValueError("schedule is required")
            timeout = 90
        elif action in {"pause", "resume", "custom-tool-reload"}:
            body = {"cmd": {"pause": "pause", "resume": "resume",
                            "custom-tool-reload": "tool-reload"}[action]}
            timeout = 90
        elif action == "set-parallel":
            body = {"cmd": "parallel", "value": _int_field(payload, "value", 0, 0)}
            host_parallel = payload.get("host_parallel")
            if host_parallel is not None:
                body["host_parallel"] = _int_field(payload, "host_parallel", 0, 0)
            timeout = 90
        elif action == "candidate-verify":
            proof = _text_field(payload, "proof", limit=2000)
            if len(proof.strip()) < 3:
                raise ValueError("proof must be 3 to 2000 characters")
            body = {"cmd": "candidate-verify", "index": _int_field(payload, "index", 0, 0, 10_000_000),
                    "proof": proof}
            timeout = 90
        elif action == "candidate-triage":
            body = {"cmd": "candidate-triage",
                    "index": _int_field(payload, "index", 0, 0, 10_000_000),
                    "state": _choice_field(payload, "state", set(TRIAGE_STATES), "new"),
                    "note": _optional_field(payload, "note", 2000) or "",
                    "reviewer": _optional_field(payload, "reviewer", 80) or "operator"}
            timeout = 90
        elif action == "candidate-handoff":
            body = {"cmd": "candidate-handoff",
                    "index": _int_field(payload, "index", 0, 0, 10_000_000)}
            timeout = 90
        elif action == "coverage-mark":
            body = {"cmd": "coverage-mark",
                    "target": _text_field(payload, "target", limit=4096),
                    "number": _int_field(payload, "number", 0, 0, 100_000),
                    "status": _choice_field(payload, "status", set(COVERAGE_STATUS), "attempted"),
                    "note": _optional_field(payload, "note", 2000) or ""}
            timeout = 90
        elif action == "profile-add":
            body = {"cmd": "profile-add", "name": _text_field(payload, "name", limit=64),
                    "headers_file": _text_field(payload, "headers_file", limit=4096)}
            timeout = 90
        elif action == "profile-remove":
            body = {"cmd": "profile-remove", "name": _text_field(payload, "name", limit=64)}
            timeout = 90
        elif action == "custom-tool-save":
            definition = payload.get("definition")
            if definition is None:
                text = _block_field(payload, "text", limit=100_000)
                try:
                    import yaml

                    definition = yaml.safe_load(text)
                except (ValueError, yaml.YAMLError) as exc:
                    raise ValueError(f"definition: {exc}") from exc
            if not isinstance(definition, dict):
                raise ValueError("definition must be a YAML or JSON object")
            body = {"cmd": "tool-save", "definition": definition,
                    "overwrite": _bool_field(payload, "overwrite")}
            timeout = 120
        elif action == "custom-tool-remove":
            body = {"cmd": "tool-remove", "name": _text_field(payload, "name", limit=64)}
            timeout = 120
        elif action == "custom-tool-install":
            body = {"cmd": "tool-install", "name": _text_field(payload, "name", limit=64)}
            timeout = 600
        elif action == "notify-enable":
            body = {"cmd": "notify-enable", "config": _text_field(payload, "config", limit=4096),
                    "external_approved": _bool_field(payload, "external_approved")}
            provider = _optional_field(payload, "provider", 32)
            if provider:
                body["provider"] = provider
            timeout = 120
        elif action == "stop-jobs":
            # Delete-all is refused while jobs are active; this reaches a quiet
            # workspace without sending the operator to each job page.
            body = {"cmd": action}
            timeout = 300
        elif action in {"db-prune", "db-clear"}:
            # Deleting millions of rows takes longer than an ordinary IPC call.
            body = {"cmd": action}
            timeout = 600
        elif action == "notify-disable":
            body = {"cmd": "notify-disable"}
            timeout = 90
        elif action in {"key-set", "key-remove"}:
            if action == "key-set":
                body = {"cmd": "key-set", "name": _text_field(payload, "name", limit=128),
                        "value": _text_field(payload, "value", limit=8192)}
            else:
                body = {"cmd": "key-remove", "name": _text_field(payload, "name", limit=128)}
            timeout = 90
        elif action == "run-source":
            body = {"cmd": "run-source", "tool": _text_field(payload, "tool", limit=64),
                    "path": _text_field(payload, "path", limit=4096),
                    "source_root": _text_field(payload, "source_root", limit=4096),
                    "timeout": _int_field(payload, "timeout", 0, 0)}
            timeout = 120
        elif action == "run-urls":
            urls = _string_list(payload, "urls", 4096)
            if not urls:
                raise ValueError("urls must be a nonempty list")
            body = {"cmd": "run-urls", "tool": _text_field(payload, "tool", limit=64),
                    "urls": urls, "options": options}
            timeout = 120
        elif action == 'attach-bbot':
            body = {'cmd': action, 'path': _text_field(payload, 'path'), 'target': _text_field(payload, 'target')}
            timeout = 90
        elif action == 'attach':
            body = {'cmd': action, 'tool': _text_field(payload, 'tool', limit=64),
                    'path': _text_field(payload, 'path'), 'target': _text_field(payload, 'target')}
            timeout = 90
        elif action == 'launch-bbot':
            from .integrations.bbot import PROFILES

            body = {'cmd': action, 'target': _text_field(payload, 'target'),
                    'profile': _choice_field(payload, 'profile', set(PROFILES), 'passive-subdomains'),
                    'timeout': _int_field(payload, 'timeout', 0, 0),
                    'keep_raw': _bool_field(payload, 'keep_raw'),
                    'skip_keyless': _bool_field(payload, 'skip_keyless', True)}
            if payload.get('rate') is not None:
                body['rate'] = _int_field(payload, 'rate', 1, 1)
            timeout = 120
        elif action == 'bbot-raw-prune':
            body = {'cmd': action}
            timeout = 120
        elif action == 'trickest-inspect':
            body = {'cmd': action, **{key: _optional_field(payload, key, 4096) for key in ('url', 'workflow', 'space', 'project')}}
            if not (body['url'] or body['workflow'] and body['space']):
                raise ValueError('provide a workflow URL or workflow and space')
            timeout = 120
        elif action == 'run-trickest':
            seeds = _string_list(payload, 'seeds', 4096)
            if not seeds:
                raise ValueError('seeds must be nonempty')
            body = {'cmd': action, 'binding': _text_field(payload, 'binding'), 'seeds': seeds,
                    'cloud_approved': _bool_field(payload, 'cloud_approved'),
                    'client_signoff': _optional_field(payload, 'client_signoff', 4096) or '',
                    'timeout': _int_field(payload, 'timeout', 0, 0)}
            timeout = 120
        elif action == 'run-dag':
            nodes = payload.get('nodes')
            if nodes is None:
                from .cli import resolve_tool_files
                from .config.inputs import read_json

                path = Path(_text_field(payload, 'path')).expanduser().absolute()
                nodes = read_json(path)
                if isinstance(nodes, list):
                    for node in nodes:
                        if isinstance(node, dict) and isinstance(node.get('options'), dict):
                            resolve_tool_files(node['options'], path.parent)
            if not isinstance(nodes, list):
                raise ValueError('DAG nodes must be a list')
            body = {'cmd': action, 'nodes': nodes}
            timeout = 120
        elif action == 'candidate-burp':
            body = {'cmd': action, 'index': _int_field(payload, 'index', 0, 0, 10000000),
                    'approved': _bool_field(payload, 'approved')}
            timeout = 120
        else:  # pragma: no cover - ACTIONS and dispatch are kept in sync by tests
            raise ValueError("unknown action")

        reply = self._fetch(body, timeout=timeout)
        if not reply.get("ok"):
            raise ValueError(str(reply.get("error") or "daemon rejected the action"))
        result = reply["result"]
        summary = json.dumps(result, ensure_ascii=False, default=str)
        if action == "key-set":
            summary = '{"stored": true}'
        self.dashboard.record(action, True, summary, self.bound_socket)
        return {"ok": True, "action": action, "result": result}

    def _local_action(self, action, payload):
        if action == 'target-new':
            return self._target_new(payload)
        if action in {'workflow-bind', 'workflow-unbind'}:
            name = _text_field(payload, 'profile', limit=32)
        elif action in {'tool-default-save', 'tool-default-remove', 'tool-wordlist-save'}:
            name = _optional_field(payload, 'name', 64)
        elif action == 'exploit-url':
            name = None
        else:
            name = _text_field(payload, 'name', limit=64)
        token = None
        if action == 'workspace-new':
            lines = payload.get('scope_lines', [])
            if not isinstance(lines, list) or any(not isinstance(line, str) for line in lines):
                raise ValueError('scope_lines must be a list of text rules')
            switch = _bool_field({'switch': payload.get('switch', True)}, 'switch')
            result = self.dashboard.call(self.dashboard.sessions.create(name, lines,
                _bool_field({'auto_setup': payload.get('auto_setup', True)}, 'auto_setup'), payload.get('limits'),
                _bool_field(payload, 'enforce_scope')), 600)
            if switch:
                token = self.dashboard.select(self.dashboard.sessions.socket_for(name))
        elif action == 'workspace-switch':
            socket = self.dashboard.sessions.socket_for(name)
            token = self.dashboard.select(socket)
            result = {'selected': name}
        elif action == 'workspace-start':
            managed = self.dashboard.sessions.managed_name(name)
            if managed is None:
                raise ValueError('external connections cannot be started here')
            record = self.dashboard.call(self.dashboard.sessions.manager.start(managed), 600)
            result = {'name': name, 'state': record['state']}
        elif action == 'workspace-inspect-delete':
            result = self.dashboard.call(self.dashboard.sessions.inspect_delete(name))
        elif action == 'workspace-delete':
            socket = self.dashboard.sessions.socket_for(name)
            result = self.dashboard.call(self.dashboard.sessions.delete(name, _text_field(payload, 'revision', limit=128),
                discard=_bool_field(payload, 'discard'), save_path=_optional_field(payload, 'save_path', 4096)))
            if socket == self.dashboard.socket:
                token = self.dashboard.select(next(iter(self.dashboard.sessions.profiles.values()), None))
        elif action == 'preset-save':
            overwrite = _bool_field(payload, 'overwrite')
            if payload.get('path'):
                result = self.dashboard.preset_store.import_file(name, Path(_text_field(payload, 'path')), replace=overwrite)
            else:
                result = self.dashboard.preset_store.save(name, payload.get('spec'), replace=overwrite)
        elif action == 'preset-remove':
            result = self.dashboard.preset_store.remove(name)
        elif action in {'tool-default-save', 'tool-default-remove', 'tool-wordlist-save'}:
            from .tool_defaults import ToolDefaultStore, save_wordlist_default

            store = ToolDefaultStore()
            tool = _text_field(payload, 'tool', limit=128)
            if action == 'tool-default-save':
                result = store.save(tool, payload.get('options'))
            elif action == 'tool-wordlist-save':
                result = save_wordlist_default(tool, _text_field(payload, 'wordlist', limit=4096), store)
            else:
                result = store.remove(tool)
        elif action in {'preset-preview', 'preset-run'}:
            spec = self.dashboard.preset_store.resolve(name, _optional_field(payload, 'target', 4096))
            if action == 'preset-run' and isinstance(spec, dict) and _bool_field(payload, 'confirm_attack_repairs', False):
                spec = {**spec, 'confirm_attack_repairs': True}
            reply = self._fetch({'cmd': 'pipeline-preview' if action == 'preset-preview' else 'run-pipeline', 'spec': spec}, timeout=120)
            if not reply.get('ok'):
                raise ValueError(str(reply.get('error') or 'preset action rejected'))
            result = reply['result']
        elif action == 'exploit-url':
            from .workflow_archetypes import exploitation_spec

            url = _text_field(payload, 'url', limit=4096)
            tools = _string_list(payload, 'tools', 64)
            spec = exploitation_spec(url, tools)
            reply = self._fetch({'cmd': 'run-pipeline', 'spec': spec}, timeout=120)
            if not reply.get('ok'):
                raise ValueError(str(reply.get('error') or 'exploitation action rejected'))
            result = reply['result']
        elif action == 'workflow-bind':
            from .workflow_bindings import WorkflowBindingStore

            if name not in self.dashboard.sessions.profiles:
                raise ValueError('unknown profile')
            preset = _text_field(payload, 'preset', limit=64)
            # Binding to a missing or malformed preset would only fail later at
            # run time; validate the reference now while the operator is present.
            self.dashboard.preset_store.get(preset)
            mode = _choice_field(payload, 'mode', {'oneshot', 'continuous'}, 'oneshot')
            interval = _int_field(payload, 'interval', 3600, 1)
            result = WorkflowBindingStore().save(name, preset, mode, interval)
        elif action == 'workflow-unbind':
            from .workflow_bindings import WorkflowBindingStore

            result = WorkflowBindingStore().remove(name)
        else:
            raise ValueError('unknown local action')
        self.dashboard.record(action, True, json.dumps(result, default=str))
        reply = {'ok': True, 'action': action, 'result': result}
        if token is not None:
            reply['session_token'] = token
        return reply

    def _target_new(self, payload):
        from .core import Rejected
        from .daemon import request
        from .targets import (DEFAULT_WORKFLOW, ensure_rotator_ready, normalize_target,
                              target_pipeline, target_storage_view)

        name = normalize_target(_text_field(payload, 'target', limit=4096))
        workflow = _optional_field(payload, 'workflow', 120) or DEFAULT_WORKFLOW
        target_pipeline(name, workflow)
        rotate_ip = _bool_field({'rotate_ip': payload.get('rotate_ip', True)}, 'rotate_ip')
        auto_setup = _bool_field({'auto_setup': payload.get('auto_setup', True)}, 'auto_setup')
        rescan = _bool_field({'rescan': payload.get('rescan', False)}, 'rescan')
        switch = _bool_field({'switch': payload.get('switch', True)}, 'switch')
        limits = payload.get('limits')
        if limits is not None:
            from .capacity import workspace_limits

            workspace_limits(limits)
        manager = self.dashboard.sessions.manager
        targets = getattr(manager, 'targets', None)
        if targets is None:
            raise ValueError('target folders require the unified workspace manager')

        async def scenario():
            records = await asyncio.to_thread(targets.records)
            existing = records.get(name)
            if existing is not None and not rescan:
                last = existing.get('last_scan') or {}
                if last.get('workflow') == workflow:
                    state = str(last.get('state') or '')
                    details = await targets.status(name)
                    if details.get('status') is not None and last.get('run'):
                        try:
                            async with asyncio.timeout(5):
                                reply = await request(Path(existing['socket']),
                                                      {'cmd': 'run-get', 'run': last['run']})
                            if reply.get('ok'):
                                state = str((reply.get('result') or {}).get('state') or state)
                        except (OSError, ConnectionError, TimeoutError, ValueError):
                            pass
                    if state not in {'failed', 'cancelled', 'killed', 'stopped', 'interrupted'}:
                        raise Rejected(f'{name} was already scanned with {workflow} (run {last.get("run")}); '
                                       'open the stored target or choose another workflow, or enable Rescan')
            record = await targets.ensure(name, authorized=True, auto_setup=auto_setup,
                                          startup_timeout=600, limits=limits)
            socket = Path(record['socket'])
            if rotate_ip:
                await ensure_rotator_ready(socket)
            spec = target_pipeline(name, workflow, rotate_ip=rotate_ip,
                                   limits=record.get('limits'))
            reply = await request(socket, {'cmd': 'run-pipeline', 'spec': spec})
            if not reply.get('ok'):
                raise Rejected(reply.get('error', 'pipeline submission failed'))
            result = reply.get('result') or {}
            run_id = result.get('id')
            saved = await targets.record_scan(name, run=run_id, workflow=workflow, state='running')

            async def watch():
                # Persist the terminal run state in target.json so a later
                # console restart can report it without a live daemon.
                terminal = {'succeeded', 'partial', 'empty', 'failed', 'cancelled',
                            'killed', 'interrupted'}
                for _ in range(17280):
                    await asyncio.sleep(5)
                    try:
                        async with asyncio.timeout(5):
                            check = await request(socket,
                                                  {'cmd': 'run-get', 'run': run_id})
                        state = str(((check.get('result') or {}).get('state') if check.get('ok') else '') or '')
                        if state in terminal:
                            await targets.update_scan_state(name, run_id, state)
                            return
                    except (OSError, ConnectionError, TimeoutError, ValueError, Rejected):
                        return

            if isinstance(run_id, str) and run_id:
                task = asyncio.create_task(watch())
                self.dashboard._watch_tasks.add(task)
                task.add_done_callback(self.dashboard._watch_tasks.discard)
            return {'target': name, 'name': name, 'directory': record['directory'],
                    'socket': record['socket'], 'state': record.get('state'),
                    'workflow': workflow, 'run': result, 'storage': target_storage_view(saved)}

        result = self.dashboard.call(scenario(), 600)
        socket = Path(result['socket'])
        self.dashboard.sessions.profiles[name] = socket
        token = self.dashboard.select(socket) if switch else None
        self.dashboard.record('target-new', True, json.dumps(result, default=str), socket)
        reply = {'ok': True, 'action': 'target-new', 'result': result}
        if token is not None:
            reply['session_token'] = token
        return reply

    def _token_matches(self, provided):
        return isinstance(provided, str) and len(provided) <= 2000 and hmac.compare_digest(
            provided.encode('utf-8'), self.dashboard.token.encode('utf-8'))

    def _authorized(self, query) -> bool:
        provided = (self.headers.get("X-Warden-Token") or _text(query, "token") or
                    _cookie(self.headers.get("Cookie"), "warden_token") or "")
        with self.dashboard.state_lock:
            if not self._token_matches(provided):
                return False
            self.bound_socket = self.dashboard.socket
            self.bound_token = self.dashboard.token
            return True

    def _host_ok(self) -> bool:
        from .console_security import host_header_allowed, single_host_header

        host = single_host_header(self.headers)
        return host_header_allowed(host, self.dashboard.allowed_hosts, self.dashboard.port)

    def _same_origin(self) -> bool:
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").lower()
        if fetch_site and fetch_site not in {"same-origin", "none"}:
            return False
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            parsed = urlsplit(origin)
        except ValueError:
            return False
        if (parsed.scheme not in {'http', 'https'} or not parsed.hostname
                or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment):
            return False
        # The browser verified the request is same-origin. A tunnel or proxy
        # may still rewrite Host, so do not compare that rewritten value.
        if fetch_site in {"same-origin", "none"}:
            return True
        host_header = self.headers.get('Host', '')
        try:
            host = urlsplit('//' + host_header)
            origin_port, host_port = parsed.port, host.port
        except ValueError:
            return False
        if (not host.hostname or host.username or host.password or host.path
                or host.query or host.fragment):
            return False
        default_port = 443 if parsed.scheme == 'https' else 80
        if origin_port is None:
            origin_port = default_port
        if host_port is None:
            host_port = default_port
        return parsed.hostname.casefold() == host.hostname.casefold() and origin_port == host_port

    def _send(self, status: int, payload, *, body: bytes | None = None, cookie_token=None):
        if body is None:
            body = (json.dumps(payload, ensure_ascii=False, default=str) + "\n").encode()
            headers = {"Content-Type": "application/json; charset=utf-8",
                       "Content-Length": str(len(body))}
        else:
            headers = {"Content-Type": "text/html; charset=utf-8",
                       "Content-Length": str(len(body))}
        if cookie_token is not None:
            headers['Set-Cookie'] = f'warden_token={cookie_token}; Path=/; HttpOnly; SameSite=Strict'
        self._respond(status, headers, body)

    def _respond(self, status: int, headers: dict | None, body: bytes):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
                         "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; "
                         "frame-ancestors 'none'")
        if self.close_connection:
            self.send_header("Connection", "close")
        if "Content-Length" not in (headers or {}):
            self.send_header("Content-Length", "0")
        self.end_headers()
        if body:
            self.wfile.write(body)


SCREENSHOT_PATH = re.compile(r"[a-f0-9]{12}/[a-f0-9]{20}\.(?:png|jpe?g)\Z")


def screenshot_root(dashboard, workspace=None, socket=None) -> Path:
    """Screenshots directory of the workspace the console is showing.

    A managed workspace writes screenshots under its own data root; anything
    else falls back to this process's data root.
    """
    from .environment import data_root

    bound = socket if socket is not None else dashboard.socket
    name = workspace or next((key for key, path in dashboard.sessions.profiles.items()
                              if path == bound), None)
    managed = dashboard.sessions.managed_name(name) if name else None
    if managed:
        record = dashboard.sessions.manager.records().get(managed)
        if record:
            return Path(record['data']) / 'warden' / 'screenshots'
    return data_root() / 'screenshots'


def _screenshot_payload(relative: str, root: Path | None = None):
    """Read one captured image without accepting an arbitrary filesystem path."""
    from .environment import data_root

    if not SCREENSHOT_PATH.fullmatch(relative or ""):
        raise ValueError('invalid screenshot path')
    if root is None:
        root = data_root() / 'screenshots'
    root = Path(root).resolve()
    target = (root / relative).resolve()
    if root not in target.parents:
        raise ValueError('invalid screenshot path')
    if not target.is_file():
        raise FileNotFoundError(target)
    if target.stat().st_size > 4_000_000:
        raise ValueError('screenshot exceeds the display limit')
    content_type = 'image/png' if target.suffix.lower() == '.png' else 'image/jpeg'
    return target.read_bytes(), content_type


def _tool_groups(rows: list[dict], custom_names=frozenset()) -> list[dict]:
    """Group the daemon's readiness rows for the prepared tool deck."""
    from .catalog import GROUPS

    by_name = {row["tool"]: row for row in rows if isinstance(row, dict) and isinstance(row.get("tool"), str)}
    used, groups = set(), []
    order = ["asset-discovery", "enumeration", "candidate-testing", "cloud", "pipeline"]
    for category in order + [name for name in GROUPS if name not in order]:
        names = GROUPS.get(category, [])
        tools = [by_name[name] for name in names if name in by_name]
        if not tools:
            continue
        used.update(tool["tool"] for tool in tools)
        groups.append({"name": category, "label": category.replace("-", " ").title(), "tools": tools})
    remaining = [row for name, row in by_name.items() if name not in used]
    custom = [row for row in remaining if row["tool"] in custom_names]
    other = [row for row in remaining if row["tool"] not in custom_names]
    if custom:
        groups.insert(0, {"name": "custom", "label": "Custom tools", "tools": custom})
    if other:
        groups.append({"name": "other", "label": "Other adapters", "tools": other})
    return groups


def _text(query, name):
    value = query.get(name)
    return value[0] if value else ""


def _int(query, name, default, low, high=None):
    raw = _text(query, name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < low or (high is not None and value > high):
        bounds = f"between {low} and {high}" if high is not None else f"at least {low}"
        raise ValueError(f"{name} must be an integer {bounds}")
    return value


def _bool(query, name):
    return _text(query, name).lower() in {"1", "true", "yes", "on"}


def _cookie(header: str | None, name: str) -> str:
    if not header:
        return ""
    for item in header.split(";"):
        key, separator, value = item.strip().partition("=")
        if separator and key == name:
            return value
    return ""


def _text_field(payload: dict, name: str, *, limit: int = 4096) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ValueError(f"{name} must be a nonempty string up to {limit} characters")
    if any(ord(character) < 32 for character in value):
        raise ValueError(f"{name} must not contain control characters")
    return value


def _optional_field(payload: dict, name: str, limit: int) -> str | None:
    value = payload.get(name)
    if value in (None, ""):
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"{name} must be a string up to {limit} characters")
    if any(ord(character) < 32 for character in value):
        raise ValueError(f"{name} must not contain control characters")
    return value


def _int_field(payload: dict, name: str, default: int, low: int, high: int | None = None) -> int:
    if payload.get(name) is None:
        return default
    value = payload[name]
    if type(value) is not int or value < low or (high is not None and value > high):
        bounds = f"between {low} and {high}" if high is not None else f"at least {low}"
        raise ValueError(f"{name} must be an integer {bounds}")
    return value


def _bool_field(payload: dict, name: str, default: bool = False) -> bool:
    value = payload.get(name)
    if value is None:
        return default
    if type(value) is not bool:
        raise ValueError(f"{name} must be true or false")
    return value


def _choice_field(payload: dict, name: str, choices: set[str], default: str) -> str:
    value = payload.get(name, default)
    if not isinstance(value, str) or value not in choices:
        raise ValueError(f"{name} must be one of " + ", ".join(sorted(choices)))
    return value


def _string_list(payload: dict, name: str, item_limit: int) -> list[str]:
    value = payload.get(name)
    if value in (None, []):
        return []
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list of strings")
    result = []
    for item in value:
        if not isinstance(item, str) or not item or len(item) > item_limit or any(ord(c) < 32 for c in item):
            raise ValueError(f"{name} entries must be nonempty strings without control characters")
        result.append(item)
    return result


def _block_field(payload: dict, name: str, *, limit: int) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ValueError(f"{name} must be nonempty text up to {limit} characters")
    if any(ord(character) < 32 and character not in "\n\t" for character in value):
        raise ValueError(f"{name} must not contain control characters")
    return value


def _options(payload: dict) -> dict:
    value = payload.get("options", {})
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise ValueError("options must be an object")
    try:
        options = json.loads(json.dumps(value, allow_nan=False))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("options must be JSON-serializable") from exc
    native = payload.get("native")
    if native is not None:
        if not isinstance(native, str) or len(native) > 8192 or any(ord(c) < 32 and c != "\n" for c in native):
            raise ValueError("native flags must be text up to 8192 characters")
        options["native_args"] = native
    # The selected daemon owns current built-in/custom adapters and expands
    # native syntax in _prepare; the web process's registry can be older.
    return options


_DIRECT_ACTIONS = frozenset({
    "prepare", "run", "smoke", "fix", "stop-job", "stop-run", "resume-run", "save", "export", "ingest",
    "diff", "run-recipe", "run-pipeline", "pipeline-preview", "monitor-start",
    "monitor-stop", "pause", "resume", "set-parallel", "candidate-verify", "candidate-triage",
    "candidate-handoff", "coverage-mark", "profile-add", "profile-remove",
    "custom-tool-save", "custom-tool-remove", "custom-tool-install", "custom-tool-reload",
    "notify-enable", "notify-disable", "key-set", "key-remove", "run-source", "run-urls",
    'attach', 'attach-bbot', 'launch-bbot', 'bbot-raw-prune', 'run-trickest', 'trickest-inspect', 'run-dag', 'candidate-burp',
    'pipeline-schedule', 'pipeline-unschedule', 'osint-start', 'osint-stop', 'osint-scan',
    'osint-clear', 'iprotator-start', 'iprotator-stop', 'iprotator-refresh',
    'checkpoint-run-delete', 'db-prune', 'db-clear', 'stop-jobs',
})
ACTION_COMMANDS = {action: frozenset({{'prepare': 'prepare-run', 'stop-job': 'kill', 'stop-run': 'run-stop',
    'set-parallel': 'parallel', 'custom-tool-reload': 'tool-reload', 'custom-tool-save': 'tool-save',
    'custom-tool-remove': 'tool-remove', 'custom-tool-install': 'tool-install'}.get(action, action)})
    for action in _DIRECT_ACTIONS}
LOCAL_ACTIONS = frozenset({'target-new', 'workspace-new', 'workspace-switch', 'workspace-inspect-delete', 'workspace-delete',
    'tool-default-save', 'tool-default-remove', 'tool-wordlist-save', 'workflow-bind', 'workflow-unbind',
                           'workspace-start', 'preset-save', 'preset-remove', 'preset-preview', 'preset-run',
                           'exploit-url'})
ACTIONS = frozenset(ACTION_COMMANDS) | LOCAL_ACTIONS
GET_COMMANDS = {path: frozenset({command}) for path, command in {
    '/api/status': 'status', '/api/jobs': 'jobs', '/api/candidates': 'candidates',
    '/api/screenshots': 'candidates', '/api/surface': 'surface', '/api/candidate': 'candidate-get',
    '/api/finding-groups': 'finding-groups', '/api/tracking': 'tracking',
    '/api/job-output': 'tool-output', '/api/events': 'events', '/api/runs': 'runs', '/api/monitors': 'monitors',
    '/api/recipes': 'recipes', '/api/wordlists': 'wordlists', '/api/tool-schema': 'tool-schema',
    '/api/coverage': 'coverage', '/api/evidence': 'evidence-list', '/api/evidence-item': 'evidence-get',
    '/api/run-progress': 'run-progress', '/api/resume-plan': 'resume-plan',
    '/api/checkpoint-runs': 'checkpoint-runs',
    '/api/custom-tool': 'tool-list',
    '/api/osint': 'osint', '/api/iprotator': 'iprotator',
    '/api/db': 'db',
    '/api/pipeline-schedules': 'pipeline-schedules'}.items()}
# The surface route also reads the archive path from status and the crawler's
# host evidence, because older daemons report neither in their surface payload.
GET_COMMANDS['/api/surface'] = frozenset({'surface', 'status', 'osint'})
GET_COMMANDS['/api/tools'] = frozenset({'tool-list', 'readiness'})
LOCAL_GET_ROUTES = frozenset({'/api/audit', '/api/targets', '/api/workspaces', '/api/presets', '/api/preset',
                              '/api/results-sessions', '/api/results-session',
                              '/api/tool-defaults', '/api/workflow-archetypes',
                              '/api/param-catalog', '/api/param-attacks', '/api/tool-compatibility',
                              '/api/workflow-bindings', '/api/workflow-binding'})


def results_root(dashboard, workspace, socket=None):
    """Results directory of the workspace the console is showing.

    A managed workspace keeps its archives under its own data root; anything
    else falls back to this process's data root.
    """
    from pathlib import Path

    from .environment import results_dir

    bound = socket if socket is not None else dashboard.socket
    name = workspace or next((key for key, path in dashboard.sessions.profiles.items()
                              if path == bound), None)
    managed = dashboard.sessions.managed_name(name) if name else None
    if managed:
        record = dashboard.sessions.manager.records().get(managed)
        if record:
            return Path(record['data']) / 'warden' / 'results'
    return results_dir()


def serve(socket: Path, port: int = 8765, host: str = "127.0.0.1", *,
          open_browser: bool = False, allowed_hosts=None, auth_file=None) -> None:
    """Block and serve the console until interrupted."""
    dashboard = Dashboard(socket, host, port, open_browser=open_browser,
                          allowed_hosts=allowed_hosts, auth_file=auth_file)
    print(dashboard.base_url, flush=True)
    print(f"warden: authentication URL written to {dashboard.auth_file} (mode 0600)",
          file=sys.stderr, flush=True)
    try:
        dashboard.start()
        while dashboard.thread.is_alive():
            dashboard.thread.join(.5)
    except KeyboardInterrupt:
        pass
    finally:
        dashboard.stop()


__all__ = ["ACTIONS", "INDEX", "KINDS", "Dashboard", "serve"]
