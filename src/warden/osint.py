"""Scope-gated OSINT crawler for contact and public-exposure details.

The crawler follows same-registrable-domain HTML links from hosts Warden has
already observed, extracts emails, phone numbers, postal addresses, social
profiles, documents and cloud buckets, and keeps source pages for review. It is
read-only: GET only, no forms, no credentials, no cookies, no POST bodies.

It starts automatically when a recon job produces new in-scope observations and
can be stopped from the console. Every fetch re-checks scope, including each
redirect hop, and sensitive-looking paths are skipped.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections import deque
from html import unescape
from urllib.parse import urljoin, urlsplit

LOGGER = logging.getLogger(__name__)
MAX_PAGE_BYTES = 2_000_000
MAX_TEXT_CHARS = 2_000_000
# 0 means unlimited for every crawl bound.
DEFAULT_MAX_PAGES = 0
DEFAULT_PER_HOST = 0
DEFAULT_MAX_HOSTS = 0
DEFAULT_MAX_SECONDS = 0
KINDS = ("email", "phone", "address", "social", "document", "bucket")
USER_AGENT = "Warden-OSINT/1.0 (authorized recon)"
WARNING = ("Only crawl targets you are authorized to test. Extracted details are "
           "observations for manual review, not proof of identity or ownership.")

EMAIL = re.compile(r"(?<![\w.%+-])([A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})(?![\w-])")
PHONE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]?\d{3,4}(?!\w)")
ADDRESS = re.compile(
    r"\b\d{1,6}\s+(?=[A-Za-z])(?:[A-Za-z0-9.'-]+\s){1,7}"
    r"(?:street|st|road|rd|avenue|ave|boulevard|blvd|lane|ln|drive|dr|court|ct|"
    r"way|highway|hwy|parkway|pkwy|place|pl|square|sq)\.?"
    # Do not consume the rest of a sentence. Require either punctuation/end, a
    # suite marker, a directional, a state+ZIP, or a capitalised city token.
    r"(?=\s*(?:,|\.(?:\s|$)|$|\s+(?:(?i:suite|ste|apt|unit|#)|"
    r"(?-i:N|S|E|W|NE|NW|SE|SW)\b|(?-i:[A-Z]{2})\s+\d{5}|"
    r"(?-i:[A-Z][A-Za-z.'-]*)(?:\s|$))))"
    r"(?:\s+(?-i:(?:NE|NW|SE|SW|N|S|E|W))\b)?"
    r"(?:\s*,?\s*(?:suite|ste|apt|unit|#)\s*[A-Za-z0-9-]+)?"
    r"(?:\s*,\s*[A-Z][A-Za-z'-]*(?:\s+[A-Z][A-Za-z'-]*){0,3})?"
    r"(?:\s*,?\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?",
    re.IGNORECASE)
ADDRESS_SUFFIX = re.compile(
    r"\b(?:street|st|road|rd|avenue|ave|boulevard|blvd|lane|ln|drive|dr|court|ct|"
    r"way|highway|hwy|parkway|pkwy|place|pl|square|sq)\.?", re.IGNORECASE)
SOCIAL = re.compile(
    r"https?://(?:www\.)?(?:linkedin\.com|twitter\.com|x\.com|facebook\.com|"
    r"instagram\.com|github\.com|youtube\.com|tiktok\.com)/[^\s\"'<>]{1,240}", re.IGNORECASE)
DOCUMENT = re.compile(r"https?://[^\s\"'<>]+\.(?:pdf|docx?|xlsx?|pptx?|csv|rtf|odt)(?:\?[^\s\"'<>]*)?",
                      re.IGNORECASE)
BUCKET = re.compile(
    r"https?://(?:[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|"
    r"storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9-]+\.blob\.core\.windows\.net)"
    r"/?[^\s\"'<>]*", re.IGNORECASE)
HREF = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"']{1,2048})["']""", re.IGNORECASE)
ABSOLUTE_LINK = re.compile(r"https?://[^\s\"'<>]{3,2048}", re.IGNORECASE)
TAG = re.compile(r"(?is)<(?:script|style|noscript|svg)[^>]*>.*?</(?:script|style|noscript|svg)>")
MARKUP = re.compile(r"(?s)<[^>]+>")
IGNORED_EMAIL_ENDINGS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js",
                         ".woff", ".woff2", ".ttf", ".map")
IGNORED_LINK_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js",
                           ".woff", ".woff2", ".ttf", ".map", ".mp4", ".mp3", ".avi", ".mov",
                           ".zip", ".gz", ".tar", ".7z", ".rar", ".exe", ".dmg", ".iso",
                           ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
                           ".csv", ".rtf", ".odt")
IGNORED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "domain.com", "email.com"}
# Injection/attack adapters emit URLs that contain payloads, not navigation
# targets. Their successful jobs must not seed a read-only crawler.  Built-in
# bridge jobs are also excluded: they already fetch their own pages through the
# per-job HTTP meter and scope-pinned client. Feeding them here would repeat
# requests outside that meter and mix unmetered traffic into bridge metering
# checks. An operator can still start the crawler explicitly with osint-scan.
BRIDGE_FEED_TOOLS = frozenset({"js-analyze", "framework-playbooks", "git-dumper",
                                "githack", "deep-crawler", "ws-fuzz"})
SKIP_FEED_TOOLS = frozenset({"sqlmap", "ghauri", "commix", "dalfox", "sstimap", "crlfuzz"}) | BRIDGE_FEED_TOOLS


def _clean(value: str, limit: int = 400) -> str:
    return " ".join(value.split())[:limit]


def _context(haystack: str, start: int, end: int) -> str:
    return _clean(haystack[max(0, start - 70):min(len(haystack), end + 70)], 200)


def _phone_key(value: str) -> str:
    return re.sub(r"\D", "", value)


def _preferred_status(current: int, candidate: int) -> int:
    """Keep the most informative status: success first, then the lowest code."""
    rank = {2: 0, 3: 1, 4: 2, 5: 3}
    return min(current, candidate, key=lambda code: (rank.get(code // 100, 4), code))


def _valid_phone(value: str) -> bool:
    digits = _phone_key(value)
    if not 7 <= len(digits) <= 15 or len(set(digits)) <= 2:
        return False
    return bool(re.search(r"[+()\s.-]", value))


def _valid_address(value: str) -> bool:
    """Reject number phrases that only reach a street suffix by accident.

    Pages contain lines such as "240 million years ago" and "24 zeros"; the
    address pattern can walk into a later ``St`` or ``Dr`` and report the whole
    sentence. Real postal addresses do not carry time/quantity units and are
    not a bare year.
    """
    if not value or re.match(r"^(?:19|20)\d{2}\b", value):
        return False
    if not re.match(r"^\d{1,6}\s+[A-Za-z]", value):
        return False
    if re.search(r"\b(?:million|billion|trillion|thousand|hundred|years?|zeros?|"
                 r"percent|people|miles?|kilometers?|metres?|meters?|hours?|minutes?|"
                 r"seconds?|days?|weeks?|months?|episodes?|article|grades?|chapter|page|read)\b",
                 value, re.IGNORECASE):
        return False
    if re.search(r"[\\\"<>{}]|https?://|www\.|\b(?:a\.?m\.?|p\.?m\.?)\b", value, re.IGNORECASE):
        return False
    match = ADDRESS_SUFFIX.search(value)
    if match is None:
        return False
    suffix = match.group(0).rstrip(".")
    # Prose often contains "took place", "which way" and "Dr. Name"; a real
    # address suffix is capitalised (or the whole address is all-caps).
    if suffix.islower():
        return False
    before, after = value[:match.start()], value[match.end():]
    if len(before.split()) > 5:
        return False
    # A sentence boundary before the suffix means the number and the suffix are
    # unrelated. Single-letter directional abbreviations ("300 E. Street") are
    # the only period allowed there.
    cleaned = re.sub(r"\b[A-Za-z]\.", "", before)
    if re.search(r"[.!?;:]", cleaned):
        return False
    tail = after.strip()
    if not tail or tail.startswith((",", "suite", "ste", "apt", "unit", "#")):
        return True
    if re.match(r"^(?:N|S|E|W|NE|NW|SE|SW)\b", tail, re.IGNORECASE):
        return True
    return bool(re.match(r"^[A-Z][A-Za-z.'-]*(?:\s+[A-Z]{2}\s+\d{5}(?:-\d{4})?)?$", tail))


def _add(found: list[dict], kind: str, value: str, haystack: str, start: int, end: int) -> None:
    value = _clean(value, 320)
    if not value or any(ord(character) < 32 for character in value):
        return
    found.append({"kind": kind, "value": value, "context": _context(haystack, start, end)})


def extract(html: str, page_url: str = "") -> list[dict]:
    """Extract public contact/exposure details from one HTML document.

    Duplicate values are removed per page. The caller deduplicates across pages
    and retains source URLs.
    """
    if not isinstance(html, str) or not html:
        return []
    raw = html[:MAX_TEXT_CHARS]
    text = unescape(MARKUP.sub(" ", TAG.sub(" ", raw)))
    text = " ".join(text.split())[:MAX_TEXT_CHARS]
    hrefs = [href for href in HREF.findall(raw) if not href.lower().startswith(("javascript:", "#"))]
    haystack = text + "\n" + "\n".join(hrefs)
    found: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def unique(kind: str, value: str) -> bool:
        key = (kind, value.casefold())
        if key in seen:
            return False
        seen.add(key)
        return True

    for match in EMAIL.finditer(haystack):
        value = match.group(1).strip(".")
        lowered = value.casefold()
        if (lowered.endswith(IGNORED_EMAIL_ENDINGS) or
                lowered.rsplit("@", 1)[-1] in IGNORED_EMAIL_DOMAINS or
                len(value) > 254):
            continue
        if unique("email", value):
            _add(found, "email", value, haystack, match.start(), match.end())

    for match in PHONE.finditer(haystack):
        value = match.group(0).strip(" .,-")
        if _valid_phone(value) and unique("phone", _phone_key(value)):
            _add(found, "phone", value, haystack, match.start(), match.end())

    for match in ADDRESS.finditer(haystack):
        value = match.group(0).strip(" ,.;:-")
        if len(re.findall(r"[A-Za-z]", value)) < 4 or not _valid_address(value):
            continue
        if unique("address", _clean(value, 240)):
            _add(found, "address", value, haystack, match.start(), match.end())

    for kind, pattern in (("social", SOCIAL), ("document", DOCUMENT), ("bucket", BUCKET)):
        for match in pattern.finditer(haystack):
            value = match.group(0).rstrip(".,;:)]}\"'")
            if unique(kind, value):
                _add(found, kind, value, haystack, match.start(), match.end())
    return found


def _looping_path(path: str) -> bool:
    """True when a path contains an adjacent repeated segment block.

    A misconfigured mail or web host can emit links that append the same path
    forever, such as /work/work/job/login.php. Those pages are distinct URLs
    with identical content, so the crawl queue never empties and wastes the
    whole page budget on one loop.
    """
    segments = [segment for segment in str(path or "").split("/") if segment]
    count = len(segments)
    if count < 3:
        return False
    for start in range(count):
        for period in range(1, min(16, (count - start) // 2) + 1):
            block = segments[start:start + period]
            if block == segments[start + period:start + 2 * period]:
                return True
    return False


def page_key(value: str) -> str | None:
    """Normalize a page URL without fragment and with a sorted query."""
    from .triage import normalize

    if not isinstance(value, str) or len(value) > 8192:
        return None
    normalized = normalize(value.strip())
    if not normalized:
        return None
    if _looping_path(urlsplit(normalized).path):
        return None
    return normalized


def same_site(page: str, link: str) -> bool:
    from .domains import registrable_domain

    left, right = urlsplit(page).hostname or "", urlsplit(link).hostname or ""
    if not left or not right:
        return False
    left_domain, right_domain = registrable_domain(left), registrable_domain(right)
    return bool(left_domain) and left_domain == right_domain


class OsintCrawler:
    """Continuous contact-detail crawler for observed in-scope hosts."""

    def __init__(self, scope, *, event=None, fetch=None, admit=None, workers: int = 2,
                 max_pages: int = DEFAULT_MAX_PAGES, per_host_pages: int = DEFAULT_PER_HOST,
                 request_timeout: float = 15, max_hosts: int = DEFAULT_MAX_HOSTS,
                 max_seconds: int = DEFAULT_MAX_SECONDS):
        self.scope = scope
        self.event = event or (lambda kind, **data: None)
        self.fetch = fetch
        self.admit = admit
        self.workers = max(1, int(workers))
        self.max_pages = max(0, int(max_pages))
        self.per_host_pages = max(0, int(per_host_pages))
        # A zero timeout would pass httpx.Timeout(None), so one slow or dead
        # host could hold a worker forever. Keep a finite per-page bound even
        # when an older caller passes zero.
        requested_timeout = float(request_timeout)
        self.request_timeout = requested_timeout if requested_timeout > 0 else 15.0
        self.max_hosts = max(0, int(max_hosts))
        self.max_seconds = max(0, int(max_seconds))
        self.hosts_seen: set[str] = set()
        self.auto = True
        self.state = "idle"
        self.queue: deque[str] = deque()
        self.queued: set[str] = set()
        self.seen: set[str] = set()
        self.host_pages: dict[str, int] = {}
        # Best HTTP status observed per crawled host. A page fetch is proof the
        # host answered even when it never becomes a probe candidate, so the
        # surface view folds this into its live inventory.
        self.host_status: dict[str, int] = {}
        self.records: dict[tuple[str, str], dict] = {}
        self.dropped = 0
        self.tasks: list[asyncio.Task] = []
        self.client = None
        self._drain = False
        self._inflight = 0
        self._generation = 0
        self.stats = {"pages": 0, "errors": 0, "bytes": 0, "queued_total": 0,
                      "last_url": "", "last_error": "", "last_page_at": None,
                      "started_at": None}
        self.wake = asyncio.Event()

    # -- feeding --------------------------------------------------------
    def add_target(self, target: str) -> bool:
        """Queue one host or URL after normalizing and re-checking scope."""
        from .core import Rejected, host_of, is_bare_host, sensitive_url

        if not isinstance(target, str) or not target or len(target) > 8192:
            return False
        value = target.strip()
        if value.startswith("//"):
            value = "https:" + value
        if "://" not in value:
            try:
                host = host_of(value)
            except (Rejected, ValueError):
                return False
            if not is_bare_host(value, host):
                return False
            value = f"https://{value.rstrip('/')}/"
        value = page_key(value)
        if value is None:
            return False
        try:
            if not self.scope.allows(value) or sensitive_url(value):
                return False
        except (Rejected, ValueError):
            return False
        if value in self.queued or value in self.seen:
            return False
        host = (urlsplit(value).hostname or "").lower()
        if (host and host not in self.hosts_seen and self.max_hosts
                and len(self.hosts_seen) >= self.max_hosts):
            self.dropped += 1
            return False
        if host:
            self.hosts_seen.add(host)
        self.queue.append(value)
        self.queued.add(value)
        self.stats["queued_total"] += 1
        self.wake.set()
        return True

    def feed_job(self, job, limit: int = 0, *, include_observed: bool = True) -> int:
        """Queue the target, and optionally every observed value of a recon job."""
        if not self.auto or getattr(job, "tool", "") in SKIP_FEED_TOOLS:
            return 0
        if (getattr(job, "options", None) or {}).get("rotate_ip") is True:
            # A strict-rotation run must not leak direct crawler requests.
            # The operator can still start the crawler explicitly with
            # osint-scan when a direct read-only crawl is authorized.
            return 0
        values = [getattr(job, "target", "")]
        observed = getattr(job, "observed", ()) if include_observed else ()
        if isinstance(observed, (set, list, tuple)):
            values.extend(list(observed)[:limit] if limit else list(observed))
        added = 0
        for value in values:
            if isinstance(value, str) and self.add_target(value):
                added += 1
        if added:
            self.start()
            self.event("osint_fed", job=getattr(job, "id", ""), queued=added)
        return added

    # -- lifecycle ------------------------------------------------------
    def start(self) -> dict:
        active = (self.state == "running" and bool(self.tasks)
                  and any(not task.done() for task in self.tasks))
        if not active:
            self.stats["started_at"] = time.time()
            self._drain = False
            # Old idle workers exit on generation change; replace them with a
            # fresh pool so a restarted crawler always has live workers.
            self.tasks = []
            self._inflight = 0
        self.auto = True
        self.state = "running"
        if not active or not self.tasks:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                # A synchronous caller (tests, CLI inspection) can feed the
                # queue, but workers start only from a running daemon loop.
                self.state = "idle"
                return self.view()
            self._ensure_workers()
            self.event("osint_started")
        return self.view()

    def drain(self, *, keep_auto: bool = False) -> dict:
        """Finish queued pages, then stop the workers without dropping hosts.

        A run finalizer must not cancel a crawl with live hosts still queued:
        the automatic sweep is the only OSINT pass for a one-shot workflow.
        Workers keep crawling until the queue is empty and no fetch is active,
        then close the client and emit osint_stopped.
        """
        if not keep_auto:
            self.auto = False
        if (self.state != "running" or not self.tasks
                or all(task.done() for task in self.tasks)):
            if self.queue:
                self.start()
            if not keep_auto:
                self.auto = False
        self._drain = True
        self.wake.set()
        self.event("osint_draining", queued=len(self.queue), pages=self.stats["pages"])
        return self.view()

    async def stop(self, *, keep_auto: bool = False) -> dict:
        if not keep_auto:
            self.auto = False
        self.state = "stopped"
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks = []
        self._generation += 1
        self._inflight = 0
        self._drain = False
        await self._close_client()
        self.wake.clear()
        self.event("osint_stopped", pages=self.stats["pages"],
                   records=len(self.records))
        return self.view()

    def restore(self, rows, hosts=()) -> int:
        """Merge archived records and per-host statuses into this crawler."""
        added = 0
        now = time.time()
        for row in rows:
            kind, value = row.get("kind"), row.get("value")
            if kind not in KINDS or not isinstance(value, str) or not value:
                continue
            key_value = _phone_key(value) if kind == "phone" else value.casefold()
            key = (kind, key_value)
            existing = self.records.get(key)
            if existing is None:
                existing = self.records[key] = {
                    "kind": kind, "value": value, "host": str(row.get("host") or ""),
                    "first_seen": float(row.get("first_seen") or now),
                    "last_seen": float(row.get("last_seen") or now),
                    "count": 0, "sources": [], "hosts": [],
                }
                added += 1
            existing["last_seen"] = max(existing["last_seen"],
                                        float(row.get("last_seen") or now))
            existing["count"] += max(0, int(row.get("count") or 0))
            for source in row.get("sources") or []:
                if (isinstance(source, dict) and source.get("url")
                        and not any(item.get("url") == source["url"]
                                    for item in existing["sources"])):
                    existing["sources"].append(
                        {"url": str(source["url"]), "context": str(source.get("context") or "")})
            for host in row.get("hosts") or []:
                if host not in existing["hosts"]:
                    existing["hosts"].append(host)
        for item in hosts or ():
            if not isinstance(item, dict):
                continue
            host = str(item.get("host") or "").strip().lower().rstrip(".")
            if not host or len(host) > 253 or any(character.isspace() for character in host):
                continue
            pages = item.get("pages")
            if type(pages) is int and pages > 0:
                self.host_pages[host] = max(self.host_pages.get(host, 0), pages)
            self.hosts_seen.add(host)
            code = item.get("status")
            if type(code) is int and 200 <= code <= 500:
                previous = self.host_status.get(host)
                self.host_status[host] = (code if previous is None
                                          else _preferred_status(previous, code))
        return added

    def clear(self) -> dict:
        self.records.clear()
        self.queue.clear()
        self.queued.clear()
        self.seen.clear()
        self.host_pages.clear()
        self.host_status.clear()
        self.hosts_seen.clear()
        self.dropped = 0
        self.stats.update(pages=0, errors=0, bytes=0, queued_total=0,
                          last_url="", last_error="", last_page_at=None,
                          started_at=None)
        return self.view()

    def _ensure_workers(self) -> None:
        if self.fetch is None and self.client is None:
            import httpx

            self.client = httpx.AsyncClient(timeout=httpx.Timeout(self.request_timeout),
                                            verify=True, trust_env=False,
                                            follow_redirects=False,
                                            headers={"User-Agent": USER_AGENT})
        self._generation += 1
        generation = self._generation
        self.tasks = [asyncio.create_task(self._worker(index, generation))
                      for index in range(self.workers)]
        self.wake.set()

    async def _close_client(self) -> None:
        if self.client is not None:
            client, self.client = self.client, None
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001 - shutdown must continue
                LOGGER.warning("failed to close OSINT HTTP client", exc_info=True)

    async def _worker(self, index: int, generation: int) -> None:
        try:
            while True:
                if generation != self._generation:
                    return
                if self.state in {"stopped", "idle"}:
                    return
                started = self.stats.get("started_at")
                if self.max_seconds and started and time.time() - started >= self.max_seconds:
                    self.state = "stopped"
                    self.auto = False
                    self.event("osint_limit", reason="time limit reached",
                               max_seconds=self.max_seconds)
                    return
                if not self.queue:
                    if self._inflight == 0:
                        if self._drain:
                            self.state = "stopped"
                            self.wake.set()
                            await self._close_client()
                            self.event("osint_stopped", pages=self.stats["pages"],
                                       records=len(self.records), reason="queue drained")
                            return
                        # Nothing is queued and no fetch is active: become idle
                        # instead of keeping a permanent running job forever.
                        self.state = "idle"
                        self.wake.set()
                        await self._close_client()
                        if self.state == "idle":
                            self.event("osint_idle", pages=self.stats["pages"],
                                       records=len(self.records), queued=0)
                        return
                    try:
                        # asyncio.timeout, not wait_for: on CPython 3.11 a worker
                        # cancelled while wait_for() is waiting leaves its inner
                        # Event.wait() task pending forever, so the loop teardown
                        # in asyncio.run()/unittest never returns. The timeout
                        # manager cancels the current task directly.
                        async with asyncio.timeout(1):
                            await self.wake.wait()
                    except TimeoutError:
                        pass
                    self.wake.clear()
                    continue
                if self.max_pages and self.stats["pages"] >= self.max_pages:
                    self.state = "stopped"
                    self.auto = False
                    self.wake.set()
                    self.event("osint_limit", reason="page limit reached",
                               max_pages=self.max_pages)
                    return
                url = self.queue.popleft()
                self.queued.discard(url)
                # Count a claimed URL as active before any await so another
                # worker cannot declare idle while this URL is in admission.
                self._inflight += 1
                try:
                    if url in self.seen:
                        continue
                    host = urlsplit(url).hostname or ""
                    if (self.per_host_pages
                            and self.host_pages.get(host, 0) >= self.per_host_pages):
                        continue
                    if self.admit is not None:
                        try:
                            allowed = await self.admit(host)
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:  # noqa: BLE001 - admission failure must not crawl
                            LOGGER.warning("OSINT admission failed for %s", host, exc_info=True)
                            self.stats["errors"] += 1
                            self.stats["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
                            continue
                        if not allowed:
                            self.queue.appendleft(url)
                            self.queued.add(url)
                            await asyncio.sleep(0.5)
                            continue
                    self.seen.add(url)
                    self.host_pages[host] = self.host_pages.get(host, 0) + 1
                    await self._crawl(url)
                    await asyncio.sleep(0.15)
                finally:
                    self._inflight -= 1
                    self.wake.set()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - one worker must not stop the crawler
            LOGGER.exception("OSINT worker %s failed", index)
            self.stats["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
            self.event("osint_worker_failed", worker=index, reason=self.stats["last_error"])

    # -- crawling -------------------------------------------------------
    async def _crawl(self, url: str) -> None:
        try:
            # Hard per-page bound even if DNS or a peer stalls mid-request.
            async with asyncio.timeout(self.request_timeout):
                status, _content_type, body = await self._fetch(url)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - dead pages are normal
            LOGGER.debug("OSINT fetch failed for %s: %s", url, exc)
            self.stats["errors"] += 1
            self.stats["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
            return
        self.stats["pages"] += 1
        self.stats["bytes"] += len(body.encode("utf-8", "ignore"))
        self.stats["last_url"] = url
        self.stats["last_page_at"] = time.time()
        host = urlsplit(url).hostname or ""
        if host and type(status) is int and 200 <= status <= 500:
            previous = self.host_status.get(host)
            merged = status if previous is None else _preferred_status(previous, status)
            if merged != previous:
                self.host_status[host] = merged
                # Mark the results archive dirty as soon as a host observation
                # changes; a page with no extracted record would otherwise
                # leave the new status waiting for an unrelated event.
                self.event("osint_host", host=host, status=merged)
        if status >= 400 or not body:
            return
        found = extract(body, url)
        added = 0
        for item in found:
            if self._store(item, url):
                added += 1
        if added:
            self.event("osint_records", url=url, added=added, total=len(self.records))
        for link in self._links(body, url):
            self.add_target(link)

    def _links(self, body: str, page: str) -> list[str]:
        from .core import sensitive_url
        from .errors import Rejected

        links = HREF.findall(body[:MAX_TEXT_CHARS]) + ABSOLUTE_LINK.findall(body[:MAX_TEXT_CHARS])
        result: list[str] = []
        for raw in links:
            if not raw or len(raw) > 2048 or raw.lower().startswith(("mailto:", "tel:", "javascript:", "data:")):
                continue
            # HTML frequently carries literal spaces in href paths. Encode them
            # before scope/host parsing so an own-domain link is followed
            # instead of raising and killing the whole OSINT worker.
            cleaned = raw.strip().replace(" ", "%20")
            if any(ord(character) < 32 for character in cleaned):
                continue
            try:
                absolute = urljoin(page, cleaned)
                parts = urlsplit(absolute)
                if parts.scheme not in {"http", "https"} or not parts.hostname:
                    continue
                if parts.path.lower().endswith(IGNORED_LINK_EXTENSIONS):
                    continue
                if not same_site(page, absolute):
                    continue
                try:
                    if not self.scope.allows(absolute):
                        continue
                except (Rejected, ValueError):
                    continue
                if sensitive_url(absolute):
                    continue
                normalized = page_key(absolute)
            except (Rejected, ValueError, UnicodeError):
                continue
            if normalized and normalized not in result:
                result.append(normalized)
        return result

    def _store(self, item: dict, source: str) -> bool:
        kind, value = item.get("kind"), item.get("value")
        if kind not in KINDS or not isinstance(value, str) or not value:
            return False
        key_value = _phone_key(value) if kind == "phone" else value.casefold()
        key = (kind, key_value)
        now = time.time()
        host = urlsplit(source).hostname or ""
        row = self.records.get(key)
        if row is None:
            row = self.records[key] = {
                "kind": kind, "value": value, "host": host, "first_seen": now,
                "last_seen": now, "count": 0, "sources": [], "hosts": [],
            }
        row["last_seen"] = now
        row["count"] += 1
        if len(row["sources"]) < 5 and not any(entry["url"] == source for entry in row["sources"]):
            row["sources"].append({"url": source, "context": item.get("context", "")})
        if len(row["hosts"]) < 5 and host not in row["hosts"]:
            row["hosts"].append(host)
        return row["count"] == 1

    async def _fetch(self, url: str) -> tuple[int, str, str]:
        if self.fetch is not None:
            result = await self.fetch(url)
            if not isinstance(result, tuple) or len(result) != 3:
                raise ValueError("fetcher must return (status, content_type, body)")
            return result
        from .core import Rejected

        current = url
        for _ in range(4):
            if not self.scope.allows(current):
                raise Rejected("redirect left the configured scope")
            async with self.client.stream("GET", current,
                                          headers={"Accept": "text/html,application/xhtml+xml,"
                                                             "text/plain;q=0.8,application/json;q=0.5"}) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("location", "")
                    if not location:
                        return response.status_code, "", ""
                    current = urljoin(current, location)
                    continue
                content_type = (response.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                if content_type and not (content_type.startswith("text/") or
                                         content_type in {"application/xhtml+xml", "application/json",
                                                          "application/xml"}):
                    return response.status_code, content_type, ""
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_PAGE_BYTES:
                        raise ValueError("page exceeded the 2 MB limit")
                return response.status_code, content_type, body.decode("utf-8", "replace")[:MAX_TEXT_CHARS]
        raise ValueError("too many redirects")

    # -- view -----------------------------------------------------------
    def view(self, kind: str | None = None, search: str = "", limit: int = 200) -> dict:
        if kind not in (None, *KINDS):
            raise ValueError("unknown OSINT kind")
        if not isinstance(search, str) or len(search) > 256:
            raise ValueError("OSINT search must be short text")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("OSINT limit must be from 1 to 1000")
        needle = search.strip().casefold()
        rows = [row for row in self.records.values()
                if (kind is None or row["kind"] == kind) and
                (not needle or needle in row["value"].casefold() or
                 any(needle in host.casefold() for host in row["hosts"]))]
        rows.sort(key=lambda row: (row["kind"], -row["last_seen"], row["value"].casefold()))
        totals = {name: 0 for name in KINDS}
        top = {}
        for row in self.records.values():
            totals[row["kind"]] = totals.get(row["kind"], 0) + 1
            names = row.get("hosts") or ([row["host"]] if row.get("host") else [])
            for host in names:
                entry = top.get(host)
                if entry is None:
                    entry = top[host] = {"host": host, "count": 0, "kinds": set()}
                entry["count"] += 1
                entry["kinds"].add(row["kind"])
        # Aggregate over every record, not the sampled page, so the host table
        # is exact even when ``records`` is truncated.
        top_hosts = [{"host": host, "count": entry["count"], "kinds": sorted(entry["kinds"])}
                     for host, entry in sorted(top.items(), key=lambda item: (-item[1]["count"], item[0]))]
        return {
            "state": self.state,
            "running": self.state == "running",
            "auto": self.auto,
            "pages": self.stats["pages"],
            "queued": len(self.queue),
            "errors": self.stats["errors"],
            "bytes": self.stats["bytes"],
            "dropped": self.dropped,
            "hosts": len(self.host_pages),
            "host_rows": [
                {"host": host, "status": code, "pages": self.host_pages.get(host, 0)}
                for host, code in sorted(self.host_status.items())
            ],
            "records_total": len(self.records),
            "totals": totals,
            "top_hosts": top_hosts,
            "matched": len(rows),
            "records": rows[:limit],
            "truncated": len(rows) > limit,
            "last_url": self.stats["last_url"],
            "last_error": self.stats["last_error"],
            "last_page_at": self.stats["last_page_at"],
            "started_at": self.stats["started_at"],
            "limits": {"max_pages": self.max_pages, "per_host_pages": self.per_host_pages,
                       "max_hosts": self.max_hosts, "max_seconds": self.max_seconds,
                       "workers": self.workers, "max_records": 0},
            "warning": WARNING,
        }
