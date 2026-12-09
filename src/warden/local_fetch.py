"""Fetch through the shared meter, then give a read-only parser a local document."""

from __future__ import annotations

import asyncio
import html
import re
import secrets
import ssl
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import httpx

from .meter import REQUEST_TIMEOUT


class ScriptLinks(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base, self.links = base, []

    def handle_starttag(self, tag, attrs):
        attribute = "src" if tag == "script" else "data-script-src" if tag == "div" else None
        if attribute is None:
            return
        for name, value in attrs:
            if name == attribute and value:
                url = urljoin(self.base, value)
                if urlsplit(url).scheme in {"http", "https"} and len(url) <= 4096:
                    self.links.append(url)
                    if len(self.links) > 10000:
                        raise ValueError("document exceeds 10000 script references")


class LocalDocument:
    """Fetched pages served to a parser that only accepts stdin URLs.

    A batched stage hands one job several targets, so one server holds one
    document per target under its own unguessable path. Nothing but the local
    process can read them; the pages themselves were already fetched through
    the job's scope-gated meter.
    """

    def __init__(self, documents):
        if isinstance(documents, (bytes, bytearray)):
            documents = [documents]
        self.documents = [bytes(document) for document in documents]
        if not self.documents:
            raise ValueError("a local document needs at least one document")
        self.paths = ["/" + secrets.token_urlsafe(32) for _ in self.documents]
        self.by_path = dict(zip(self.paths, self.documents))
        self.skipped: list[tuple[str, str]] = []
        self.server = None
        self.tasks = set()

    @property
    def document(self) -> bytes:
        """The single fetched document, for callers that fetched exactly one."""
        return self.documents[0]

    async def start(self) -> list[str]:
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, limit=8192)
        base = f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"
        return [base + path for path in self.paths]

    def _response(self, requested: str) -> tuple[int, bytes]:
        parts = requested.split(" ")
        if len(parts) != 3 or parts[0] != "GET" or parts[2] != "HTTP/1.1":
            return 404, b""
        document = self.by_path.get(parts[1])
        return (200, document) if document is not None else (404, b"")

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        try:
            async with asyncio.timeout(5):
                header = await reader.readuntil(b"\r\n\r\n")
                requested = header.split(b"\r\n", 1)[0].decode("ascii")
                status, body = self._response(requested)
                writer.write(f"HTTP/1.1 {status} Result\r\nContent-Type: text/html\r\n"
                             f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
                await writer.drain()
        except (ValueError, OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()
            self.tasks.discard(task)

    async def close(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _scripts_document(meter, proxy: str, target: str, timeout: int) -> bytes:
    """The script tags of one page, rewritten as a standalone document."""
    # The ceiling belongs to the origin fetch, never to the parser. A shorter
    # value -- subjs' own -t start-up budget, or an operator option meant for
    # the parser -- drops a page the meter would still have read. Every target
    # then raises ReadTimeout, each job retries against the same budget, and
    # the whole stage dies at the job deadline with the JavaScript chain empty.
    timeout = max(timeout, REQUEST_TIMEOUT)
    trust = ssl.create_default_context(cafile=str(meter.authority.bundle))
    url = target
    async with httpx.AsyncClient(proxy=proxy, verify=trust, trust_env=False, follow_redirects=False, timeout=timeout) as client:
        for _hop in range(6):
            # Every hop traverses the same mandatory scope-gated proxy. Never
            # drain an unbounded redirect body or switch to a direct client.
            async with client.stream('GET', url) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get('location')
                    if not location:
                        raise ValueError('SubJS redirect has no Location')
                    url = urljoin(str(response.url), location)
                    parts = urlsplit(url)
                    if parts.scheme not in {'http', 'https'} or not parts.hostname or parts.username or parts.password:
                        raise ValueError('SubJS redirect is not a plain HTTP(S) URL')
                    continue
                if response.status_code != 200:
                    raise ValueError(f'SubJS document fetch returned HTTP {response.status_code}')
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > 1_048_576:
                        raise ValueError('SubJS document exceeds 1 MB')
                url = str(response.url)
                break
        else:
            raise ValueError('SubJS redirect limit exceeded (5)')
    parser = ScriptLinks(url)
    parser.feed(bytes(body).decode("utf-8", "replace"))
    return "".join('<script src="' + html.escape(url, quote=True) + '"></script>'
                   for url in parser.links).encode()


# The origin answered a status other than 200. That is a refusal of the page,
# not a broken fetch: coderabbit.ai answers 403 to every page subjs asks for.
_HTTP_REFUSAL = re.compile(r"returned HTTP \d{3}$")
# A site that loops its own redirects never serves the page, so the batch learnt
# nothing about it; coderabbit.ai served such a loop to one 600-target batch.
_REDIRECT_LOOP = re.compile(r"redirect limit exceeded", re.IGNORECASE)


def _refused(reason: str) -> bool:
    return bool(_HTTP_REFUSAL.search(reason) or _REDIRECT_LOOP.search(reason))


async def subjs_document(meter, proxy: str, target: str, timeout: int = REQUEST_TIMEOUT):
    return LocalDocument(await _scripts_document(meter, proxy, target, timeout))


async def subjs_documents(meter, proxy: str, targets, timeout: int = REQUEST_TIMEOUT):
    """One local document per target, skipping a page that cannot be fetched.

    A batch is worth one refused URL: a 404 or a redirect loop on one page must
    not cost the other targets in the same job. ``skipped`` carries every
    refusal so the job can report it instead of hiding the gap.

    A batch whose every page was refused, or whose every fetch failed at the
    HTTP client, is an empty result: no page was parseable and nothing about the
    batch is broken. Failing it instead marked the stage and the whole run
    partial on a host that refuses every page. A document this module rejected
    itself -- a non-HTTP Location, a body over 1 MB -- still fails the batch.
    A page whose redirects never end is a refusal too: it serves nothing.
    """
    documents, skipped, rejected = [], [], []
    for target in targets:
        try:
            documents.append(await _scripts_document(meter, proxy, target, timeout))
        except (ValueError, httpx.HTTPError) as exc:
            why = str(exc) or type(exc).__name__
            skipped.append((str(target), why))
            # The module rejecting a document itself (a non-HTTP Location, a
            # body over 1 MB) is a fetch problem. A failed fetch at the HTTP
            # client is not: nothing was parseable, and nothing is broken.
            if isinstance(exc, ValueError) and not _refused(why):
                rejected.append(why)
    if not documents:
        reason = rejected[0] if rejected else (skipped[0][1] if skipped
                                               else "no target was supplied")
        if skipped and not rejected:
            # A host that refuses every page, or whose every fetch failed at
            # the HTTP client, is an empty result, not a broken tool: every
            # batched job used to fail with the edge's 403 and mark the whole
            # run partial. The skips stay in ``skipped`` so the job note still
            # reports them.
            document = LocalDocument(b"")
            document.skipped = skipped
            return document
        raise ValueError(f"SubJS document fetch failed for every target ({reason})")
    document = LocalDocument(documents)
    document.skipped = skipped
    return document


async def wildcard_lengths(proxy: str | None, bundle, target: str, *, samples: int = 2,
                           timeout: float = 10.0) -> list[int]:
    """Lengths of random paths the target answers, or ``[]`` when they vary.

    A wildcard host (wildcard DNS, a CDN error page) answers every path with
    the same body, which makes a directory brute force abort with exit 1 and
    no results. Two equal answers fetched through the same scope-gated proxy
    are the length a content scanner should exclude; one answer proves
    nothing, and a fetch error is reported as no evidence rather than raised.
    """
    lengths: list[int] = []
    verify = ssl.create_default_context(cafile=str(bundle)) if bundle else False
    async with httpx.AsyncClient(proxy=proxy, verify=verify, trust_env=False,
                                 follow_redirects=False, timeout=timeout) as client:
        for index in range(max(2, samples)):
            # Different-length paths: a server that echoes the path back would
            # otherwise look as constant as a wildcard page.
            token = secrets.token_hex(4 if index == 0 else 12)
            url = f"{target.rstrip('/')}/warden-wildcard-{token}"
            try:
                response = await client.get(url)
            except httpx.HTTPError:
                return []
            lengths.append(len(response.content))
    return lengths if len(set(lengths)) == 1 else []
