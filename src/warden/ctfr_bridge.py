"""Certificate Transparency lookup with passive-DNS fallbacks.

``crt.sh`` and Cert Spotter are tried first, then HackerTarget and RapidDNS.
Output keeps the ``[-] hostname`` line shape Warden's ``ctfr`` parser expects.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CERTSPOTTER_URL = (
    "https://api.certspotter.com/v1/issuances?domain={domain}"
    "&include_subdomains=true&expand=dns_names"
)
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/?q={domain}"
RAPIDDNS_URL = "https://rapiddns.io/subdomain/{domain}?full=1"
HOSTNAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\Z", re.IGNORECASE)
NEXT_LINK = re.compile(r'<([^>]+)>\s*;\s*rel="next"')
HTML_CELL = re.compile(r"<td[^>]*>\s*([^<]+?)\s*</td>", re.IGNORECASE)
MAX_RETRY_AFTER_SECONDS = 10.0


class ProviderError(RuntimeError):
    """One Certificate Transparency provider did not return usable data."""

    def __init__(self, message: str, retry_after: float | None = None,
                 status: int | None = None):
        super().__init__(message)
        self.retry_after = retry_after
        self.status = status


def _rotation_context(ca_file: str) -> ssl.SSLContext:
    """SSL context for mubeng's gateway CA, which has no keyUsage extension."""
    context = ssl.create_default_context(cafile=ca_file)
    strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict:
        context.verify_flags &= ~strict
    return context


def _rotation_opener():
    ca_file = os.environ.get("WARDEN_ROTATION_CA")
    if not ca_file:
        return None
    context = _rotation_context(ca_file)
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context)).open


def clean_hostname(raw) -> str | None:
    if not isinstance(raw, str):
        return None
    value = raw.strip().strip("\"'").rstrip(".").lower()
    if not value or "*" in value or any(char.isspace() for char in value):
        return None
    if len(value) > 253 or not HOSTNAME.fullmatch(value):
        return None
    return value


def _in_domain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _header(headers, name: str) -> str:
    if headers is None:
        return ""
    try:
        value = headers.get(name, "")
    except Exception:
        return ""
    return value if isinstance(value, str) else ""


def _retry_after(headers) -> float | None:
    raw = _header(headers, "Retry-After")
    if not raw:
        return None
    try:
        return max(0.0, float(raw))
    except ValueError:
        return None


def _request(url: str, opener, timeout: int, accept: str):
    request = urllib.request.Request(
        url, headers={"User-Agent": "warden-ctfr/1.0", "Accept": accept}
    )
    try:
        with opener(request, timeout=timeout) as response:
            status = getattr(response, "status", None)
            if status is None and hasattr(response, "getcode"):
                status = response.getcode()
            if status != 200:
                raise ProviderError(f"HTTP {status}", status=status)
            body = response.read()
            headers = getattr(response, "headers", None)
    except ProviderError:
        raise
    except urllib.error.HTTPError as exc:
        raise ProviderError(f"HTTP {exc.code}", _retry_after(exc.headers),
                            exc.code) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ProviderError(str(exc) or type(exc).__name__) from exc
    return body, headers


def _request_json(url: str, opener, timeout: int):
    body, headers = _request(url, opener, timeout, "application/json")
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except (UnicodeError, ValueError) as exc:
        raise ProviderError("response was not JSON") from exc
    return payload, headers


def crtsh_hosts(domain: str, opener=urllib.request.urlopen, timeout: int = 30) -> list[str]:
    url = CRTSH_URL.format(domain=urllib.parse.quote(domain, safe="."))
    payload, _headers = _request_json(url, opener, timeout)
    if not isinstance(payload, list):
        raise ProviderError("unexpected JSON shape")
    hosts: set[str] = set()
    for row in payload:
        if not isinstance(row, dict):
            continue
        raw = row.get("name_value")
        if raw is None:
            raw = row.get("common_name")
        if not isinstance(raw, str):
            continue
        for line in raw.splitlines():
            name = clean_hostname(line)
            if name:
                hosts.add(name)
    return sorted(hosts)


def _certspotter_next(headers) -> str:
    link = _header(headers, "Link")
    match = NEXT_LINK.search(link)
    if not match:
        return ""
    target = match[1]
    # The feed returns its next link under /issuances; the documented API
    # prefix is /v1/issuances.  Keep a full /v1 link unchanged when given.
    parts = urllib.parse.urlsplit(target)
    if parts.path == "/issuances":
        parts = parts._replace(path="/v1/issuances")
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return ""
    return urllib.parse.urlunsplit(parts)


def certspotter_hosts(domain: str, opener=urllib.request.urlopen, timeout: int = 30) -> list[str]:
    url = CERTSPOTTER_URL.format(domain=urllib.parse.quote(domain, safe="."))
    hosts: set[str] = set()
    seen: set[str] = set()
    while url and url not in seen:
        seen.add(url)
        try:
            payload, headers = _request_json(url, opener, timeout)
        except ProviderError:
            # A rate-limited or failed later page must not discard the hosts
            # already collected from earlier pages.
            if hosts:
                break
            raise
        if not isinstance(payload, list):
            raise ProviderError("unexpected JSON shape")
        for row in payload:
            if not isinstance(row, dict):
                continue
            names = row.get("dns_names")
            if not isinstance(names, list):
                names = []
            raw_name = row.get("name_value")
            if isinstance(raw_name, str):
                names = [*names, *raw_name.splitlines()]
            for raw in names:
                name = clean_hostname(raw)
                if name:
                    hosts.add(name)
        url = _certspotter_next(headers)
    return sorted(hosts)


def hackertarget_hosts(domain: str, opener=urllib.request.urlopen, timeout: int = 30) -> list[str]:
    url = HACKERTARGET_URL.format(domain=urllib.parse.quote(domain, safe="."))
    body, _headers = _request(url, opener, timeout, "*/*")
    text = body.decode("utf-8", "replace")
    hosts: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        name = clean_hostname(line.split(",", 1)[0])
        if name and _in_domain(name, domain):
            hosts.add(name)
    if not hosts and re.search(r"error|exceeded|quota|invalid", text, re.IGNORECASE):
        raise ProviderError(" ".join(text.split())[:160] or "empty response")
    return sorted(hosts)


def rapiddns_hosts(domain: str, opener=urllib.request.urlopen, timeout: int = 30) -> list[str]:
    url = RAPIDDNS_URL.format(domain=urllib.parse.quote(domain, safe="."))
    body, _headers = _request(url, opener, timeout, "text/html")
    text = body.decode("utf-8", "replace")
    hosts: set[str] = set()
    for raw in HTML_CELL.findall(text):
        name = clean_hostname(raw)
        if name and _in_domain(name, domain):
            hosts.add(name)
    return sorted(hosts)


def _retryable(exc: ProviderError) -> bool:
    """Transient HTTP/network/provider failures get another attempt."""
    status = exc.status
    return status is None or status in {408, 425, 429} or 500 <= status <= 599


def collect(domain: str, providers=None, opener=urllib.request.urlopen, timeout: int = 30,
            attempts: int = 3, retry_delays=(2.0, 5.0), sleep=time.sleep):
    """Return ``(hosts, provider_name)`` from the first usable provider.

    Transient failures (crt.sh 502/timeouts, Cert Spotter 429) are retried with
    backoff before falling through to the next provider. This keeps a brief
    provider outage from failing the CT stage. A valid empty list is a
    successful answer only after providers return no error.
    """
    if providers is None:
        providers = (
            ("crt.sh", crtsh_hosts),
            ("certspotter", certspotter_hosts),
            ("hackertarget", hackertarget_hosts),
            ("rapiddns", rapiddns_hosts),
        )
    errors: list[str] = []
    empty_success = ""
    for name, fetch in providers:
        for attempt in range(max(1, attempts)):
            try:
                hosts = fetch(domain, opener=opener, timeout=timeout)
            except ProviderError as exc:
                if attempt + 1 < attempts and _retryable(exc):
                    delay = retry_delays[min(attempt, len(retry_delays) - 1)] if retry_delays else 0
                    if exc.retry_after is not None:
                        if exc.retry_after > MAX_RETRY_AFTER_SECONDS:
                            errors.append(f"{name}: {exc}")
                            break
                        delay = max(delay, exc.retry_after)
                    if delay:
                        sleep(delay)
                    continue
                errors.append(f"{name}: {exc}")
                break
            except Exception as exc:  # defensive: one provider bug must not stop fallback
                errors.append(f"{name}: {type(exc).__name__}: {exc}")
                break
            if hosts:
                return hosts, name
            if not empty_success:
                empty_success = name
            break
    if empty_success:
        return [], empty_success
    raise ProviderError("; ".join(errors) or "no providers configured")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="warden-ctfr-bridge")
    parser.add_argument("-d", "--domain", required=True)
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)
    domain = args.domain.strip().lower().rstrip(".")
    try:
        opener = _rotation_opener()
        hosts, _provider = (collect(domain, opener=opener) if opener is not None
                            else collect(domain))
    except (ProviderError, OSError) as exc:
        print("[X] Information not available!")
        print(f"ctfr: Certificate Transparency providers failed: {exc}", file=sys.stderr)
        print("[X] Information not available!", file=sys.stderr)
        return 1
    for host in hosts:
        print(f"[-] {host}")
    if args.output:
        with open(args.output, "a", encoding="utf-8") as stream:
            for host in hosts:
                stream.write(host + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
