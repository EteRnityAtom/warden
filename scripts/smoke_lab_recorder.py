#!/usr/bin/env python3
"""Shared runner for the smoke recorders.

Each target recorder names one tool, the lab page it needs and the expected
candidate kind.  This module starts the right lab on a free port, runs the tool
through Warden's smoke path (so every request passes the shared meter), prints
the verdict and returns an exit code.

Each source recorder names one tool and the local fixture it scans.  The scan
uses the same read-only snapshot path as ``run-source``.

A card is only written when the tool produced the expected output, so a
recorder never guesses.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from lab_archive import ArchiveFixture
from lab_dns import DnsFixture
from lab_sources import SourceFixture
from lab_vuln import make_cert, serve

from warden.adapters.registry import _fingerprint, record_smoke
from warden.core import Controller, Scope
from warden.environment import configure_path, data_root

Stop = Callable[[], Awaitable[None]]


async def _start_xss_lab() -> tuple[str, Stop]:
    """Start the context lab in its own process and read its address."""
    process = await asyncio.create_subprocess_exec(
        sys.executable, str(ROOT / "labs" / "xss_lab.py"), "--port", "0",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    assert process.stdout is not None
    line = await asyncio.wait_for(process.stdout.readline(), 15)
    text = line.decode("utf-8", "replace").strip()
    prefix = "xss-lab: "
    if not text.startswith(prefix):
        process.kill()
        raise SystemExit(f"xss lab did not start: {text or 'no output'}")

    async def stop() -> None:
        process.terminate()
        await process.wait()

    return text[len(prefix):].rstrip("/"), stop


async def _start_vuln_lab() -> tuple[str, Stop]:
    """Start the injection lab in this process on a free port."""
    server, port = serve()

    async def stop() -> None:
        server.shutdown()
        server.server_close()

    return f"http://127.0.0.1:{port}", stop


# The SAN names the cero fixture certificate carries. Scope must authorise
# them, because the controller drops candidates outside the scope.
CERO_SANS = ("alpha.cero-lab.test", "beta.cero-lab.test")


async def _start_cero_lab() -> tuple[str, Stop]:
    """Serve TLS on port 443 with a certificate that lists SAN names."""
    directory = tempfile.TemporaryDirectory(prefix="warden-cero-lab-")
    work = Path(directory.name)
    certs = make_cert(work, CERO_SANS)
    if certs is None:
        directory.cleanup()
        raise SystemExit("the cero fixture needs openssl to make its certificate")
    try:
        server, _port = serve(tls_dir=certs, port=443)
    except OSError as exc:
        directory.cleanup()
        raise SystemExit(f"the cero fixture needs 127.0.0.1:443 free: {exc}")

    async def stop() -> None:
        server.shutdown()
        server.server_close()
        directory.cleanup()

    return "127.0.0.1", stop


LABS = {"xss": _start_xss_lab, "vuln": _start_vuln_lab, "cero": _start_cero_lab}


async def record(tool: str, page: str, expected_kind: str,
                 options: dict | None = None, lab: str = "vuln",
                 scope: list[str] | None = None) -> int:
    configure_path()
    base, stop = await LABS[lab]()
    target = base if not page else base + (page if page.startswith("/") else "/" + page)
    controller = Controller(Scope(scope or ["127.0.0.1"]), True, parallel=1,
                            rate_cap=5, host_parallel=1)
    try:
        result = await controller.smoke(tool, target, options or {}, expected_kind)
    finally:
        await controller.close()
        await stop()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "requests_sent": result.get("requests_sent"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "target": target}, indent=2))
    return 0 if result.get("compatible") else 1


def main(tool: str, default_page: str, expected_kind: str,
         options: dict | None = None, lab: str = "vuln",
         scope: list[str] | None = None) -> None:
    """Parse ``--page`` and record one tool's card."""
    parser = argparse.ArgumentParser(
        description=f"Record {tool}'s smoke card from the loopback lab.")
    parser.add_argument("--page", default=default_page,
                        help=f"lab page to test (default: {default_page or 'none'})")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(record(tool, args.page, expected_kind, options, lab, scope)))


async def record_source(tool: str, fixture: str) -> int:
    """Scan a local fixture and record the source-scanner card."""
    configure_path()
    source = (ROOT / fixture).resolve(strict=True)
    fingerprint = await asyncio.to_thread(_fingerprint, tool)
    controller = Controller(Scope(["127.0.0.1"]), True)
    try:
        submitted = await controller.submit_source(tool, str(source), str(source.parent),
                                                   timeout=120)
        job = controller.jobs[submitted["id"]]
        await job.task
    finally:
        await controller.close()
    passed = job.state == "succeeded" and job.candidates > 0
    await asyncio.to_thread(record_smoke, data_root() / "smoke.json", [{
        "tool": tool, "state": job.state, "execution_fingerprint": fingerprint,
        "compatible": passed, "produced_expected_output": job.candidates > 0,
        "expected_kind": "finding_candidate", "meter_required": False}])
    print(json.dumps({"tool": tool, "state": job.state, "compatible": passed,
                      "produced": job.candidates > 0, "candidates": job.candidates,
                      "reason": job.reason, "fixture": str(source)}, indent=2))
    return 0 if passed else 1


DNS_ZONE = "dns-lab.test"
DNS_ADDRESSES = {DNS_ZONE: "192.0.2.11", "alpha.dns-lab.test": "192.0.2.10",
                 "beta.dns-lab.test": "192.0.2.10"}


async def record_dns(tool: str, options: dict | None = None) -> int:
    """Resolve a lab zone through a loopback DNS server and record the card."""
    configure_path()
    directory = tempfile.TemporaryDirectory(prefix="warden-dns-lab-")
    work = Path(directory.name)
    fixture = DnsFixture(DNS_ADDRESSES)
    try:
        resolvers = work / "resolvers.txt"
        resolvers.write_text(f"127.0.0.1:{fixture.port}\n", encoding="utf-8")
        wordlist = work / "names.txt"
        wordlist.write_text("alpha\nbeta\nmissing\n", encoding="utf-8")
        settings = {"rate": 1 if tool == "shuffledns" else 2, "threads": 1,
                    "resolvers": str(resolvers), **(options or {})}
        if tool == "puredns":
            # Validation uses trusted resolvers; point them at the fixture so
            # puredns never waits on a public server.
            settings["trusted_resolvers"] = str(resolvers)
        if tool != "dnsx":
            settings["wordlist"] = str(wordlist)
        controller = Controller(Scope([DNS_ZONE, "*." + DNS_ZONE]), True, parallel=1,
                                rate_cap=5, host_parallel=1)
        try:
            result = await controller.smoke(tool, DNS_ZONE, settings, "asset")
        finally:
            await controller.close()
    finally:
        fixture.close()
        directory.cleanup()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "requests_sent": result.get("requests_sent"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "dns_queries": fixture.queries, "zone": DNS_ZONE}, indent=2))
    return 0 if result.get("compatible") else 1


def main_dns(tool: str) -> None:
    """Record one resolver tool's card from the loopback DNS zone."""
    raise SystemExit(asyncio.run(record_dns(tool)))


ARCHIVE_DOMAIN = "coderabbit.ai"


async def record_archive(tool: str, options: dict | None = None) -> int:
    """Query the loopback archive proxy and record the tool's card."""
    configure_path()
    fixture = ArchiveFixture(ARCHIVE_DOMAIN)
    try:
        # waybackurls and waymore read the proxy from the environment; urlfinder
        # ignores it and takes the fixture through its own -proxy option.
        environment = {"HTTP_PROXY": fixture.url, "HTTPS_PROXY": fixture.url,
                       "http_proxy": fixture.url, "https_proxy": fixture.url,
                       "NO_PROXY": "", "no_proxy": "",
                       "SSL_CERT_FILE": str(fixture.pem),
                       "REQUESTS_CA_BUNDLE": str(fixture.pem)}
        settings = {"timeout": 300, **(options or {})}
        if tool == "urlfinder":
            settings["proxy"] = fixture.url
        controller = Controller(Scope([ARCHIVE_DOMAIN]), True, parallel=1,
                                rate_cap=5, host_parallel=1)
        try:
            with patch.dict(os.environ, environment):
                result = await controller.smoke(tool, ARCHIVE_DOMAIN, settings, "endpoint")
        finally:
            await controller.close()
    finally:
        fixture.close()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "proxy_requests": len(fixture.requests),
                      "target": ARCHIVE_DOMAIN}, indent=2))
    return 0 if result.get("compatible") else 1


def main_archive(tool: str, options: dict | None = None) -> None:
    """Record one archive tool's card from the loopback proxy."""
    raise SystemExit(asyncio.run(record_archive(tool, options)))


SOURCE_DOMAIN = "coderabbit.ai"


class FixtureUnused(RuntimeError):
    """The tool ran, but the evidence does not show the fixture answered it."""


async def record_sources(tool: str, options: dict | None = None,
                         require_names: tuple[str, ...] = (),
                         require_unique_name: bool = False) -> int:
    """Answer the tool's passive sources from the loopback proxy.

    amass, assetfinder and ctfr only re-publish what a provider already holds,
    so the fixture stands in for every provider the tool asks. The target is
    never contacted: these tools are passive toward it.

    ``require_names`` and ``require_unique_name`` make the recorder refuse the
    card unless those names became candidates and the fixture actually served
    at least one request. ``require_unique_name`` demands the name that exists
    only in the fixture, so that card cannot be proven by a public source. The
    check runs inside ``smoke_test``, before the controller records anything,
    so a failed check leaves the previous card alone instead of writing a
    false positive.
    """
    from warden.adapters.registry import get as adapter_for

    configure_path()
    fixture = SourceFixture(SOURCE_DOMAIN)
    adapter = adapter_for(tool)
    original = adapter.smoke_test
    required = tuple(require_names) + ((fixture.unique_name,) if require_unique_name else ())
    if required:
        async def watched(controller, target: str, settings: dict,
                          expected_kind: str) -> dict:
            result = await original(controller, target, settings, expected_kind)
            values = [candidate["value"] for candidate in controller.candidates]
            missing = [name for name in required if name not in values]
            if missing:
                raise FixtureUnused(
                    f"{tool} produced none of {', '.join(missing)} that the fixture "
                    "answered, so the card would not prove the stub was used")
            if not fixture.requests:
                raise FixtureUnused(
                    f"{tool} never asked the fixture for anything, so the card "
                    "would not prove the stub answered")
            return result
        adapter.smoke_test = watched
    try:
        environment = {"HTTP_PROXY": fixture.url, "HTTPS_PROXY": fixture.url,
                       "http_proxy": fixture.url, "https_proxy": fixture.url,
                       "NO_PROXY": "", "no_proxy": "",
                       "SSL_CERT_FILE": str(fixture.pem),
                       "REQUESTS_CA_BUNDLE": str(fixture.pem)}
        settings = {"timeout": 600, **(options or {})}
        if tool == "subfinder":
            # subfinder ignores the proxy environment and takes its own -proxy.
            settings["proxy"] = fixture.url
        controller = Controller(Scope([SOURCE_DOMAIN, "*." + SOURCE_DOMAIN]), True,
                                parallel=1, rate_cap=5, host_parallel=1)
        try:
            with patch.dict(os.environ, environment):
                result = await controller.smoke(tool, SOURCE_DOMAIN, settings, "asset")
        finally:
            await controller.close()
    except FixtureUnused as exc:
        print(json.dumps({"tool": tool, "state": "refused", "compatible": False,
                          "produced": False, "reason": str(exc),
                          "proxy_requests": len(fixture.requests),
                          "fixture_names": fixture.names,
                          "target": SOURCE_DOMAIN}, indent=2))
        return 1
    finally:
        adapter.smoke_test = original
        fixture.close()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "proxy_requests": len(fixture.requests),
                      "fixture_names": fixture.names,
                      "target": SOURCE_DOMAIN}, indent=2))
    return 0 if result.get("compatible") else 1


def main_sources(tool: str, options: dict | None = None,
                 require_names: tuple[str, ...] = (),
                 require_unique_name: bool = False) -> None:
    """Record one passive-source tool's card from the loopback proxy."""
    raise SystemExit(asyncio.run(record_sources(
        tool, options, require_names, require_unique_name)))


def _dmarc_fixture(path: Path) -> list[str]:
    """Build the reverse-DMARC database from the target's own TXT record.

    The address is read from the live ``_dmarc`` record, not hard-coded, so the
    fixture cannot drift from what the tool resolves. The sibling domain is a
    fixture name under the target, never a real third party.
    """
    import sqlite3

    from warden.data.dmarc_recon import extract_report_addresses, resolve_dmarc_txt

    addresses = extract_report_addresses(resolve_dmarc_txt(SOURCE_DOMAIN))
    if not addresses:
        raise SystemExit(f"{SOURCE_DOMAIN} publishes no DMARC report address")
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE domains (domain TEXT NOT NULL, rua TEXT NOT NULL, "
                           "UNIQUE(domain, rua))")
        connection.executemany("INSERT INTO domains VALUES (?, ?)",
                               [(f"sibling.{SOURCE_DOMAIN}", addresses[0])])
        connection.commit()
    finally:
        connection.close()
    return addresses


def _openintel_fixture(path: Path) -> list[str]:
    """Build a subs.db snapshot with two names under the target."""
    import sqlite3

    names = [f"www.{SOURCE_DOMAIN}", f"api.{SOURCE_DOMAIN}"]
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE domains (domain TEXT NOT NULL, sub TEXT NOT NULL, "
                           "PRIMARY KEY (domain, sub)) WITHOUT ROWID")
        connection.executemany("INSERT INTO domains VALUES (?, ?)",
                               [(SOURCE_DOMAIN, name) for name in names])
        connection.commit()
    finally:
        connection.close()
    return names


async def record_local_db(tool: str) -> int:
    """Record a local-snapshot tool's card from a fixture database."""
    configure_path()
    directory = tempfile.TemporaryDirectory(prefix="warden-db-lab-")
    work = Path(directory.name)
    try:
        if tool == "dmarc-recon":
            path = work / "dmarc.sqlite"
            _dmarc_fixture(path)
            settings = {"dmarc_db": str(path)}
        else:
            path = work / "subs.db"
            _openintel_fixture(path)
            settings = {"openintel_db": str(path)}
        controller = Controller(Scope([SOURCE_DOMAIN, "*." + SOURCE_DOMAIN]), True,
                                parallel=1, rate_cap=5, host_parallel=1)
        try:
            result = await controller.smoke(tool, SOURCE_DOMAIN, settings, "asset")
        finally:
            await controller.close()
    finally:
        directory.cleanup()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "target": SOURCE_DOMAIN}, indent=2))
    return 0 if result.get("compatible") else 1


def main_local_db(tool: str) -> None:
    """Record one local-snapshot tool's card from a fixture database."""
    raise SystemExit(asyncio.run(record_local_db(tool)))



ASN_RANGE = "203.0.113.0/24"


async def record_asnmap() -> int:
    """Record asnmap's card from a stub ASNmap provider.

    asnmap resolves the domain through the host's DNS servers, then asks the
    ProjectDiscovery API for the address's network. The stub answers that API
    with a documentation range, and the range is in scope because the card is
    about a discovered network, not a host. A dummy PDCP key is set so the
    launch gate passes: the provider is the stub, so no real key is needed.
    """
    configure_path()
    fixture = SourceFixture(SOURCE_DOMAIN)
    try:
        environment = {"HTTP_PROXY": fixture.url, "HTTPS_PROXY": fixture.url,
                       "http_proxy": fixture.url, "https_proxy": fixture.url,
                       "NO_PROXY": "", "no_proxy": "",
                       "SSL_CERT_FILE": str(fixture.pem),
                       "REQUESTS_CA_BUNDLE": str(fixture.pem),
                       "PDCP_API_KEY": "stub-provider-key"}
        controller = Controller(Scope([SOURCE_DOMAIN, ASN_RANGE]), True, parallel=1,
                                rate_cap=5, host_parallel=1)
        try:
            with patch.dict(os.environ, environment):
                result = await controller.smoke("asnmap", SOURCE_DOMAIN,
                                                {"timeout": 600}, "asset")
        finally:
            await controller.close()
    finally:
        fixture.close()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "proxy_requests": len(fixture.requests),
                      "stub_range": ASN_RANGE, "target": SOURCE_DOMAIN}, indent=2))
    return 0 if result.get("compatible") else 1


def main_asnmap() -> None:
    """Record asnmap's card from the stub ASNmap provider."""
    raise SystemExit(asyncio.run(record_asnmap()))


def main_source(tool: str, default_fixture: str) -> None:
    """Parse ``--fixture`` and record one source-scanner card."""
    parser = argparse.ArgumentParser(
        description=f"Record {tool}'s smoke card from a local source fixture.")
    parser.add_argument("--fixture", default=default_fixture,
                        help=f"fixture to scan (default: {default_fixture})")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(record_source(tool, args.fixture)))
