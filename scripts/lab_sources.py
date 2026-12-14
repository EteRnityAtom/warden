#!/usr/bin/env python3
"""A loopback passive-source proxy for the asset-discovery smoke recorders.

amass, assetfinder and ctfr only list names that someone else already
published, so a plain loopback web server cannot make them produce output.
This fixture answers their upstream queries itself: plain HTTP goes through the
proxy, HTTPS is tunnelled with ``CONNECT`` and re-signed with a throwaway
certificate whose SAN names cover the sources each tool asks for.  Tools trust
it through ``SSL_CERT_FILE`` and ``REQUESTS_CA_BUNDLE``; nothing leaves the
host.

Every answer is derived from the fixture domain, so a card recorded this way
can only ever hold names that came from the fixture.

    python3 scripts/lab_sources.py coderabbit.ai
"""

from __future__ import annotations

import json
import sys
import threading

from lab_archive import ArchiveFixture

# Source hosts the three tools query.  A host that is missing here would fail
# TLS instead of reaching the fixture, so the list covers every source that
# answered in the probe runs.
HOSTS = (
    "crt.sh",
    "api.hackertarget.com",
    "api.threatcrowd.org",
    "api.certspotter.com",
    "api.certificatedetails.com",
    "certificatedetails.com",
    "crt.name",
    "leakix.net",
    "api.subdomain.center",
    "www.reconeer.com",
    "api.driftnet.io",
    "ctl.shodan.io",
    "anubisdb.com",
    "api.sub.md",
    "otx.alienvault.com",
    "urlscan.io",
    "www.virustotal.com",
    "dns.bufferover.run",
    "riddler.io",
    "searchdns.netcraft.com",
    "asn.projectdiscovery.io",
)

# asnmap answers with a network range, not a hostname. The range is from the
# documentation block, so no real network is ever described.
ASN_RANGE = "203.0.113.0/24"


class SourceFixture(ArchiveFixture):
    """Answer passive-source queries with names under one domain."""

    def __init__(self, domain: str):
        super().__init__(domain, HOSTS)
        # ``www`` and ``api`` also exist in public data; ``stub-one`` does not,
        # so a candidate carrying it can only have come from this fixture.
        self.names = [f"www.{domain}", f"api.{domain}", f"stub-one.{domain}"]

    @property
    def unique_name(self) -> str:
        """The one name that exists only in this fixture."""
        return self.names[-1]

    def _answer(self, host: str, path: str) -> tuple[int, str, str]:
        host = host.lower()
        if host == "asn.projectdiscovery.io":
            return 200, "application/json", json.dumps([{
                "input": self.domain, "as_number": 64496, "as_name": "WARDEN-LAB",
                "as_country": "US", "as_range": [ASN_RANGE],
                "first_ip": "203.0.113.1", "last_ip": "203.0.113.254"}])
        if host.endswith("crt.sh"):
            # ctfr, amass and assetfinder read Certificate Transparency rows
            # and take the newline-separated names from name_value.
            rows = [{"issuer_name": "C=US, O=Warden Lab", "common_name": self.names[0],
                     "name_value": "\n".join(self.names), "not_before": "2020-01-01T00:00:00",
                     "not_after": "2030-01-01T00:00:00"}]
            return 200, "application/json", json.dumps(rows)
        if host == "api.hackertarget.com" and "hostsearch" in path:
            lines = [f"{name},203.0.113.{10 + index}" for index, name in enumerate(self.names)]
            return 200, "text/plain", "\n".join(lines) + "\n"
        if host == "api.threatcrowd.org":
            return 200, "application/json", json.dumps({"subdomains": self.names,
                                                        "response_code": "1"})
        if host == "api.certspotter.com":
            return 200, "application/json", json.dumps([{"dns_names": self.names,
                                                         "id": "lab"}])
        if host == "api.subdomain.center":
            return 200, "application/json", json.dumps(self.names)
        if host == "otx.alienvault.com":
            return 200, "application/json", json.dumps(
                {"passive_dns": [{"hostname": name} for name in self.names],
                 "has_next": False})
        if host == "urlscan.io":
            return 200, "application/json", json.dumps(
                {"results": [{"page": {"domain": name}} for name in self.names],
                 "total": len(self.names)})
        # Every remaining source returns an empty, well-formed answer, so a
        # tool sees "no records" rather than a parse error.
        return 200, "application/json", "[]"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    fixture = SourceFixture(args[0] if args else "coderabbit.ai")
    print(f"source-lab: {fixture.url}  trust: {fixture.pem}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        fixture.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
