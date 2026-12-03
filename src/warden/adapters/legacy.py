"""Expose existing core tools to inventory and smoke verification consistently.

Their reviewed argument builders remain in core. Naabu's resolution-aware
attribution also remains central because a line parser cannot know pinned IPs.
"""

import json

from .. import tech
from .base import ParsedLine
from .mvp import MvpAdapter

# Record types that make a dnsx answer an address Warden can act on. A NOERROR
# reply with only authority data (an empty answer for a name that exists but
# has no address) is not an asset either.
DNSX_ASSET_RECORDS = ("a", "aaaa", "cname", "mx", "ns")


class LegacyAdapter(MvpAdapter):
    def __init__(self, name):
        super().__init__(name)
        self.http = name == "whatweb"
        self.stdin = name in {"dnsx", "waybackurls"}

    def parse_line(self, line):
        if self.name in {"assetfinder", "waybackurls"}:
            value = line.strip()
            return ParsedLine(value) if value else None
        if self.name == "whatweb":
            value = line.split(" ", 1)[0]
            if not value.startswith(("http://", "https://")):
                return None
            # Preserve whatweb's fingerprints; the manager still treats the URL
            # as the candidate value and never promotes a technology to a finding.
            return ParsedLine(value, {"tech": tech.whatweb_technologies(line)}, "ENDPOINT")
        if self.name == "dnsx":
            try:
                record = json.loads(line)
            except ValueError:
                return None
            if not isinstance(record, dict):
                return None
            # dnsx prints one JSON record per queried name, including names that
            # do not exist: `-j` on an NXDOMAIN answer carries status_code and no
            # records. Counting every record made a permutation list look 91%
            # resolved, so only an explicit NOERROR answer with a usable record
            # type is an asset.
            if str(record.get("status_code", "")).upper() != "NOERROR":
                return None
            if not any(isinstance(record.get(key), list) and record[key]
                       for key in DNSX_ASSET_RECORDS):
                return None
            host = record.get("host")
            return ParsedLine(host, record) if isinstance(host, str) and host else None
        if self.name == "naabu":
            try:
                record = json.loads(line)
            except ValueError:
                return None
            if not isinstance(record, dict) or type(record.get("port")) is not int or not 1 <= record["port"] <= 65535:
                return None
            host = record.get("host") or record.get("ip")
            if not isinstance(host, str):
                return None
            return ParsedLine(f"[{host}]:{record['port']}" if ":" in host else f"{host}:{record['port']}",
                              record, "OPEN_TCP_PORT")
        return super().parse_line(line)


ADAPTERS = {name: LegacyAdapter(name) for name in
            ("assetfinder", "dnsx", "gau", "naabu", "waybackurls", "whatweb")}
