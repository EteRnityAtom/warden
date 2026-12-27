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
        self.stdin = name in {"dnsx", "naabu", "waybackurls"}

    def parse_line(self, line):
        if self.name == "assetfinder":
            value = line.strip()
            if value.startswith("*."):
                return None
            return ParsedLine(value) if value else None
        if self.name == "waybackurls":
            # waybackurls emits one archived URL per line; blank lines are
            # valid empty output, while non-empty non-URL text is malformed.
            # A plain host line is also accepted for pipelines that seed a
            # host inventory from waybackurls output.
            import ipaddress
            from urllib.parse import urlsplit

            from warden.core import Rejected, host_of, valid_dns_name

            value = line.strip()
            if not value or any(character.isspace() for character in value):
                return None
            if value.startswith(("http://", "https://")):
                try:
                    parts = urlsplit(value)
                    parts.port
                except ValueError:
                    return None
                if not parts.hostname:
                    return None
                return ParsedLine(value)
            try:
                bare = host_of(value)
            except Rejected:
                return None
            try:
                ipaddress.ip_address(bare)
            except ValueError:
                if not valid_dns_name(bare):
                    return None
            return ParsedLine(bare)
        if self.name == "whatweb":
            text = line.strip()
            if text.startswith("{"):
                # --log-json records: target plus a plugins map. Accept one
                # record per line when a log is streamed back into Warden.
                try:
                    record = json.loads(text)
                except ValueError:
                    record = None
                if isinstance(record, dict) and isinstance(record.get("target"), str):
                    value = record["target"]
                    if not value.startswith(("http://", "https://")):
                        return None
                    return ParsedLine(value, {"tech": tech.whatweb_json_technologies(record),
                                               "plugins": sorted((record.get("plugins") or {}).keys())},
                                      "ENDPOINT")
            value = text.split(" ", 1)[0]
            if not value.startswith(("http://", "https://")):
                return None
            # Preserve whatweb's fingerprints; the manager still treats the URL
            # as the candidate value and never promotes a technology to a finding.
            return ParsedLine(value, {"tech": tech.whatweb_technologies(text)}, "ENDPOINT")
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
        return super().parse_line(line)

    def ignored_line(self, line):
        """Expected negative DNS answers and wildcard notices are not parse gaps."""
        value = line.strip()
        if not value:
            return True
        if self.name == "assetfinder":
            return value.startswith("*.")
        if self.name == "dnsx":
            try:
                record = json.loads(line)
            except ValueError:
                return False
            if not isinstance(record, dict):
                return False
            if str(record.get("status_code", "")).upper() != "NOERROR":
                return True
            return not any(isinstance(record.get(key), list) and record[key]
                           for key in DNSX_ASSET_RECORDS)
        return False


ADAPTERS = {name: LegacyAdapter(name) for name in
            ("assetfinder", "dnsx", "gau", "naabu", "waybackurls", "whatweb")}
