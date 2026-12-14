#!/usr/bin/env python3
"""A small loopback DNS server for the resolver smoke recorders.

It answers A queries for the names it is given and returns NXDOMAIN for every
other name, so a resolver tool sees a normal, boring zone on 127.0.0.1.  It
binds a free UDP port; the resolver file points the tool at that port.

    python3 scripts/lab_dns.py --serve
"""

from __future__ import annotations

import argparse
import socket
import struct
import threading


class DnsFixture:
    """Answer A queries for a fixed set of names on an ephemeral UDP port."""

    def __init__(self, addresses: dict[str, str], wildcard: str | None = None):
        self.addresses = {name.lower().rstrip("."): value for name, value in addresses.items()}
        # A wildcard answers every A query that has no exact record. amass
        # probes a name it expects to exist before it trusts a resolver file,
        # so a zone that only knows a few names builds no pool at all.
        self.wildcard = wildcard
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.queries = 0
        self._closed = False
        self.socket.settimeout(0.5)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while not self._closed:
            try:
                data, address = self.socket.recvfrom(2048)
            except TimeoutError:
                continue
            except OSError:
                return
            self.queries += 1
            reply = self._reply(data)
            if reply:
                try:
                    self.socket.sendto(reply, address)
                except OSError:
                    return

    def _reply(self, data: bytes) -> bytes:
        if len(data) < 17:
            return b""
        position, labels = 12, []
        while True:
            if position >= len(data):
                return b""
            length = data[position]
            position += 1
            if length == 0:
                break
            if length & 0xC0 or position + length > len(data):
                return b""  # a compressed question is not something a client sends
            labels.append(data[position:position + length].decode("ascii", "replace").lower())
            position += length
        if position + 4 > len(data):
            return b""
        qtype, _qclass = struct.unpack("!HH", data[position:position + 4])
        question = data[12:position + 4]
        name = ".".join(labels)
        answer, rcode = b"", 0
        address = self.addresses.get(name)
        if address is None and self.wildcard is not None:
            address = self.wildcard
        if qtype in (1, 255) and address is not None:
            try:
                packed = socket.inet_aton(address)
            except OSError:
                packed = b""
            if packed:
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + packed
        elif name not in self.addresses and self.wildcard is None:
            rcode = 3
        header = data[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, 1 if answer else 0, 0, 0)
        return header + question + answer

    def close(self) -> None:
        self._closed = True
        try:
            self.socket.close()
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Loopback DNS answers for one lab zone")
    parser.add_argument("--serve", action="store_true", help="keep serving until interrupted")
    args = parser.parse_args(argv)
    fixture = DnsFixture({"alpha.dns-lab.test": "192.0.2.10",
                          "beta.dns-lab.test": "192.0.2.10"})
    print(f"dns-lab: 127.0.0.1:{fixture.port}", flush=True)
    if not args.serve:
        return 0
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        fixture.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
