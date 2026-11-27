"""Integration contracts: BBOT profiles, Burp MCP handoff, kit and Trickest glue."""

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden.core import Controller, Job, Rejected, Scope
from warden.harness import HarnessReader as BaseHarnessReader
from warden.integrations import bbot, burp
from warden.integrations.harnesses import HarnessReader
from warden.integrations.trickest import load_binding


class BbotProfileTests(unittest.TestCase):
    def test_passive_profile_never_accepts_a_rate(self):
        command = bbot.argv(bbot.PASSIVE, "example.com")
        self.assertIn("passive", command)
        self.assertIn("subdomain-enum", command)
        self.assertNotIn("-c", command)
        with self.assertRaises(ValueError):
            bbot.argv(bbot.PASSIVE, "example.com", 1)

    def test_active_profile_is_bounded(self):
        command = bbot.argv(bbot.ACTIVE, "example.com", 1)
        self.assertNotIn("web.http_rate_limit=1", command)
        self.assertIn("web.http_max_redirects=0", command)
        self.assertIn("modules.httpx.in_scope_only=true", command)
        self.assertIn("web.spider_distance=0", command)
        with self.assertRaises(ValueError):
            bbot.argv(bbot.ACTIVE, "example.com")
        with self.assertRaises(ValueError):
            bbot.argv("recursive-everything", "example.com")

    def test_keyless_throttled_modules_are_excluded_only_when_asked(self):
        command = bbot.argv(bbot.PASSIVE, "example.com", exclude_modules=bbot.KEYLESS_THROTTLED)
        self.assertEqual(command[-(len(bbot.KEYLESS_THROTTLED) + 1):],
                         ["-em", *bbot.KEYLESS_THROTTLED])
        self.assertIn("shodan_idb", command)
        self.assertIn("ipneighbor", command)
        self.assertNotIn("-em", bbot.argv(bbot.PASSIVE, "example.com"))

    def test_raw_retention_keeps_newest_runs_and_spares_protected(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"XDG_DATA_HOME": directory}):
                root = bbot.output_root()
                for index, identifier in enumerate(["aa", "ab", "ac", "ad"]):
                    scan = root / f"warden_{identifier}"
                    scan.mkdir(parents=True)
                    (scan / "output.json").write_text("{}\n")
                    os.utime(scan, (1_000 + index, 1_000 + index))
                kept = bbot.prune(keep=2, protect={"aa"})
                self.assertEqual(kept["removed"], 1)
                self.assertEqual(kept["kept"], 3)
                self.assertEqual(kept["bytes"], 9)
                self.assertEqual({path.name for path in root.iterdir()},
                                 {"warden_aa", "warden_ac", "warden_ad"})
                self.assertTrue(Path(kept["root"]).is_dir())

    def test_raw_retention_byte_cap_drops_the_oldest_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"XDG_DATA_HOME": directory}):
                root = bbot.output_root()
                for index, identifier in enumerate(["aa", "ab", "ac", "ad"]):
                    scan = root / f"warden_{identifier}"
                    scan.mkdir(parents=True)
                    (scan / "output.json").write_text("x" * 100)
                    os.utime(scan, (1_000 + index, 1_000 + index))
                self.assertTrue(bbot.has_files(root / "warden_ab"))
                self.assertEqual(bbot.directory_bytes(root / "warden_aa"), 100)
                kept = bbot.prune(keep=10, max_bytes=250)
                self.assertEqual(kept["removed"], 2)
                self.assertEqual(kept["kept"], 2)
                self.assertEqual(kept["bytes"], 200)
                self.assertEqual({path.name for path in root.iterdir()},
                                 {"warden_ac", "warden_ad"})


class BurpTests(unittest.IsolatedAsyncioTestCase):
    async def _server(self, reply: dict, seen: list):
        async def handler(reader, writer):
            header = await reader.readuntil(b"\r\n\r\n")
            length = 0
            for line in header.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1])
            body = await reader.readexactly(length) if length else b""
            seen.append(json.loads(body))
            payload = json.dumps(reply).encode()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         b"Content-Length: " + str(len(payload)).encode()
                         + b"\r\nConnection: close\r\n\r\n" + payload)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        return server, server.sockets[0].getsockname()[1]

    def test_endpoint_discovery_from_environment(self):
        endpoint = burp.endpoint_from_env({"WARDEN_BURP_MCP_URL": "http://127.0.0.1:9876/mcp",
                                           "WARDEN_BURP_MCP_TOOL": "repeater"})
        self.assertEqual(endpoint.tool, "repeater")
        self.assertEqual(endpoint.timeout, 10.0)
        self.assertIsNone(burp.endpoint_from_env({}))
        self.assertIsNone(burp.endpoint_from_env({"WARDEN_BURP_MCP_URL": "file:///etc/passwd"}))

    def test_repeater_payload_derives_transport_from_the_url(self):
        secure = burp.repeater_payload("https://example.com/a?b=1", "GET / HTTP/1.1\r\n\r\n")
        self.assertEqual((secure["targetHostname"], secure["targetPort"], secure["usesHttps"]),
                         ("example.com", 443, True))
        plain = burp.repeater_payload("http://example.com:8080/a", "GET / HTTP/1.1\r\n\r\n")
        self.assertEqual((plain["targetPort"], plain["usesHttps"]), (8080, False))

    def test_handoff_is_gated_on_authorization_and_approval(self):
        controller = Controller(Scope(["example.com"]), False)
        with self.assertRaises(Rejected):
            asyncio.run(burp.push_candidate(controller, 0, True))
        controller.authorized = True
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(Rejected):
            asyncio.run(burp.push_candidate(controller, 0, True))
        with self.assertRaises(Rejected):
            asyncio.run(burp.push_candidate(controller, 0, False))

    async def test_push_sends_and_never_verifies(self):
        seen = []
        server, port = await self._server(
            {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "ok"}]}},
            seen)
        try:
            controller = Controller(Scope(["example.com"]), True)
            job = Job("a", "subfinder", "example.com", [])
            controller._candidate(job, "https://example.com/api")
            endpoint = burp.Endpoint(f"http://127.0.0.1:{port}/mcp", None,
                                     "send_to_repeater", 5.0)
            result = await burp.push_candidate(controller, 0, True, endpoint)
        finally:
            server.close()
            await server.wait_closed()
        self.assertTrue(result["sent"])
        self.assertFalse(result["verified"])
        self.assertFalse(controller.candidates[0]["verified"])
        self.assertEqual(seen[0]["method"], "tools/call")
        self.assertEqual(seen[0]["params"]["name"], "send_to_repeater")
        self.assertEqual(seen[0]["params"]["arguments"]["targetHostname"], "example.com")

    async def test_inspect_reports_the_discovered_tool_names(self):
        seen = []
        server, port = await self._server(
            {"jsonrpc": "2.0", "id": 1,
             "result": {"tools": [{"name": "send_to_repeater"}, {"name": "get_site_map"}]}},
            seen)
        try:
            endpoint = burp.Endpoint(f"http://127.0.0.1:{port}/mcp", "token", "send_to_repeater", 5.0)
            result = await burp.inspect(endpoint)
        finally:
            server.close()
            await server.wait_closed()
        self.assertEqual(result["tools"], ["send_to_repeater", "get_site_map"])
        self.assertTrue(result["configured_tool_available"])
        self.assertEqual(seen[0]["method"], "tools/list")

    async def test_unreachable_endpoint_raises_a_clean_rejection(self):
        endpoint = burp.Endpoint("http://127.0.0.1:1/mcp", None, "send_to_repeater", 1.0)
        with self.assertRaises(Rejected):
            await burp.inspect(endpoint)


class WiringTests(unittest.TestCase):
    def test_kit_and_trickest_integrations_reuse_the_existing_implementations(self):
        self.assertIs(HarnessReader, BaseHarnessReader)
        self.assertTrue(callable(load_binding))


if __name__ == "__main__":
    unittest.main()
