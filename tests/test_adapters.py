"""Phase 1 adapter contracts; no tool is invoked by these checks."""

import unittest

from warden.adapters.base import Adapter
from warden.adapters.mvp import ADAPTERS, proxy_error_response
from warden.core import TOOLS


class AdapterTests(unittest.TestCase):
    def test_rotated_5xx_responses_are_proxy_noise(self):
        self.assertTrue(proxy_error_response({"status_code": 500, "webserver": "nginx"}))
        self.assertTrue(proxy_error_response({"status_code": 502, "webserver": "nginx"}))
        self.assertTrue(proxy_error_response({"status": 503}))
        self.assertFalse(proxy_error_response({"status_code": 404, "webserver": "nginx"}))

    def test_rotated_cloudflare_409_response_is_proxy_noise(self):
        self.assertTrue(proxy_error_response({"status_code": 409, "webserver": "cloudflare"}))
        self.assertTrue(proxy_error_response({"status_code": 409, "tech": ["Cloudflare"]}))
        self.assertTrue(proxy_error_response({"status_code": 409, "tech": [{"name": "Cloudflare"}]}))
        self.assertFalse(proxy_error_response({"status_code": 409, "webserver": "nginx"}))
        self.assertFalse(proxy_error_response({"status_code": 403, "webserver": "cloudflare"}))

    def test_rotated_proxy_server_banners_are_proxy_noise(self):
        self.assertTrue(proxy_error_response({"status_code": 200, "webserver": "squid/4.10"}))
        self.assertTrue(proxy_error_response({"status_code": 200, "tech": [{"name": "TinyProxy"}]}))
        self.assertTrue(proxy_error_response({"status_code": 200, "tech": "Privoxy"}))
        self.assertFalse(proxy_error_response({"status_code": 200, "webserver": "LiteSpeed"}))
        self.assertFalse(proxy_error_response("not a record"))

    def test_mvp_registry_has_all_four_contract_methods(self):
        self.assertEqual(set(ADAPTERS), {"subfinder", "httpx", "ffuf", "nuclei", "katana"})
        self.assertTrue(set(ADAPTERS) <= TOOLS)
        self.assertTrue(all(isinstance(adapter, Adapter) for adapter in ADAPTERS.values()))

    def test_parsers_require_expected_output_shape(self):
        self.assertEqual(ADAPTERS["subfinder"].parse_line("api.example.com").value,
                         "api.example.com")
        self.assertEqual(ADAPTERS["httpx"].parse_line('{"url":"https://example.com"}').value,
                         "https://example.com")
        self.assertEqual(ADAPTERS["katana"].parse_line(
            '{"request":{"endpoint":"https://example.com/a"}}').value,
            "https://example.com/a")
        self.assertIsNone(ADAPTERS["nuclei"].parse_line("not JSON"))

    def test_progress_is_optional_and_bounded(self):
        progress = ADAPTERS["ffuf"].progress(":: Progress: [7/10] ::")
        self.assertEqual((progress.current, progress.total), (7, 10))
        self.assertIsNone(ADAPTERS["ffuf"].progress(":: Progress: [11/10] ::"))
        self.assertIsNone(ADAPTERS["subfinder"].progress("anything"))

    def test_httpx_gateway_error_without_host_evidence_is_dropped(self):
        # The metered path answers 502 with a 49-byte page for names that do not
        # resolve; that must not become an endpoint for a host that never existed.
        self.assertIsNone(ADAPTERS["httpx"].parse_line(
            '{"url":"https://1.example.org","status_code":502,"content_length":49,'
            '"words":7,"lines":1,"failed":false}'))

    def test_httpx_5xx_from_a_resolved_host_is_kept(self):
        parsed = ADAPTERS["httpx"].parse_line(
            '{"url":"https://edge.example.org","status_code":502,"a":["192.0.66.1"]}')
        self.assertEqual(parsed.value, "https://edge.example.org")
        parsed = ADAPTERS["httpx"].parse_line(
            '{"url":"https://app.example.org","status_code":503,"webserver":"nginx"}')
        self.assertEqual(parsed.value, "https://app.example.org")
