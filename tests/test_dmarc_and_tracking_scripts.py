"""Unit tests for the bundled dmarc_recon.py / tracking_relations.py scripts.

These live under src/warden/data/ as package data, not as part of the
``warden`` import namespace, so each is loaded here via its file path.
"""

import importlib.util
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

DATA_DIR = Path(__file__).resolve().parent.parent / "src" / "warden" / "data"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, DATA_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dmarc_recon = _load("dmarc_recon")
tracking_relations = _load("tracking_relations")


class DmarcReconScriptTests(unittest.TestCase):
    def test_extracts_rua_mailto_address(self):
        txt = '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'
        self.assertEqual(dmarc_recon.extract_report_addresses(txt), ["dmarc@example.com"])

    def test_extracts_both_rua_and_ruf_without_duplicates(self):
        txt = "v=DMARC1; rua=mailto:a@x.com,mailto:a@x.com; ruf=mailto:b@x.com"
        self.assertEqual(dmarc_recon.extract_report_addresses(txt), ["a@x.com", "b@x.com"])

    def test_no_dmarc_record_yields_no_addresses(self):
        self.assertEqual(dmarc_recon.extract_report_addresses(""), [])
        self.assertEqual(dmarc_recon.extract_report_addresses("v=DMARC1; p=reject"), [])

    def test_reverse_lookup_finds_siblings_sharing_an_address(self):
        with tempfile.NamedTemporaryFile(suffix=".sqlite") as handle:
            connection = sqlite3.connect(handle.name)
            connection.execute("CREATE TABLE domains (domain TEXT, rua TEXT)")
            connection.executemany("INSERT INTO domains VALUES (?, ?)", [
                ("sibling-one.example", "dmarc@example.com"),
                ("sibling-two.example", "dmarc@example.com"),
                ("unrelated.example", "other@elsewhere.com"),
            ])
            connection.commit()
            connection.close()
            siblings = dmarc_recon.reverse_lookup(handle.name, "domains", ["dmarc@example.com"])
        self.assertEqual(set(siblings), {"sibling-one.example", "sibling-two.example"})

    def test_reverse_lookup_rejects_an_invalid_table_name(self):
        with tempfile.NamedTemporaryFile(suffix=".sqlite") as handle:
            siblings = dmarc_recon.reverse_lookup(handle.name, "domains; drop table x", ["a@x.com"])
        self.assertEqual(siblings, [])

    def test_reverse_lookup_on_missing_table_fails_closed(self):
        with tempfile.NamedTemporaryFile(suffix=".sqlite") as handle:
            connection = sqlite3.connect(handle.name)
            connection.execute("CREATE TABLE unrelated (x TEXT)")
            connection.commit()
            connection.close()
            siblings = dmarc_recon.reverse_lookup(handle.name, "domains", ["a@x.com"])
        self.assertEqual(siblings, [])


class TrackingRelationsScriptTests(unittest.TestCase):
    def test_client_verify_uses_meter_ca_bundle(self):
        seen = {}

        def fake_context(cafile=None):
            seen["cafile"] = cafile
            return "context"

        with patch.dict("os.environ", {"SSL_CERT_FILE": "/tmp/warden-ca.pem"}, clear=True), \
             patch.object(tracking_relations.ssl, "create_default_context", side_effect=fake_context):
            self.assertEqual(tracking_relations.client_verify(), "context")
        self.assertEqual(seen["cafile"], "/tmp/warden-ca.pem")
        with patch.dict("os.environ", {}, clear=True):
            self.assertIs(tracking_relations.client_verify(), True)

    def test_extracts_universal_analytics_id(self):
        body = '<script>ga("create", "UA-12345678-1", "auto");</script>'
        self.assertIn("google_analytics:UA-12345678-1", tracking_relations.extract_ids(body))

    def test_extracts_ga4_measurement_id(self):
        body = "gtag('config', 'G-ABC1234XYZ');"
        self.assertIn("google_analytics4:G-ABC1234XYZ", tracking_relations.extract_ids(body))

    def test_extracts_gtm_container_id(self):
        body = "https://www.googletagmanager.com/gtm.js?id=GTM-ABCD12"
        self.assertIn("google_tag_manager:GTM-ABCD12", tracking_relations.extract_ids(body))

    def test_extracts_facebook_pixel_id(self):
        body = "fbq('init', '1234567890123456');"
        self.assertIn("facebook_pixel:1234567890123456", tracking_relations.extract_ids(body))

    def test_plain_page_with_no_tracking_yields_nothing(self):
        self.assertEqual(tracking_relations.extract_ids("<html><body>hello</body></html>"), [])

    def test_duplicate_ids_are_not_repeated(self):
        body = "UA-12345678-1 ... UA-12345678-1"
        ids = tracking_relations.extract_ids(body)
        self.assertEqual(ids.count("google_analytics:UA-12345678-1"), 1)

    def test_fetch_page_retries_short_network_errors(self):
        class FakeHTTPError(Exception):
            pass

        class FakeTransportError(FakeHTTPError):
            pass

        class FakeResponse:
            status_code = 200
            text = "<html></html>"

        class FakeClient:
            failures = [FakeTransportError("disconnected"), FakeTransportError("reset")]

            def __init__(self, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url):
                if FakeClient.failures:
                    raise FakeClient.failures.pop(0)
                return FakeResponse()

        fake_httpx = types.SimpleNamespace(HTTPError=FakeHTTPError, Client=FakeClient)
        delays = []
        with patch.dict(sys.modules, {"httpx": fake_httpx}):
            response = tracking_relations.fetch_page(
                "http://example.test/", sleep=delays.append, retry_delays=(0.5, 1.0, 2.0))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(delays, [0.5, 1.0])

    def test_fetch_page_gives_up_after_retries(self):
        class FakeHTTPError(Exception):
            pass

        class FakeClient:
            def __init__(self, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def get(self, url):
                raise FakeHTTPError("still down")

        fake_httpx = types.SimpleNamespace(HTTPError=FakeHTTPError, Client=FakeClient)
        with patch.dict(sys.modules, {"httpx": fake_httpx}):
            with self.assertRaises(FakeHTTPError):
                tracking_relations.fetch_page("http://example.test/", sleep=lambda delay: None,
                                              attempts=3, retry_delays=(0.5, 1.0))


class TrackingRelationsAdapterTests(unittest.TestCase):
    def test_id_line_becomes_a_candidate_for_the_fetched_page(self):
        from warden.adapters.enum import tracking_relation_line

        page = "http://127.0.0.1:8000/"
        parsed = tracking_relation_line("google_analytics:UA-123456-1", page)
        self.assertEqual(parsed.value, page)
        self.assertEqual(parsed.record,
                         {"tracking_ids": ["google_analytics:UA-123456-1"]})

    def test_a_page_keeps_every_id_it_embedded(self):
        from warden.core import _merge_tracking_ids

        candidate = {"evidence": {"record": {"tracking_ids": ["google_analytics:UA-1"]}}}
        for identifier in ("google_analytics:UA-1", "google_tag_manager:GTM-1",
                           "facebook_pixel:1234"):
            _merge_tracking_ids(candidate, {"tracking_ids": [identifier]})
        self.assertEqual(candidate["evidence"]["record"]["tracking_ids"],
                         ["google_analytics:UA-1", "google_tag_manager:GTM-1",
                          "facebook_pixel:1234"])

    def test_unlabelled_noise_is_not_a_tracking_id(self):
        from warden.adapters.enum import tracking_relation_line

        page = "http://127.0.0.1:8000/"
        self.assertIsNone(tracking_relation_line("noise:value", page))
        self.assertIsNone(tracking_relation_line("google_analytics:", page))
        self.assertIsNone(tracking_relation_line("no colon here", page))


if __name__ == "__main__":
    unittest.main()
