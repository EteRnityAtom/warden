"""The TBHM 2026 Core tools: OpenINTEL, httpx-waf, and the shipped DMARC DB.

Each case pins the contract Warden needs from a tool it drives: the snapshot
schema it reads, the argv it builds, and the field it turns into host or asset
metadata. Nothing here launches a binary or touches the network.
"""

import contextlib
import importlib.util
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden import install
from warden.adapters.registry import ADAPTERS
from warden.catalog import inventory
from warden.core import Rejected, _body_waf

ROOT = Path(__file__).resolve().parents[1]


def load_data_script(name):
    path = ROOT / "src" / "warden" / "data" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"warden_data_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OpenIntelSnapshot(unittest.TestCase):
    """openintel-subs: one read-only lookup in the operator's subs.db."""

    def snapshot(self, directory, rows=(("example.com", "api.example.com"),
                                        ("example.com", "www.example.com"),
                                        ("other.example", "api.other.example"))):
        path = Path(directory) / "subs.db"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE domains (domain TEXT NOT NULL, sub TEXT NOT NULL, "
                           "PRIMARY KEY (domain, sub)) WITHOUT ROWID")
        connection.executemany("INSERT INTO domains VALUES (?, ?)", rows)
        connection.commit()
        connection.close()
        return path

    def test_lookup_returns_only_the_queried_root(self):
        module = load_data_script("openintel_subs")
        with tempfile.TemporaryDirectory() as directory:
            path = self.snapshot(directory)
            self.assertEqual(module.lookup(str(path), "example.com"),
                             ["api.example.com", "www.example.com"])
            self.assertEqual(module.lookup(str(path), "EXAMPLE.com."),
                             ["api.example.com", "www.example.com"])
            self.assertEqual(module.lookup(str(path), "absent.example"), [])

    def test_limit_bounds_the_output(self):
        module = load_data_script("openintel_subs")
        with tempfile.TemporaryDirectory() as directory:
            path = self.snapshot(directory)
            self.assertEqual(module.lookup(str(path), "example.com", limit=1), ["api.example.com"])
            with self.assertRaises(ValueError):
                module.lookup(str(path), "example.com", limit=0)

    def test_main_prints_assets_and_reports_an_unreadable_snapshot(self):
        module = load_data_script("openintel_subs")
        with tempfile.TemporaryDirectory() as directory:
            path = self.snapshot(directory)
            output = io.StringIO()
            with patch.object(sys, "argv", ["openintel_subs.py", "example.com", "--db", str(path)]), \
                    contextlib.redirect_stdout(output):
                self.assertEqual(module.main(), 0)
            self.assertEqual(output.getvalue().splitlines(),
                             ["api.example.com", "www.example.com"])
        with patch.object(sys, "argv",
                          ["openintel_subs.py", "example.com", "--db", "/no/such/subs.db"]), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(module.main(), 1)

    def test_adapter_is_a_local_host_keyed_source_that_requires_the_snapshot(self):
        adapter = ADAPTERS["openintel-subs"]
        self.assertFalse(adapter.http)
        self.assertEqual(adapter.spec.binary, "warden-openintel-subs")
        self.assertEqual(inventory() and next(row["required_inputs"] for row in inventory()
                                             if row["name"] == "openintel-subs"), ["openintel_db"])
        with self.assertRaises(Rejected):
            adapter.build_cmd("example.com", {"rate": 1, "openintel_db": "/no/such/subs.db"}, 5)
        with self.assertRaises(Rejected):
            adapter.build_cmd("https://example.com/", {"rate": 1}, 5)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "subs.db"
            path.write_bytes(b"")
            argv = adapter.build_cmd("example.com", {"rate": 1, "openintel_db": str(path)}, 5)
            # A managed install adds its interpreter prefix; the host and the
            # snapshot path are the reviewed part.
            self.assertEqual(argv[-3:-1], ["example.com", "--db"])
            self.assertEqual(argv[-1], str(path))
            self.assertTrue(argv[0] == "warden-openintel-subs"
                            or argv[0].rsplit('/', 1)[-1].startswith('python'), argv[0])


class BundledScriptStaging(unittest.TestCase):
    """A staged script is a copy: a changed checkout must make it stale again."""

    def test_a_staged_copy_that_differs_from_the_package_is_stale(self):
        packaged = (ROOT / "src" / "warden" / "data" / "dmarc_recon.py").read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            staging = root / "warden-scripts"
            staging.mkdir()
            target = staging / "dmarc_recon.py"
            target.write_bytes(packaged)
            with patch.object(install.engine, "_private_root", return_value=root):
                self.assertFalse(install._stale_bundled_script("dmarc-recon"))
                # The copy installed before this change is what a daemon keeps
                # launching until staging notices the difference.
                target.write_bytes(b"#!an older copy\n")
                self.assertTrue(install._stale_bundled_script("dmarc-recon"))
                target.unlink()
                self.assertFalse(install._stale_bundled_script("dmarc-recon"))
                self.assertFalse(install._stale_bundled_script("httpx-waf"))


class HttpxWaf(unittest.TestCase):
    """httpx-waf: the patched build's waf_name becomes host metadata."""

    def test_adapter_reuses_the_reviewed_httpx_probe(self):
        adapter = ADAPTERS["httpx-waf"]
        self.assertTrue(adapter.http)
        argv = adapter.build_cmd("https://example.com/", {"rate": 3, "threads": 7}, 10)
        plain = ADAPTERS["httpx"].build_cmd("https://example.com/", {"rate": 3, "threads": 7}, 10)
        # The reviewed HTTPX probe, run under the patched name, plus the one
        # flag that enables fingerprinting: nothing else may differ.
        self.assertEqual(argv, ["httpx-waf", *plain[1:], "-title"])
        self.assertEqual(argv[:3], ["httpx-waf", "-u", "https://example.com/"])
        # -title is what makes the patched build fingerprint a 403 page.
        for switch in ("-json", "-title", "-td", "-silent", "-duc"):
            self.assertIn(switch, argv)
        self.assertEqual(argv[argv.index("-rl") + 1], "3")
        self.assertEqual(argv[argv.index("-t") + 1], "7")

    def test_proxy_is_passed_once_by_the_shared_builder(self):
        argv = ADAPTERS["httpx-waf"].build_cmd(
            "https://example.com/", {"rate": 1, "proxy": "http://127.0.0.1:8080"}, 10)
        self.assertEqual(argv.count("-proxy"), 1)
        self.assertEqual(argv[argv.index("-proxy") + 1], "http://127.0.0.1:8080")

    def test_a_bare_host_is_accepted_exactly_like_httpx(self):
        argv = ADAPTERS["httpx-waf"].build_cmd("example.com", {"rate": 1}, 10)
        self.assertEqual(argv[:3], ["httpx-waf", "-u", "example.com"])
        self.assertEqual(ADAPTERS["httpx"].build_cmd("example.com", {"rate": 1}, 10)[:3],
                         ["httpx", "-u", "example.com"])

    def test_a_403_fingerprint_is_display_metadata_not_a_finding(self):
        record = {"url": "https://example.com/", "status_code": 403,
                  "title": "Attention Required! | Cloudflare", "waf_name": "Cloudflare"}
        parsed = ADAPTERS["httpx-waf"].parse_line(json.dumps(record))
        self.assertEqual(parsed.value, "https://example.com/")
        self.assertEqual(parsed.record["status_code"], 403)
        self.assertEqual(_body_waf(parsed.record), "Cloudflare")
        self.assertNotIn(parsed.event_type, {"FINDING", "VULNERABILITY"})
        self.assertEqual(_body_waf({"url": "https://example.com/", "status_code": 200}), "")
        # "App" is the patched build's no-signature fallback, seen live on a
        # Google-fronted 403; the CDN is the actionable label there.
        self.assertEqual(_body_waf({"status_code": 403, "waf_name": "App",
                                    "cdn_name": "google"}), "google")
        self.assertEqual(_body_waf({"status_code": 403, "waf_name": "App"}), "")
        self.assertEqual(_body_waf({"status_code": 403, "waf_name": "Cloudflare",
                                    "cdn_name": "google"}), "Cloudflare")


class DmarcShippedDatabase(unittest.TestCase):
    """dmarc-recon: the toolkit's own dmarc_recon.db is readable as supplied."""

    def toolkit_db(self, directory):
        path = Path(directory) / "dmarc_recon.db"
        connection = sqlite3.connect(path)
        connection.execute(
            "CREATE TABLE dmarc_records (domain TEXT PRIMARY KEY, raw_record TEXT, policy TEXT, "
            "sub_policy TEXT, pct INTEGER, rua TEXT, ruf TEXT, sp_flag TEXT, adkim TEXT, "
            "aspf TEXT, scanned_at TEXT)")
        connection.executemany(
            "INSERT INTO dmarc_records (domain, rua, ruf) VALUES (?, ?, ?)",
            [("tesla.com", "mailto:n2ju30bc@ag.dmarcian.com", None),
             ("teslamotors.com", "mailto:n2ju30bc@ag.dmarcian.com,mailto:other@example.net", None),
             ("solarcity.com", "mailto:solar@ag.dmarcian.com", "mailto:forensics@tesla.com"),
             # A longer local part must not match a shorter address.
             ("not-tesla.example", "mailto:dmarca@ag.dmarcian.com", None)])
        connection.commit()
        connection.close()
        return path

    def test_prefix_and_list_columns_are_normalised_without_rebuilding(self):
        module = load_data_script("dmarc_recon")
        with tempfile.TemporaryDirectory() as directory:
            db = self.toolkit_db(directory)
            self.assertEqual(sorted(module.reverse_lookup(str(db), None, ["n2ju30bc@ag.dmarcian.com"])),
                             ["tesla.com", "teslamotors.com"])
            self.assertEqual(module.reverse_lookup(str(db), None, ["MAILTO:N2JU30BC@AG.DMARCIAN.COM"]),
                             ["tesla.com", "teslamotors.com"])
            self.assertEqual(module.reverse_lookup(str(db), None, ["a@ag.dmarcian.com"]), [])

    def test_ruf_is_used_when_the_table_carries_it(self):
        module = load_data_script("dmarc_recon")
        with tempfile.TemporaryDirectory() as directory:
            db = self.toolkit_db(directory)
            self.assertEqual(module.reverse_lookup(str(db), None, ["forensics@tesla.com"]),
                             ["solarcity.com"])

    def test_wardens_own_builder_schema_still_matches(self):
        module = load_data_script("dmarc_recon")
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "dmarc.sqlite"
            connection = sqlite3.connect(db)
            connection.execute("CREATE TABLE domains (domain TEXT NOT NULL, rua TEXT NOT NULL, "
                               "UNIQUE(domain, rua))")
            connection.execute("INSERT INTO domains VALUES ('sibling.example', 'dmarc@example.com')")
            connection.commit()
            connection.close()
            self.assertEqual(module.reverse_lookup(str(db), None, ["dmarc@example.com"]),
                             ["sibling.example"])
            self.assertEqual(module.reverse_lookup(str(db), "domains", ["dmarc@example.com"]),
                             ["sibling.example"])


if __name__ == "__main__":
    unittest.main()
