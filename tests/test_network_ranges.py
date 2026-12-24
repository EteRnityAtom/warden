"""Network ranges as candidates: retained, authorised, never probed as hosts.

asnmap answers with CIDR blocks. They are real observations, but they are not
hostnames: Warden keeps the canonical network, refuses it unless a CIDR scope
rule covers all of it, and never turns it into a scan target.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden.core import Controller, Scope, _surface_host_of, network_of


class NetworkValue(unittest.TestCase):
    def test_a_range_is_canonicalised_and_an_address_is_not_a_range(self):
        self.assertEqual(str(network_of("104.16.0.0/14")), "104.16.0.0/14")
        self.assertEqual(str(network_of(" 172.66.128.9/19 ")), "172.66.128.0/19")
        self.assertEqual(str(network_of("2001:db8::/32")), "2001:db8::/32")
        self.assertIsNone(network_of("104.16.0.0"))
        self.assertIsNone(network_of("example.com"))
        self.assertIsNone(network_of("https://example.com/path"))
        self.assertIsNone(network_of("not a range/14"))

    def test_a_range_is_authorised_only_by_a_rule_that_covers_it(self):
        scope = Scope(["104.0.0.0/8"])
        self.assertTrue(scope.allows("104.16.0.0/14"))
        # A domain rule never authorises a network, and a wider range is not
        # silently narrowed to the authorised part of it.
        self.assertFalse(Scope(["coderabbit.ai"]).allows("104.16.0.0/14"))
        self.assertFalse(Scope(["104.16.0.0/20"]).allows("104.16.0.0/14"))
        self.assertFalse(scope.allows("172.66.128.0/19"))

    def test_a_mixed_family_scope_file_answers_for_both_families(self):
        # subnet_of() raises across address families, so a scope file holding
        # an IPv4 and an IPv6 rule must not compare them.
        scope = Scope(["192.0.2.0/24", "2001:db8::/32"])
        self.assertTrue(scope.allows("192.0.2.0/25"))
        self.assertTrue(scope.allows("2001:db8::/48"))
        self.assertTrue(scope.allows("192.0.2.4"))
        self.assertTrue(scope.allows("2001:db8::1"))
        self.assertFalse(scope.allows("198.51.100.0/24"))
        self.assertFalse(scope.allows("2001:db9::/48"))
        self.assertFalse(Scope(["2001:db8::/32"]).allows("198.51.100.0/24"))

    def test_a_range_has_no_host_surface(self):
        self.assertIsNone(_surface_host_of("104.16.0.0/14"))
        self.assertEqual(_surface_host_of("assets.coderabbit.ai"), "assets.coderabbit.ai")


class AsnmapRows(unittest.IsolatedAsyncioTestCase):
    async def test_cidr_rows_are_retained_as_network_assets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "asnmap"
            binary.write_text("#!/bin/sh\nprintf '104.16.0.0/14\\n172.66.128.0/19\\n'\n")
            binary.chmod(0o700)
            # An unscoped run authorises nothing, so both ranges are retained.
            controller = Controller(Scope([], enforce=False), True)
            controller.secrets.set("PDCP_API_KEY", "test-key-not-real")
            try:
                with patch.dict(os.environ,
                                {"PATH": str(root) + os.pathsep + os.environ["PATH"]}):
                    submitted = await controller.submit("asnmap", "example.com", {})
                    job = controller.jobs[submitted["id"]]
                    await job.task
                self.assertEqual(job.state, "succeeded")
                self.assertEqual(job.candidates, 2)
                self.assertEqual(job.dropped, 0)
                rows = [row for row in controller.candidates if row.get("tool") == "asnmap"]
                self.assertEqual(sorted(row["value"] for row in rows),
                                 ["104.16.0.0/14", "172.66.128.0/19"])
                self.assertEqual({row["kind"] for row in rows}, {"asset"})
            finally:
                await controller.close()

    async def test_asnmap_range_for_an_in_scope_domain_is_kept_as_an_observation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "asnmap"
            binary.write_text("#!/bin/sh\nprintf '104.16.0.0/14\\n'\n")
            binary.chmod(0o700)
            # Scope.allows still refuses a network for a domain rule; asnmap's
            # CIDR belongs to the in-scope domain target and must be retained.
            controller = Controller(Scope(["example.com"]), True)
            controller.secrets.set("PDCP_API_KEY", "test-key-not-real")
            try:
                with patch.dict(os.environ,
                                {"PATH": str(root) + os.pathsep + os.environ["PATH"]}):
                    submitted = await controller.submit("asnmap", "example.com", {})
                    job = controller.jobs[submitted["id"]]
                    await job.task
                self.assertEqual(job.candidates, 1)
                self.assertEqual(job.dropped, 0)
                self.assertTrue(any(row["value"] == "104.16.0.0/14" for row in controller.candidates))
                self.assertFalse(controller.scope.allows("104.16.0.0/14"))
            finally:
                await controller.close()


if __name__ == "__main__":
    unittest.main()
