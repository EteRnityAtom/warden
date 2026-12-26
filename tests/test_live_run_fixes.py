"""Fixes measured in a full live run: DNS answers, empty ASN lookups, caps.

Each case here reproduces a stage that reported success or failure wrongly on
a real target, or a bounded stage that was not actually bounded.
"""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden import inputs
from warden.adapters.registry import get as adapter_for
from warden.core import command_for

ROOT = Path(__file__).resolve().parents[1]


def load_script(name):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DnsxAnswers(unittest.TestCase):
    def test_only_a_noerror_answer_with_a_record_is_an_asset(self):
        dnsx = adapter_for("dnsx")
        live = '{"host":"api.example.com","status_code":"NOERROR","a":["192.0.2.1"]}'
        self.assertEqual(dnsx.parse_line(live).value, "api.example.com")
        cname = '{"host":"www.example.com","status_code":"NOERROR","cname":["edge.example.net"]}'
        self.assertEqual(dnsx.parse_line(cname).value, "www.example.com")
        # dnsx prints these too; they name no address and are not assets.
        for line in (
                '{"host":"nope.example.com","status_code":"NXDOMAIN","resolver":["1.1.1.1:53"]}',
                '{"host":"empty.example.com","status_code":"NOERROR"}',
                '{"host":"missing.example.com","a":["192.0.2.1"]}'):
            self.assertIsNone(dnsx.parse_line(line), line)

    def test_dnsx_resolves_through_the_hosts_own_nameservers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resolv = root / "resolv.conf"
            resolv.write_text("nameserver 10.255.255.254\nnameserver 1.1.1.1\n")
            with patch.object(inputs, "RESOLV_CONF", resolv), \
                    patch.object(inputs, "_probe_resolver", return_value=False), \
                    patch.dict(inputs._RESOLVER_PROBE_CACHE, {}, clear=True), \
                    patch.dict(os.environ, {"XDG_DATA_HOME": str(root / "data")}):
                supplied = inputs.default_input("dnsx", "resolvers")
                self.assertIsNotNone(supplied)
                self.assertEqual(Path(supplied).read_text().split(),
                                 ["10.255.255.254", "1.1.1.1"])
                options = inputs.supply_defaults("dnsx", {"rate": 5, "threads": 10})
                command = command_for("dnsx", "example.com", options, 100)
                self.assertEqual(command[command.index("-r") + 1], supplied)

    def test_dnsx_pool_adds_reachable_public_resolvers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resolv = root / "resolv.conf"
            resolv.write_text("nameserver 10.255.255.254\n", encoding="utf-8")
            calls = []

            def probe(server):
                calls.append(server)
                return server in {"1.1.1.1", "8.8.8.8"}

            with patch.object(inputs, "RESOLV_CONF", resolv), \
                    patch.object(inputs, "_probe_resolver", side_effect=probe), \
                    patch.dict(inputs._RESOLVER_PROBE_CACHE, {}, clear=True), \
                    patch.dict(os.environ, {"XDG_DATA_HOME": str(root / "data")}):
                supplied = inputs.default_input("dnsx", "resolvers")
                again = inputs.system_resolvers()
            self.assertIsNotNone(supplied)
            self.assertEqual(Path(supplied).read_text().split(),
                             ["10.255.255.254", "1.1.1.1", "8.8.8.8"])
            self.assertEqual(again, supplied)
            self.assertEqual(sorted(calls), sorted(inputs.PUBLIC_FALLBACK_RESOLVERS))


class AsnmapOutcome(unittest.IsolatedAsyncioTestCase):
    async def test_a_silent_empty_lookup_succeeds_instead_of_failing_the_stage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "asnmap"
            # This binary exits 1 when the lookup returns no rows, and says
            # nothing about it. The stage used to record that as a failure.
            binary.write_text("#!/bin/sh\nexit 1\n")
            binary.chmod(0o700)
            from warden.core import Controller, Scope

            controller = Controller(Scope(["example.com"]), True)
            # A PDCP key is required before asnmap may launch at all; this
            # fixture only exercises the silent-exit classification.
            controller.secrets.set("PDCP_API_KEY", "test-key-not-real")
            try:
                with patch.dict(os.environ, {"PATH": str(root) + os.pathsep + os.environ["PATH"]}):
                    submitted = await controller.submit("asnmap", "example.com", {})
                    job = controller.jobs[submitted["id"]]
                    await job.task
                self.assertEqual(job.returncode, 1)
                self.assertEqual(job.state, "succeeded")
                self.assertEqual(job.candidates, 0)
            finally:
                await controller.close()


class StageBounds(unittest.TestCase):
    def test_permutation_stage_carries_the_tools_own_generation_limit(self):
        from warden.workflow_archetypes import get_archetype

        nodes = {node["id"]: node for node in get_archetype("haddix-deep-recon")["pipeline"]["nodes"]}
        self.assertNotIn("max_targets", nodes["permutations"])
        self.assertNotIn("result_limit", nodes["permutations"].get("options", {}))

    def test_an_uncapped_stored_preset_is_not_rewritten_at_run_time(self):
        from warden.pipelines import repair_stage_budgets

        spec = {"version": 1, "target": "https://lab.test/", "max_targets": 0,
                "nodes": [{"id": "permutations", "tool": "alterx", "input": "target",
                           "output": "asset"}]}
        checked, repairs = repair_stage_budgets(spec)
        node = checked["nodes"][0]
        self.assertNotIn("max_targets", node)
        self.assertNotIn("options", node)
        self.assertEqual(repairs, [])


class DmarcDatabase(unittest.TestCase):
    def test_the_builder_writes_the_schema_dmarc_recon_reads(self):
        build_dmarc_db = load_script("build_dmarc_db")
        from warden.data.dmarc_recon import reverse_lookup

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "rows.csv"
            source.write_text("domain,rua\nExample.COM,mailto:DMARC@reports.example\n"
                              "example.com,mailto:dmarc@reports.example\n")
            db = root / "dmarc.sqlite"
            result = build_dmarc_db.build(db, build_dmarc_db.read_rows(source))
            self.assertEqual(result["domains"], 1)
            self.assertEqual(result["rows"], 1)
            self.assertEqual(result["added"], 1)
            siblings = reverse_lookup(str(db), "domains", ["dmarc@reports.example"])
            self.assertEqual(siblings, ["example.com"])

    def test_the_builder_refuses_to_overwrite_an_existing_database(self):
        build_dmarc_db = load_script("build_dmarc_db")
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / "dmarc.sqlite"
            rows = [("example.com", "reports@example.com")]
            build_dmarc_db.build(db, rows)
            with self.assertRaises(FileExistsError):
                build_dmarc_db.build(db, rows)
            merged = build_dmarc_db.build(db, [("other.test", "reports@example.com")], merge=True)
            self.assertEqual(merged["rows"], 2)


if __name__ == "__main__":
    unittest.main()
