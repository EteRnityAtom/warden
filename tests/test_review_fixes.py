"""Review fixes: amass stays passive, masscan gets a resolvable address and own band."""

import unittest
from unittest.mock import patch

from warden.adapters.registry import get as adapter_for
from warden.core import Controller, Rejected, Scope


class AmassPassiveTests(unittest.TestCase):
    def command(self) -> list[str]:
        adapter = adapter_for("amass")
        return adapter.build_cmd("example.com", {"rate": 1}, 5)

    def test_active_and_brute_are_never_passed(self):
        command = self.command()
        self.assertNotIn("-active", command)
        self.assertNotIn("-brute", command)

    def test_recursion_is_pinned_off(self):
        self.assertIn("-norecursive", self.command())

    def test_no_option_can_turn_on_active_recon(self):
        adapter = adapter_for("amass")
        with self.assertRaises(Rejected):
            adapter.build_cmd("example.com", {"rate": 1, "active": True}, 5)

    def test_the_resolver_pool_is_read_from_a_file(self):
        # amass fetched its pool of untrusted resolvers at job start and failed
        # when that fetch did; -rf makes the pool a file.
        from warden.adapters import recon

        with patch("warden.inputs.system_resolvers", return_value="/tmp/resolvers.txt"):
            command = recon.amass_command("example.com", {}, 5)
        self.assertEqual(command[command.index("-rf") + 1], "/tmp/resolvers.txt")

    def test_no_resolver_file_leaves_the_command_launchable(self):
        from warden.adapters import recon

        with (patch("warden.inputs.system_resolvers", return_value=None),
              patch("warden.inputs.default_resolvers", return_value=None)):
            self.assertNotIn("-rf", recon.amass_command("example.com", {}, 5))


class MasscanAddressTests(unittest.TestCase):
    def test_hostname_is_resolved_to_a_literal_ip(self):
        adapter = adapter_for("masscan")
        with patch("warden.adapters.spec.socket.getaddrinfo",
                   return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            command = adapter.build_cmd("example.com", {"rate": 1000}, 5)
        self.assertEqual(command[1], "93.184.216.34")
        self.assertIn("93.184.216.34", command)

    def test_unresolvable_target_is_rejected_not_quarantined(self):
        adapter = adapter_for("masscan")
        with (patch("warden.adapters.spec.socket.getaddrinfo",
                    side_effect=OSError("name or service not known")),
              self.assertRaises(Rejected)):
            adapter.build_cmd("nowhere.invalid", {"rate": 1000}, 5)

    def test_literal_ip_is_passed_through_without_dns(self):
        adapter = adapter_for("masscan")
        with patch("warden.adapters.spec.socket.getaddrinfo",
                   side_effect=AssertionError("DNS must not run for a literal IP")):
            command = adapter.build_cmd("127.0.0.1", {"rate": 1000}, 5)
        self.assertEqual(command[1], "127.0.0.1")


class PacketRateBandTests(unittest.TestCase):
    def controller(self) -> Controller:
        return Controller(Scope(["127.0.0.1/32"]), True, parallel=2, rate_cap=5)

    def test_masscan_gets_its_own_packet_band(self):
        options, command = self.controller()._prepare("masscan", "127.0.0.1", {})
        self.assertEqual(options["rate"], 1000)
        self.assertEqual(command[command.index("--rate") + 1], "1000")

    def test_masscan_reserves_only_one_scheduler_slot(self):
        self.assertEqual(Controller._reservation("masscan", {"rate": 1000}), 1)

    def test_metered_requests_use_the_shared_bucket_while_native_rates_are_reserved(self):
        self.assertEqual(Controller._reservation("ffuf", {"rate": 3}), 0)
        self.assertEqual(Controller._reservation("subfinder", {"rate": 3}), 3)

    def test_explicit_packet_rate_is_kept(self):
        options, command = self.controller()._prepare("masscan", "127.0.0.1", {"rate": 250})
        self.assertEqual(options["rate"], 250)
        self.assertEqual(command[command.index("--rate") + 1], "250")


if __name__ == "__main__":
    unittest.main()
