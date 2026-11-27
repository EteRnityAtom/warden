"""Trickest Mode A files become usable launch inputs after an explicit sync."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden.adapters.registry import get
from warden.cli import resolve_tool_files
from warden.config.trickest_assets import resolve_asset
from warden.core import Controller, Rejected, Scope
from warden.wordlists import resolve_wordlist


class TrickestAssetTests(unittest.TestCase):
    def test_local_resources_feed_wordlist_resolver_and_nuclei_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for kind, name in (("wordlists", "names.txt"),
                               ("resolvers", "dns.txt"), ("cve", "check.yaml")):
                source = root / "trickest" / kind / name
                source.parent.mkdir(parents=True)
                source.write_text("public\n", encoding="utf-8")
            with patch("warden.config.trickest_assets.data_root", return_value=root):
                wordlist = resolve_wordlist("@trickest/wordlists/names.txt")
                self.assertEqual(wordlist, str(root / "trickest/wordlists/names.txt"))
                command = get("shuffledns").build_cmd("example.com", {
                    "wordlist": wordlist,
                    "resolvers": "@trickest/resolvers/dns.txt", "rate": 1}, 5)
                self.assertIn(str(root / "trickest/resolvers/dns.txt"), command)
                command = get("puredns").build_cmd("example.com", {
                    "wordlist": wordlist, "rate": 2,
                    "resolvers": "@trickest/resolvers/dns.txt", "trusted_only": True,
                    "trusted_resolvers": "@trickest/resolvers/dns.txt"}, 5)
                self.assertIn(str(root / "trickest/resolvers/dns.txt"), command)
                self.assertIn("--trusted-only", command)
                self.assertEqual(command[command.index("--rate-limit") + 1], "2")
                self.assertEqual(command[command.index("--rate-limit-trusted") + 1], "2")
                controller = Controller(Scope(["example.com"]), True)
                _options, command = controller._prepare("nuclei", "https://example.com", {
                    "templates": "@trickest/cve/check.yaml", "templates_approved": True})
                self.assertIn(str(root / "trickest/cve/check.yaml"), command)
                with self.assertRaises(Rejected):
                    resolve_asset("@trickest/wordlists/../cve/check.yaml", "wordlists")
            self.assertEqual(resolve_tool_files({"resolvers": "@trickest/resolvers/dns.txt"}),
                             {"resolvers": "@trickest/resolvers/dns.txt"})


if __name__ == "__main__":
    unittest.main()
