"""Contract checks for hosted execution."""

import tempfile
import unittest
from pathlib import Path

from warden.core import Rejected, Scope
from warden.trickest_hosted import checked_seeds, config_for, load_binding


class TrickestBindingTests(unittest.TestCase):
    def test_workflow_binding_and_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            binding_file = Path(directory) / "binding.yaml"
            binding_file.write_text(
                "workflow: recon-subdomains\nspace: Engagement Space\n"
                "target_input: enum-subdomains.domain\n"
                "output_nodes: [report]\nnon_recursive: true\naccepts_list: true\nmachines: 1\n")
            binding = load_binding(str(binding_file))
            self.assertEqual(binding.target_input, "enum-subdomains.domain")
            scope = Scope(["example.com", "*.example.com"])
            seeds = checked_seeds(scope, ["example.com", "api.example.com", "example.com"])
            self.assertEqual(seeds, ["example.com", "api.example.com"])
            config = config_for(binding, seeds)
            self.assertIn("enum-subdomains.domain:", config)
            self.assertIn("api.example.com", config)
            with self.assertRaises(Rejected):
                checked_seeds(scope, ["example.com", "outside.test"])
            binding_file.write_text(
                "workflow: recon-subdomains\nspace: Engagement Space\n"
                "target_input: enum-subdomains.domain\n"
                "output_nodes: [report]\nnon_recursive: true\n")
            with self.assertRaises(Rejected):
                config_for(load_binding(str(binding_file)), seeds)
            binding_file.write_text(
                "trickest:\n  workflow: recon-subdomains\n  space: Engagement Space\n"
                "  target_input: enum-subdomains.domain\n"
                "  output_nodes: [report]\n  non_recursive: true\n")
            self.assertEqual(load_binding(str(binding_file)).target_input,
                             "enum-subdomains.domain")

    def test_recursive_or_unbound_workflow_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            binding_file = Path(directory) / "binding.yaml"
            binding_file.write_text(
                "workflow: recon-subdomains\nspace: space\n"
                "target_input: domain\noutput_nodes: [report]\nnon_recursive: false\n")
            with self.assertRaises(Rejected):
                load_binding(str(binding_file))
            binding_file.write_text(
                "workflow: recon-subdomains\nspace: space\n"
                "output_nodes: [report]\nnon_recursive: true\n")
            with self.assertRaises(Rejected):
                load_binding(str(binding_file))
