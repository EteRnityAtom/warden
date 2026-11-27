"""Recipe catalogue contracts: data, preflight and scope gating."""

import unittest

from warden.config.recipes import RECIPES, catalogue, stages
from warden.core import Controller, Rejected, Scope


class CatalogueTests(unittest.TestCase):
    def test_catalogue_lists_the_documented_flows(self):
        names = {row["name"] for row in catalogue()}
        self.assertEqual(names, {"subdomain-web", "subdomain-nuclei", "cloud-enum", "url-params"})
        self.assertEqual(RECIPES["subdomain-web"].final, "katana")
        self.assertEqual(RECIPES["subdomain-nuclei"].final, "nuclei")
        self.assertEqual(RECIPES["cloud-enum"].final, "httpx")

    def test_stage_order_is_seed_probe_final(self):
        self.assertEqual(stages(RECIPES["subdomain-web"]), ("subfinder", "httpx", "katana"))
        self.assertEqual(stages(RECIPES["cloud-enum"]), ("cloud_enum", "httpx"))

    def test_wildcard_requirement_only_applies_to_subdomain_recipes(self):
        self.assertTrue(RECIPES["subdomain-web"].requires_wildcard)
        self.assertTrue(RECIPES["subdomain-nuclei"].requires_wildcard)
        self.assertFalse(RECIPES["cloud-enum"].requires_wildcard)

    def test_catalogue_rows_are_json_ready(self):
        for row in catalogue():
            self.assertEqual(set(row), {"name", "seed", "probe", "final",
                                        "requires_wildcard", "stages", "description",
                                        "available", "blocked_reason", "requires_selection"})
            if row["requires_selection"]:
                self.assertEqual(row["name"], "url-params")
                self.assertEqual(row["stages"], [])
            else:
                self.assertEqual(row["stages"][0], row["seed"])
                self.assertEqual(row["stages"][-1], row["final"])


class PreflightTests(unittest.IsolatedAsyncioTestCase):
    async def test_unknown_recipe_is_rejected_before_any_job(self):
        controller = Controller(Scope(["example.com"]), True)
        with self.assertRaises(Rejected):
            await controller.run_recipe("does-not-exist", "example.com", {})
        self.assertEqual((controller.jobs, controller.runs), ({}, {}))

    async def test_cloud_recipe_rejects_a_url_target_and_unknown_stage_options(self):
        controller = Controller(Scope(["example.com"]), True)
        with self.assertRaises(Rejected):
            await controller.run_recipe("cloud-enum", "https://example.com/x", {})
        with self.assertRaises(Rejected):
            await controller.run_recipe("cloud-enum", "example.com", {"subfinder": {}})
        self.assertEqual((controller.jobs, controller.runs), ({}, {}))

    async def test_subdomain_recipe_needs_the_wildcard(self):
        controller = Controller(Scope(["example.com"]), True)
        with self.assertRaises(Rejected):
            await controller.run_recipe("subdomain-web", "example.com", {})
        self.assertEqual(controller.runs, {})

    async def test_out_of_scope_recipe_target_is_rejected(self):
        controller = Controller(Scope(["example.com"]), True)
        with self.assertRaises(Rejected):
            await controller.run_recipe("subdomain-web", "outside.test", {})
        self.assertEqual(controller.runs, {})


if __name__ == "__main__":
    unittest.main()
