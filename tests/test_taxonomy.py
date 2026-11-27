"""Failure causes must come from response-shaped evidence, not bare substrings."""

import unittest

from warden.health.taxonomy import classify, diagnose, statuses


class StatusParsingTests(unittest.TestCase):
    def test_status_codes_need_a_response_context(self):
        self.assertEqual(statuses("HTTP/1.1 403 Forbidden"), {403})
        self.assertEqual(statuses("status: 429"), {429})
        self.assertEqual(statuses("status_code=401"), {401})
        self.assertEqual(statuses("GET https://target.test/403/report failed"), set())
        self.assertEqual(statuses("connected on port 403"), set())


class ClassificationTests(unittest.TestCase):
    def test_url_containing_403_is_not_a_waf(self):
        cause = classify(1, ["error: fetch https://target.test/403/index.html failed"])
        self.assertNotEqual(cause, "waf")

    def test_waf_tool_name_is_not_a_waf_block(self):
        cause = classify(1, ["wafw00f: no waf detected for target"])
        self.assertNotEqual(cause, "waf")

    def test_contextual_status_still_classifies(self):
        self.assertEqual(classify(1, ["HTTP/1.1 403 Forbidden"]), "waf")
        self.assertEqual(classify(1, ["status: 429 Too Many Requests"]), "rate_limit")
        self.assertEqual(classify(1, ["401 Unauthorized from API"]), "auth")

    def test_missing_binary_wins_over_other_noise(self):
        self.assertEqual(classify(127, ["/bin/sh: 1: amass: not found"]), "missing")

    def test_diagnose_matches_classification(self):
        self.assertIn("WAF", diagnose(1, ["status 403 returned by edge"]))
        self.assertIn("authentication", diagnose(1, ["invalid token supplied"]))


if __name__ == "__main__":
    unittest.main()
