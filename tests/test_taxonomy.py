"""Failure causes must come from response-shaped evidence, not bare substrings."""

import unittest

from warden.health.taxonomy import classify, diagnose, statuses, tolerated_crash

# The tail measured from dalfox v2.13.0 behind a metered dead target in CI.
CHROMEDP_PANIC = [
    "panic: runtime error: invalid memory address or nil pointer dereference",
    "github.com/chromedp/chromedp.(*Allocator).Allocate(...)",
    "\t/home/runner/go/pkg/mod/github.com/chromedp/chromedp@v0.14.2/allocate.go:214 +0xd27",
]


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


# The tail measured from arjun 2.2.7 against a target whose base URL answers
# 4xx: its own stability probe crashes before it tests a parameter.
ARJUN_PROBE_CRASH = [
    "[*] Scanning 0/1: https://sst.test/",
    "[*] Probing the target for stability",
    "Traceback (most recent call last):",
    "  File \"/usr/lib/python3/dist-packages/arjun/__main__.py\", line 135, in initialize",
    "    print('%s Target returned HTTP %i, this may cause problems.' % (bad, request.status_code))",
    "AttributeError: 'dict' object has no attribute 'status_code'",
]


class ToleratedCrashTests(unittest.TestCase):
    def test_arjun_probe_crash_leaves_nothing_to_test(self):
        note = tolerated_crash(ARJUN_PROBE_CRASH, "arjun")
        self.assertIn("stability probe", note)
        self.assertIn("nothing to discover", note)

    def test_the_signature_does_not_travel_to_another_tool(self):
        # Another tool printing these words is failing for its own reason and
        # must still be reported as a failure.
        self.assertEqual(tolerated_crash(ARJUN_PROBE_CRASH, "x8"), "")
        self.assertEqual(tolerated_crash(ARJUN_PROBE_CRASH, None), "")

    def test_a_traceback_that_only_quotes_the_probe_line_still_fails(self):
        # The same words in another frame are an arjun failure somewhere else,
        # so the job must still be reported as failed.
        elsewhere = [
            "Traceback (most recent call last):",
            '  File "/usr/lib/python3/dist-packages/arjun/core/anomaly.py", line 42, in scan',
            "    bad = '%s Target returned HTTP %i' % (url, request.status_code)",
            "AttributeError: 'dict' object has no attribute 'status_code'",
        ]
        self.assertEqual(tolerated_crash(elsewhere, "arjun"), "")

    def test_the_probe_frames_must_come_in_order(self):
        reordered = [
            "AttributeError: 'dict' object has no attribute 'status_code'",
            "Target returned HTTP 403",
            '  File ".../arjun/__main__.py", line 135, in initialize',
            "",
        ]
        self.assertEqual(tolerated_crash(reordered, "arjun"), "")

    def test_a_different_arjun_failure_is_not_tolerated(self):
        self.assertEqual(tolerated_crash(["[!] Wordlist not found"], "arjun"), "")
        self.assertEqual(tolerated_crash([], "arjun"), "")


class CrashNoteTests(unittest.TestCase):
    def test_a_measured_crash_says_what_the_tool_was_doing(self):
        self.assertEqual(classify(2, CHROMEDP_PANIC, "dalfox"), "crash")
        note = diagnose(2, CHROMEDP_PANIC, "dalfox")
        self.assertIn("chromedp", note)
        # The panic is the claim; proxy errors are the measured example.
        self.assertIn("measured case", note)
        self.assertIn("proxy errors", note)

    def test_a_crash_note_only_applies_to_the_tool_it_was_measured_on(self):
        # The dalfox note never travels to another tool; that tool still reports
        # its own captured panic instead of a bare exit code.
        verdict = diagnose(2, CHROMEDP_PANIC, "whatweb")
        self.assertTrue(verdict.startswith("tool exited with code 2"))
        self.assertIn("panic", verdict)
        self.assertNotIn("headless browser", verdict)
        self.assertTrue(diagnose(2, CHROMEDP_PANIC).startswith(
            "tool exited with code 2: panic: runtime error"))


if __name__ == "__main__":
    unittest.main()
