"""Failure causes must come from response-shaped evidence, not bare substrings."""

import unittest

from warden.health.taxonomy import (STALL_MARKER, TIMEOUT_MARKER, bounded_negative,
                                   classify, diagnose, statuses, tolerated_crash)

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


# Measured from sqlmap 1.10.11.88 on a stale coderabbit.ai bucket URL that
# answers 404: it stops during the connection test and exits 1.
SQLMAP_PAGE_GONE = [
    "[11:30:14] [INFO] testing connection to the target URL",
    "[11:30:16] [ERROR] detected invalid data for declared content encoding 'br' "
    "('BrotliError: truncated Brotli stream')",
    "[11:30:16] [WARNING] turning off page compression",
    "[11:30:16] [CRITICAL] page not found (404)",
    "it is not recommended to continue in this kind of cases. Do you want to quit "
    "and make sure that everything is set up properly? [Y/n] Y",
    "[11:30:16] [WARNING] HTTP error codes detected during run:",
    "404 (Not Found) - 1 times",
]


class ToleratedCrashTests(unittest.TestCase):
    def test_sqlmap_on_a_page_that_is_gone_tested_nothing(self):
        note = tolerated_crash(SQLMAP_PAGE_GONE, "sqlmap")
        self.assertIn("page gone", note)
        self.assertIn("no input to inject into", note)

    def test_a_404_met_while_injecting_is_not_a_tolerated_crash(self):
        # sqlmap lists statuses it saw in the HTTP summary for ordinary scans too;
        # only its pre-flight [CRITICAL] line means the target itself was gone.
        summary_only = [
            "[12:00:00] [WARNING] HTTP error codes detected during run:",
            "404 (Not Found) - 3 times",
        ]
        self.assertEqual(tolerated_crash(summary_only, "sqlmap"), "")

    def test_the_sqlmap_signature_does_not_travel_to_another_tool(self):
        self.assertEqual(tolerated_crash(SQLMAP_PAGE_GONE, "ghauri"), "")
        self.assertEqual(tolerated_crash(SQLMAP_PAGE_GONE, None), "")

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


class BoundedNegativeTests(unittest.TestCase):
    def test_a_findings_only_scanner_that_says_nothing_is_a_negative(self):
        # arjun and sstimap print only what they find, so a full window of
        # silence is a complete negative, not a broken run.
        for tool in ("arjun", "sstimap"):
            # A job can print lines and then fall silent, so the note says it
            # went quiet and does not claim it printed nothing.
            self.assertIn("went quiet without a finding",
                          bounded_negative([STALL_MARKER], tool))

    def test_an_exhausted_budget_is_a_bounded_negative_too(self):
        # sstimap ran to its configured 600 s on one parameter URL without a
        # finding; the bound belongs to the job, so the outcome is the same.
        self.assertIn("configured budget", bounded_negative([TIMEOUT_MARKER], "sstimap"))
        self.assertIn("no parameter", bounded_negative([TIMEOUT_MARKER], "arjun"))
        # commix ran its 600 s on 39 targets without a finding, retried, and
        # failed the cmdi stage on the job deadline even though it was healthy.
        self.assertIn("no command injection",
                      bounded_negative([TIMEOUT_MARKER], "commix"))

    def test_another_tool_keeps_its_bound_as_a_failure(self):
        # A discovery tool that streams progress is hung or over budget.
        self.assertEqual(bounded_negative([STALL_MARKER], "dalfox"), "")
        self.assertEqual(bounded_negative([TIMEOUT_MARKER], "dalfox"), "")
        self.assertEqual(bounded_negative([STALL_MARKER], None), "")

    def test_a_bound_followed_by_another_failure_is_that_failure(self):
        self.assertEqual(bounded_negative([STALL_MARKER, "HTTP status: 429"],
                                         "arjun"), "")
        self.assertEqual(bounded_negative([], "arjun"), "")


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


class FieldRunTaxonomyTests(unittest.TestCase):
    def test_whatweb_notice_does_not_hide_the_error_line(self):
        stderr = [
            "💡 Notice: With 100 threads, consider --no-cookies if scan performance is slow",
            "ERROR Opening: https://vflyorions.in/ - execution expired",
        ]
        self.assertEqual(classify(0, stderr, "whatweb"), "network")
        reason = diagnose(0, stderr, "whatweb")
        self.assertIn("network failure", reason)
        self.assertIn("ERROR Opening: https://vflyorions.in/", reason)
        self.assertIn("execution expired", reason)
        self.assertNotIn("Notice", reason)

    def test_httpx_verbose_transient_failure_is_network_not_a_clean_negative(self):
        line = ("[DBG] Failed 'https://vflyorions.in/': context deadline exceeded "
                "(Client.Timeout exceeded while awaiting headers)")
        self.assertEqual(classify(0, [line], "httpx"), "network")
        reason = diagnose(0, [line], "httpx")
        self.assertIn("network failure", reason)
        self.assertIn("context deadline exceeded", reason)
        self.assertEqual(classify(0, [line], "httpx-waf"), "network")

    def test_katana_error_record_is_network_and_keeps_the_error_text(self):
        line = ('{"request":{"method":"GET","endpoint":"https://vflyorions.in/"},'
                '"error":"context deadline exceeded"}')
        self.assertEqual(classify(1, [line], "katana"), "network")
        reason = diagnose(1, [line], "katana")
        self.assertIn("network failure", reason)
        self.assertIn("context deadline exceeded", reason)

    def test_arjun_bad_request_abort_is_invalid_input_not_a_clean_negative(self):
        line = "[!] Server received a bad request. Try decreasing the chunk size with -c option"
        self.assertEqual(classify(0, [line], "arjun"), "bad_input")
        reason = diagnose(0, [line], "arjun")
        self.assertIn("invalid input", reason)
        self.assertIn("chunk size", reason)

    def test_arjun_rate_limit_and_skip_lines_are_failures(self):
        from warden.core import request_failure_line

        rate = "[!] Target has a rate limit in place, try --stable switch"
        self.assertEqual(classify(0, [rate], "arjun"), "rate_limit")
        self.assertIn("rate limited", diagnose(0, [rate], "arjun"))
        self.assertTrue(request_failure_line("arjun", rate))
        skipped = "[!] Skipped https://vflyorions.in/ due to errors"
        self.assertEqual(classify(0, [skipped], "arjun"), "network")
        self.assertIn("network failure", diagnose(0, [skipped], "arjun"))
        self.assertTrue(request_failure_line("arjun", skipped))
        # Per-chunk bad-request warnings can occur before a successful retry.
        bad_request = "[!] Server received a bad request. Try decreasing the chunk size with -c option"
        self.assertFalse(request_failure_line("arjun", bad_request))

    def test_naabu_resolution_failures_are_network_not_crash(self):
        from warden.core import request_failure_line

        for line in ("no valid ipv4 or ipv6 targets were found",
                     "no IP addresses found for host example.invalid",
                     "could not resolve host example.invalid"):
            self.assertEqual(classify(1, [line], "naabu"), "network", line)
            self.assertIn("network failure", diagnose(1, [line], "naabu"))
            self.assertTrue(request_failure_line("naabu", line), line)

    def test_naabu_invalid_input_and_crashes_stay_distinct(self):
        invalid = ["invalid target: not-a-host",
                   "no valid ipv4 or ipv6 targets were found"]
        self.assertEqual(classify(1, invalid, "naabu"), "bad_input")
        self.assertIn("invalid input", diagnose(1, invalid, "naabu"))
        crash = ["panic: runtime error: invalid memory address",
                 "goroutine 1 [running]",
                 "no valid ipv4 or ipv6 targets were found"]
        self.assertEqual(classify(2, crash, "naabu"), "crash")
        verdict = diagnose(2, crash, "naabu")
        self.assertIn("tool crashed", verdict)
        self.assertNotIn("network failure", verdict)

    def test_arjun_status_numbers_need_response_context(self):
        # A URL path or bare number is never a rate-limit response.
        for line in ("error fetching https://target.test/429/report",
                     "checked /api/418/items",
                     "429"):
            self.assertNotEqual(classify(0, [line], "arjun"), "rate_limit", line)
        for line in ("HTTP/1.1 418 I'm a teapot",
                     "HTTP/1.1 429 Too Many Requests",
                     "Target returned HTTP 418, this may cause problems.",
                     "Target returned HTTP 429, this may cause problems.",
                     "status=418",
                     "[!] Hit rate limit, stabilizing the connection"):
            self.assertEqual(classify(0, [line], "arjun"), "rate_limit", line)
        timeout = ("[!] Connection timed out, unable to increase timeout further\n"
                   "[!] Target might have a rate limit in place, try --stable switch")
        self.assertEqual(classify(0, [timeout], "arjun"), "network")
        self.assertNotIn("rate limited", diagnose(0, [timeout], "arjun").lower())

    def test_tls_dns_and_negotiation_failures_are_distinguished(self):
        dns = classify(1, ["Could not resolve hostname: example.invalid"], "sslyze")
        self.assertEqual(dns, "network")
        dns_verdict = diagnose(1, ["Could not resolve hostname: example.invalid"], "sslyze")
        self.assertIn("DNS resolution failure", dns_verdict)
        self.assertNotIn("TLS negotiation", dns_verdict)
        tls = classify(1, ["SSL handshake failed: wrong version number"], "testssl")
        self.assertEqual(tls, "network")
        tls_verdict = diagnose(1, ["SSL handshake failed: wrong version number"], "testssl")
        self.assertIn("TLS negotiation failure", tls_verdict)
        # An absent engine remains a missing-tool failure, not a network one.
        self.assertEqual(classify(1, ["openssl not found"], "testssl"), "missing")


if __name__ == "__main__":
    unittest.main()
