import unittest
from types import SimpleNamespace

from warden.anomalies import SSWLR
from warden.ffuf import (WILDCARD_REPEAT_LIMIT, defer_wildcard,
                        flush_deferred_wildcards)


class SSWLRTests(unittest.TestCase):
    def test_stable_baseline_highlights_metric_change(self):
        model = SSWLR()
        for _ in range(10):
            self.assertEqual(model.observe({"status": 200, "length": 100,
                                            "words": 20, "lines": 3,
                                            "duration": 10}), [])
        changed = model.observe({"status": 403, "length": 500,
                                 "words": 80, "lines": 20,
                                 "duration": 100})
        self.assertEqual(set(changed),
                         {"status", "length", "words", "lines", "response_time"})

    def test_wildcard_below_limit_flushes_all_buffered_results(self):
        job = SimpleNamespace(parser_state={})
        record = {"status": 403, "length": 4576, "words": 656, "lines": 90}
        lines = [f'line-{index}' for index in range(WILDCARD_REPEAT_LIMIT)]
        for line in lines:
            self.assertEqual(defer_wildcard(job, record, line), (True, ()))
        self.assertEqual(flush_deferred_wildcards(job), lines)
        self.assertEqual(flush_deferred_wildcards(job), [])

    def test_wildcard_over_limit_drops_every_buffered_and_later_copy(self):
        job = SimpleNamespace(parser_state={})
        record = {"status": 403, "length": 4576, "words": 656, "lines": 90}
        different = {"status": 403, "length": 4552, "words": 656, "lines": 90}
        buffered = []
        for index in range(WILDCARD_REPEAT_LIMIT):
            line = f'wild-{index}'
            buffered.append(line)
            self.assertEqual(defer_wildcard(job, record, line), (True, ()))
            if index == 0:
                self.assertEqual(defer_wildcard(job, different, 'keep-0'), (True, ()))
        handled, dropped = defer_wildcard(job, record, 'wild-last')
        self.assertTrue(handled)
        self.assertEqual(list(dropped), [*buffered, 'wild-last'])
        self.assertEqual(defer_wildcard(job, record, 'wild-after'), (True, ('wild-after',)))
        self.assertEqual(flush_deferred_wildcards(job), ['keep-0'])

    def test_missing_response_metrics_pass_through_without_buffering(self):
        job = SimpleNamespace(parser_state={})
        record = {"status": 200}
        self.assertEqual(defer_wildcard(job, record, 'line'), (False, ()))
        self.assertEqual(flush_deferred_wildcards(job), [])
