import unittest

from warden.anomalies import SSWLR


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
