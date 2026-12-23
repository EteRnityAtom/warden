"""Tracking-ID grouping reads local candidate records only; no tool runs."""

import unittest

from warden.core import Rejected
from warden.tracking import shared_tracking_ids


def page(url, ids):
    return {"kind": "endpoint", "value": url,
            "evidence": {"record": {"tracking_ids": ids}}}


class SharedTrackingIdTests(unittest.TestCase):
    def test_one_id_on_two_hosts_is_shared(self):
        result = shared_tracking_ids([
            page("https://a.example/", ["google_analytics:UA-1"]),
            page("https://b.example/x", ["google_analytics:UA-1"]),
        ])
        self.assertEqual(result["shared"], 1)
        group = result["groups"][0]
        self.assertEqual(group["id"], "google_analytics:UA-1")
        self.assertEqual(group["hosts"], ["a.example", "b.example"])
        self.assertEqual(group["page_count"], 2)
        self.assertEqual([page["url"] for page in group["pages"]],
                         ["https://a.example/", "https://b.example/x"])
        self.assertEqual([page["host"] for page in group["pages"]],
                         ["a.example", "b.example"])

    def test_the_same_page_is_not_listed_twice(self):
        result = shared_tracking_ids([
            page("https://a.example/", ["google_analytics:UA-1"]),
            page("https://a.example/", ["google_analytics:UA-1"]),
        ])
        self.assertEqual(result["groups"][0]["page_count"], 1)

    def test_every_page_and_host_is_listed_without_a_cap(self):
        candidates = [page(f"https://h{host}.example/{index}", ["google_analytics:UA-1"])
                      for host in range(3) for index in range(2)]
        group = shared_tracking_ids(candidates)["groups"][0]
        self.assertEqual(group["page_count"], 6)
        self.assertEqual(group["hosts"], ["h0.example", "h1.example", "h2.example"])
        self.assertEqual(len(group["pages"]), 6)

    def test_ids_with_one_host_each_are_not_shared(self):
        result = shared_tracking_ids([
            page("https://a.example/", ["google_tag_manager:GTM-1"]),
            page("https://b.example/", ["facebook_pixel:1234"]),
        ])
        self.assertEqual(result["shared"], 0)
        self.assertEqual(result["total"], 2)

    def test_shared_only_keeps_the_shared_group(self):
        result = shared_tracking_ids([
            page("https://a.example/", ["google_analytics:UA-1", "facebook_pixel:1234"]),
            page("https://b.example/", ["google_analytics:UA-1"]),
        ], shared_only=True)
        self.assertEqual([row["id"] for row in result["groups"]], ["google_analytics:UA-1"])
        # The host total follows the filter, so it matches the rows shown.
        self.assertEqual(result["hosts"], 2)

    def test_host_total_counts_only_the_rows_returned(self):
        full = shared_tracking_ids([
            page("https://a.example/", ["google_analytics:UA-1", "facebook_pixel:1234"]),
            page("https://b.example/", ["google_analytics:UA-1"]),
            page("https://c.example/", ["google_tag_manager:GTM-1"]),
        ])
        shared = shared_tracking_ids([
            page("https://a.example/", ["google_analytics:UA-1", "facebook_pixel:1234"]),
            page("https://b.example/", ["google_analytics:UA-1"]),
            page("https://c.example/", ["google_tag_manager:GTM-1"]),
        ], shared_only=True)
        self.assertEqual(full["hosts"], 3)
        self.assertEqual(shared["hosts"], 2)

    def test_candidates_without_ids_are_ignored(self):
        result = shared_tracking_ids([
            {"kind": "endpoint", "value": "https://a.example/"},
            {"kind": "asset", "value": "host.example"},
            "not a candidate",
        ])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["groups"], [])

    def test_controller_rejects_a_bad_limit(self):
        from warden.core import Controller, Scope

        controller = Controller(Scope(["127.0.0.1/32"]), True, parallel=1,
                                rate_cap=5, host_parallel=1)
        try:
            with self.assertRaises(Rejected):
                controller.tracking_view(0)
        finally:
            import asyncio

            asyncio.run(controller.close())


if __name__ == "__main__":
    unittest.main()
