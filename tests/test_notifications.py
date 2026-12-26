import asyncio
import unittest

from warden.core import Controller, Scope
from warden.notifications import SEND_KINDS, public_candidate


class NotificationTests(unittest.TestCase):
    def test_scheduled_asset_diffs_are_eligible_for_notification(self):
        self.assertIn('pipeline_schedule_diff', SEND_KINDS)

    def test_query_values_are_not_sent(self):
        self.assertEqual(public_candidate("https://example.com/path?token=secret#frag"),
                         "https://example.com/path")
        self.assertEqual(public_candidate("api.example.com"), "api.example.com")
        self.assertEqual(
            public_candidate("https://user:pass@example.com:8443/path?token=secret#frag"),
            "https://example.com:8443/path")
        self.assertEqual(public_candidate("ws://user:pass@example.com/socket?token=secret"),
                         "ws://example.com/socket")
        self.assertEqual(public_candidate("api.example.com?token=secret#frag"),
                         "api.example.com")
        self.assertEqual(public_candidate("/path?token=secret"), "/path")
        self.assertEqual(public_candidate("mailto:ops@example.com?subject=secret"),
                         "mailto:ops@example.com")

    def test_disable_keeps_the_last_delivery_counters(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        class NotifierStub:
            async def stop(self):
                return {"enabled": False, "provider": "fixture", "queued": 0,
                        "sent": 2, "failed": 1, "dropped": 0}
        controller.notifier = NotifierStub()
        result = asyncio.run(controller.notifications_disable())
        assert result["sent"] == 2
        status = controller.notifications_status()
        assert status["enabled"] is False and status["sent"] == 2
        assert status["failed"] == 1 and status["provider"] == "fixture"
