import tempfile
import unittest
from pathlib import Path

from warden.core import Controller, Job, Rejected, Scope
from warden.profiles import ProfileStore


class ProfileTests(unittest.TestCase):
    def test_private_file_and_header_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "headers.txt"
            path.write_text("Cookie: sid=123\nAuthorization: Bearer abc\n")
            path.chmod(0o600)
            store = ProfileStore()
            self.assertEqual(store.add("low-priv", str(path))["headers"], 2)
            self.assertEqual(len(store.headers("low-priv")), 2)
            path.write_text("Host: outside.test\n")
            with self.assertRaises(Rejected):
                store.add("role-admin", str(path))
            path.write_text("Cookie: sid=abc#def\n")
            with self.assertRaises(Rejected):
                store.add("role-admin", str(path))
            path.chmod(0o644)
            with self.assertRaises(Rejected):
                store.add("role-admin", str(path))

    def test_profile_diff_uses_per_job_observations(self):
        ctrl = Controller(Scope(["example.com"]), True)
        public = Job("a", "katana", "https://example.com", [], profile="unauth",
                     state="succeeded")
        private = Job("b", "katana", "https://example.com", [], profile="low-priv",
                      state="succeeded")
        public.observed = {"https://example.com/public"}
        private.observed = {"https://example.com/public", "https://example.com/private"}
        ctrl.jobs = {"a": public, "b": private}
        comparison = ctrl.profile_diff("https://example.com", "katana", "unauth", "low-priv")
        self.assertEqual(comparison["only_right"], ["https://example.com/private"])
        private.target = "https://example.com/other-path"
        with self.assertRaises(Rejected):
            ctrl.profile_diff("https://example.com", "katana", "unauth", "low-priv")
        private.target = "https://example.com"
        ctrl.record_tool_coverage(public)
        ctrl.record_tool_coverage(private)
        self.assertEqual(len(ctrl.coverage_view("example.com")["tools"]), 2)
