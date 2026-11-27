import tempfile
import unittest
from pathlib import Path

from warden.core import Rejected, Scope
from warden.doctor import doctor
from warden.harness import HarnessReader
from warden.wordlists import list_wordlists


class KitTests(unittest.IsolatedAsyncioTestCase):
    async def test_read_only_harness_classes_and_scope_gate(self):
        root = Path("/mnt/c/PentestTools")
        if not root.is_dir():
            self.skipTest("Windows-side kit unavailable")
        reader = HarnessReader(Scope(["example.com"]), root)
        classes = await reader.run("classes")
        self.assertIn("SQLi", classes["output"])
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "orchestration_endpoints.txt").write_text("out.example.com\n")
            with self.assertRaises(Rejected):
                await reader.run("status", str(folder))

    async def test_doctor_syntax_inventory(self):
        root = Path("/mnt/c/PentestTools")
        if not root.is_dir():
            self.skipTest("Windows-side kit unavailable")
        result = doctor(root)
        self.assertEqual(result["harnesses"]["orchestration_harness.sh"]["syntax"], "ok")
        self.assertEqual(len(result["verify_scripts"]), 17)

    async def test_wordlist_catalogue_is_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "api-paths.txt"
            sample.write_text("health\n")
            rows = await list_wordlists("api", roots=(root,))
            self.assertEqual(rows[0]["path"], str(sample))
            self.assertEqual(sample.read_text(), "health\n")
