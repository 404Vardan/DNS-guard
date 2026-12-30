import re
import tempfile
import unittest
import zipfile
from pathlib import Path

import make_submission


@unittest.skipUnless((make_submission.HERE / ".git").exists(), "needs the git project")
class Submission(unittest.TestCase):
    def test_everything_needed_is_in_and_our_notes_are_not(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "x.zip"
            names = make_submission.pack(target, make_submission.HERE / "paper")
            with zipfile.ZipFile(target) as file:
                self.assertNotIn(b"\r", file.read("DNSGuard/results/main.csv"))
        for needed in ("README.md", "demo.py", "dashboard.py", "web/three.min.js", "results/main.csv",
                       "dnsguard/detector.py", "tests/test_wire.py", "docs/assets/landing.jpg",
                       *make_submission.PAPERS):
            self.assertIn("DNSGuard/" + needed, names)
        for note in make_submission.LEFT_OUT:
            self.assertNotIn("DNSGuard/" + note, names)
        self.assertFalse([name for name in names if "reference/" in name or "private" in name])

    def test_roll_numbers_are_not_in_public_files(self):
        listed = make_submission.git("ls-files").splitlines()
        self.assertNotIn("team_private.json", listed)
        for name in listed:
            data = (make_submission.HERE / name).read_bytes()
            if name.endswith(".docx"):
                with zipfile.ZipFile(make_submission.HERE / name) as file:
                    data = file.read("word/document.xml")
            self.assertIsNone(re.search(rb"25WU\d{7}", data, re.I), name)


if __name__ == "__main__":
    unittest.main()
