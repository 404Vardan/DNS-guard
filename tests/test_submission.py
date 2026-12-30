import tempfile
import unittest
from pathlib import Path

import make_submission


@unittest.skipUnless((make_submission.HERE / ".git").exists(), "needs the git project")
class Submission(unittest.TestCase):
    def test_everything_needed_is_in_and_our_notes_are_not(self):
        with tempfile.TemporaryDirectory() as folder:
            names = make_submission.pack(Path(folder) / "x.zip")
        for needed in ("README.md", "demo.py", "dashboard.py", "web/three.min.js", "results/main.csv",
                       "dnsguard/detector.py", "tests/test_wire.py", "docs/assets/landing.jpg",
                       *make_submission.PAPERS):
            self.assertIn("DNSGuard/" + needed, names)
        for note in make_submission.LEFT_OUT:
            self.assertNotIn("DNSGuard/" + note, names)
        self.assertFalse([name for name in names if "reference/" in name])


if __name__ == "__main__":
    unittest.main()
