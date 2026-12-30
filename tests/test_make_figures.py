import struct
import tempfile
import unittest
from pathlib import Path

try:
    import make_figures
except ImportError:  # matplotlib is optional
    make_figures = None


@unittest.skipUnless(make_figures, "needs matplotlib")
class Figures(unittest.TestCase):
    def test_values_are_read_by_seed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "main.csv"
            path.write_text("seed,timing,scheme,attack,metric,value\n"
                            "1,early,dnsguard,all,stopped,80\n2,early,dnsguard,all,stopped,90\n",
                            encoding="utf-8")
            self.assertEqual(make_figures.load(path),
                             {("early", "dnsguard", "all", "stopped"): [80.0, 90.0]})

    def test_all_five_are_one_paper_column_wide(self):
        with tempfile.TemporaryDirectory() as folder:
            make_figures.main(Path(folder))
            files = sorted(Path(folder).glob("*.png"))
            self.assertEqual(len(files), 5)
            for file in files:
                width = struct.unpack(">I", file.read_bytes()[16:20])[0]
                self.assertAlmostEqual(width / make_figures.DPI * 2.54, 8.5, delta=0.05)


if __name__ == "__main__":
    unittest.main()
