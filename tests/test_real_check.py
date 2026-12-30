import csv
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import real_check


class RealCheckTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "real_check.csv"
        self.now, self.asked = 1000.0, []

    def sleep(self, seconds):
        self.now += seconds

    def lookup(self, site):
        self.asked.append((self.now, site))
        if site == "down.example":
            raise socket.gaierror("no network")
        return ["203.0.113.7", "203.0.113.8"]

    def collect(self, sites=("a.example", "down.example", "b.example"), rounds=1):
        real_check.collect(self.path, sites, rounds, self.lookup, self.sleep, lambda: self.now)

    def rows(self):
        with self.path.open(encoding="utf-8", newline="") as file:
            return list(csv.DictReader(file))

    def test_failure_is_logged_and_the_run_goes_on(self):
        self.collect()
        self.assertEqual([r["addresses"] for r in self.rows()],
                         ["203.0.113.7 203.0.113.8", "", "203.0.113.7 203.0.113.8"])
        self.assertIn("no network", self.rows()[1]["error"])

    def test_pace(self):
        self.collect(rounds=3)
        times = [t for t, _ in self.asked]
        self.assertTrue(all(b - a >= 1 for a, b in zip(times, times[1:])))
        self.assertEqual([times[0], times[3], times[6]], [1000, 1600, 2200])

    def test_after_sleep_it_does_not_rush_to_catch_up(self):
        def long_sleep(seconds):
            self.now += seconds if len(self.asked) != 3 else 7200  # laptop lid closed
        real_check.collect(self.path, ("a.example",) * 3, 3, self.lookup, long_sleep,
                           lambda: self.now)
        self.assertGreaterEqual(self.asked[6][0] - self.asked[3][0], 600)

    def test_restart_keeps_old_rows_and_one_header(self):
        self.collect()
        self.collect()
        self.assertEqual(len(self.rows()), 6)
        self.assertEqual(self.path.read_text(encoding="utf-8").count("addresses"), 1)

    def test_half_written_last_line_is_removed(self):
        self.collect()
        with self.path.open("a", encoding="utf-8") as file:
            file.write("2026-12-30T10:0")
        self.collect()
        self.assertEqual(len(self.rows()), 6)
        self.assertTrue(all(r["site"] for r in self.rows()))

    def test_locked_file_is_tried_again(self):
        real_open, failures = open, [PermissionError("locked"), OSError("sync")]

        def sometimes_locked(*args, **kwargs):
            if failures and "a" in args[1:2]:
                raise failures.pop()
            return real_open(*args, **kwargs)
        with mock.patch("builtins.open", sometimes_locked):
            self.collect()
        self.assertEqual((len(self.rows()), failures), (3, []))

    def test_locked_file_at_the_start_is_tried_again(self):
        self.collect()
        real_read, failures = Path.read_bytes, [OSError("busy")]

        def busy_once(path):
            if failures:
                raise failures.pop()
            return real_read(path)
        with mock.patch.object(Path, "read_bytes", busy_once):
            self.collect()
        self.assertEqual(len(self.rows()), 6)

    def test_fifty_different_sites_and_no_attack_code(self):
        self.assertEqual(len(set(real_check.SITES)), 50)
        source = Path(real_check.__file__).read_text(encoding="utf-8")
        self.assertNotIn("lab_forger", source)
        self.assertNotIn("resolver import", source)


if __name__ == "__main__":
    unittest.main()
