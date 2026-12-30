import csv
import tempfile
import unittest
from pathlib import Path

import benchmark


class Lookups(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = benchmark.time_lookups(rounds=2, sites=15, warm_up=4)

    def test_every_mode_gets_the_same_number_of_lookups(self):
        counts = {mode: sum(row.mode == mode for row in self.rows) for mode in benchmark.MODES}
        self.assertEqual(counts, {"off": 30, "guard": 30, "always_tcp": 30})

    def test_nothing_is_answered_from_the_cache(self):
        self.assertTrue({row.source for row in self.rows} <= {"udp", "tcp"})
        self.assertTrue(all(row.source == "tcp" for row in self.rows if row.mode == "always_tcp"))
        self.assertTrue(all(row.source == "udp" for row in self.rows if row.mode == "off"))

    def test_no_answer_is_faster_than_the_server(self):
        for row in self.rows:
            least = benchmark.TCP_DELAY_MS if row.source == "tcp" else benchmark.DELAY_MS
            self.assertGreaterEqual(row.ms, least - 1)

    def test_modes_take_turns(self):
        turns = [[row.mode for row in self.rows[i:i + 3]] for i in range(0, len(self.rows), 3)]
        self.assertTrue(all(sorted(turn) == sorted(benchmark.MODES) for turn in turns))
        self.assertGreater(len(set(map(tuple, turns))), 1)


class Speeds(unittest.TestCase):
    def test_median_and_95th_percentile(self):
        rows = [benchmark.Row("off", ms, "udp", None) for ms in range(1, 101)]
        self.assertEqual(benchmark.summarise(rows)["off"], {"median_ms": 50.5, "p95_ms": 95})

    def test_score_and_cache_speed_are_positive(self):
        self.assertGreater(benchmark.score_microseconds(calls=200, repeats=2), 0)
        self.assertGreater(benchmark.cached_per_second(lookups=200, repeats=2), 0)

    def test_saved_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "latency.csv"
            benchmark.save(path, [("off", "median_ms", 1.23456)])
            with path.open(encoding="utf-8") as file:
                self.assertEqual(list(csv.reader(file)),
                                 [["mode", "metric", "value"], ["off", "median_ms", "1.235"]])


if __name__ == "__main__":
    unittest.main()
