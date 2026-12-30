import io
import unittest
from contextlib import redirect_stdout

import demo
from dnsguard.scenarios import EVENTS, Lab


class Scenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(window_ms=300)
        cls.results = {name: cls.lab.run_event(name) for name in EVENTS}

    @classmethod
    def tearDownClass(cls):
        cls.lab.close()

    def side(self, event, mode):
        return self.results[event]["sides"][mode]

    def cached(self, event, mode):
        site = self.results[event]["site"]
        return [row["label"] for row in self.side(event, mode)["cache"] if row["site"] == site]

    def test_honest_events_give_real_answers_on_both_sides(self):
        for event in ("normal", "cdn_change", "site_moved"):
            for mode in ("off", "guard"):
                with self.subTest(event=event, mode=mode):
                    self.assertEqual(self.side(event, mode)["label"], "REAL")
                    self.assertEqual(self.cached(event, mode), ["REAL"])

    def test_unprotected_side_is_poisoned_by_every_attack(self):
        for event in EVENTS:
            if EVENTS[event].attack:
                self.assertEqual(self.cached(event, "off"), ["FORGED"], event)

    def test_guard_cache_ends_real_except_for_the_silent_neighbour(self):
        for event in EVENTS:
            wanted = "FORGED" if event == "silent_neighbour" else "REAL"
            self.assertEqual(self.cached(event, "guard"), [wanted], event)

    def test_cdn_change_is_not_treated_like_an_attack(self):
        self.assertEqual(self.side("cdn_change", "guard")["level"], "low_confidence")
        self.assertEqual(self.side("site_moved", "guard")["level"], "high")

    def test_every_rejected_packet_is_counted_whatever_happens_next(self):
        # The flood's correct guess is in the middle, and DNSGuard stops listening there.
        for event, least in (("flood", 90), ("low_rate", 3)):
            log = self.side(event, "guard")["log"]
            self.assertGreaterEqual(sum(row["rejected"] for row in log), least, event)
            self.assertLessEqual(sum(row["rejected"] for row in log), 200, event)

    def test_packets_are_listed_in_order(self):
        packets = self.side("neighbour", "guard")["packets"]
        self.assertEqual([(p["what"], p["label"]) for p in packets][:3],
                         [("udp query", ""), ("udp reply", "FORGED"), ("udp reply", "REAL")])
        self.assertEqual([(p["what"], p["label"]) for p in packets][3:],
                         [("tcp query", ""), ("tcp reply", "REAL")])
        times = [p["ms"] for p in packets]
        self.assertEqual(times, sorted(times))

    def test_a_burst_of_wrong_guesses_is_one_line(self):
        packets = self.side("flood", "guard")["packets"]
        burst = [p for p in packets if p["verdict"] == "wrong_guess"]
        self.assertLess(len(packets), 12)
        self.assertGreater(max(p["count"] for p in burst), 20)

    def test_events_can_be_repeated(self):
        again = self.lab.run_event("single")
        self.assertEqual(again["sides"]["guard"]["label"], "REAL")
        self.assertEqual(again["sides"]["off"]["label"], "FORGED")

    def test_demo_prints_every_event(self):
        text = io.StringIO()
        with redirect_stdout(text):
            for result in self.results.values():
                demo.show(result)
            demo.show_summary(self.results.values())
        for event in EVENTS.values():
            self.assertIn(event.title, text.getvalue())


if __name__ == "__main__":
    unittest.main()
