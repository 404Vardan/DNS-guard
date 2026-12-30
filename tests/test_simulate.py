import copy
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import simulate
from simulate import ATTACKS, CONFIG, Lookup, Packet, build_lookups, receive, run_scheme

SMALL = {**CONFIG, "lookups": 3000, "warm_up": 1000}
REAL, OTHER = (1, 0), (99, 0)


def good(time, answer=REAL, attempt=0, ttl=300):
    return Packet(time, attempt, answer, ttl, 0, time)


def wrong(count, start, end):
    return Packet(start, 0, None, 0, count, end)


def lookup(*packets, attack=None, tcp_ms=200.0, site=0, forged=None):
    return Lookup(site, 0, attack, tuple(packets), REAL, 300, tcp_ms, forged)


class Workload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = {timing: build_lookups(1, timing, SMALL) for timing in ("early", "careful")}

    def attacked(self, timing):
        return [item for item in self.runs[timing] if item.attack]

    def test_same_seed_same_list(self):
        self.assertEqual(self.runs["early"], build_lookups(1, "early", SMALL))
        self.assertNotEqual(self.runs["early"], build_lookups(2, "early", SMALL))

    def test_warm_up_has_no_attacks_and_later_every_type_appears(self):
        for timing in self.runs:
            self.assertFalse(any(item.attack for item in self.runs[timing][:1000]))
            self.assertEqual({item.attack for item in self.attacked(timing)}, set(ATTACKS))

    def test_forged_reply_always_comes_first(self):
        for timing in self.runs:
            for item in self.attacked(timing):
                self.assertEqual(receive(item).answer, item.forged)
                self.assertNotEqual(item.forged, REAL)

    def test_careful_attacker_answers_just_before_the_base_delay(self):
        for item in self.attacked("careful"):
            real = [p.time for p in item.packets if p.answer and p.answer != item.forged]
            if real and not item.attack.startswith("silent"):
                self.assertGreater(receive(item).time, 0)
                self.assertLess(receive(item).time, min(real))

    def test_guess_counts(self):
        for item in self.attacked("early"):
            guesses = sum(p.count for p in item.packets)
            low, high = {"flood": (99, 1999), "low_rate": (1, 4)}.get(item.attack, (0, 0))
            self.assertTrue(low <= guesses <= high, (item.attack, guesses))


class Receiving(unittest.TestCase):
    def test_part_of_a_burst_counts(self):
        first = receive(lookup(wrong(100, 0, 100), good(50)))
        self.assertEqual((first.time, first.wrong), (50, 50))

    def test_reply_to_an_old_try_is_a_wrong_guess(self):
        first = receive(lookup(good(900, attempt=0), good(1000, attempt=1)))
        self.assertEqual((first.time, first.reply_ms, first.wrong), (1000, 200, 1))

    def test_queries_never_sent_have_no_replies(self):
        first = receive(lookup(good(50), good(850, OTHER, attempt=1)))
        self.assertEqual(first.later, [])

    def test_nothing_arrives(self):
        self.assertIsNone(receive(lookup()))


class Schemes(unittest.TestCase):
    def last(self, scheme, final, before=20, threshold=0.6):
        """Outcome of one lookup after some ordinary ones."""
        runner = simulate.make_scheme(scheme, threshold)
        for _ in range(before):
            runner(lookup(good(100)))
        return runner(final)

    def test_no_protection_keeps_the_forged_answer(self):
        out = self.last("no_protection", lookup(good(50, OTHER), good(100), forged=OTHER))
        self.assertTrue(out.poisoned and out.exposed)

    def test_count_rule_needs_five_and_counts_late_ones(self):
        for count, poisoned in ((4, True), (5, False)):
            item = lookup(wrong(count, 0, 40), good(50, OTHER), forged=OTHER)
            self.assertEqual(self.last("count_rule", item).poisoned, poisoned)
        late = self.last("count_rule", lookup(good(50, OTHER), wrong(9, 60, 70), forged=OTHER))
        self.assertEqual((late.poisoned, late.exposed), (False, True))

    def test_any_change_rule(self):
        out = self.last("any_change", lookup(good(100, OTHER), forged=OTHER))
        self.assertEqual((out.poisoned, out.rechecked), (False, True))

    def test_hold_on_waits_for_the_second_reply_and_never_learns_from_waiting(self):
        early = lookup(good(40, OTHER), good(100), forged=OTHER)
        out = self.last("hold_on", early)
        self.assertEqual((out.poisoned, out.time_ms), (False, 100))
        runner = simulate.make_scheme("hold_on", 0.6)
        for _ in range(20):
            runner(lookup(good(100)))
        waits = [runner(lookup(good(40))).time_ms for _ in range(3)]
        self.assertEqual(waits, [840, 840, 840])
        self.assertEqual(runner(lookup(good(100))).time_ms, 100)

    def test_always_tcp(self):
        out = self.last("always_tcp", lookup(good(50, OTHER), forged=OTHER))
        self.assertEqual((out.poisoned, out.time_ms), (False, 200))
        self.assertTrue(self.last("always_tcp", lookup(good(50), tcp_ms=None)).failed)

    def test_guard_levels(self):
        steady = self.last("dnsguard", lookup(good(100)))
        self.assertEqual((steady.time_ms, steady.audited, steady.rechecked), (100, False, False))
        new_site = self.last("dnsguard", lookup(good(100, OTHER), forged=OTHER, site=5))
        self.assertEqual((new_site.poisoned, new_site.exposed, new_site.audited), (False, True, True))
        high = self.last("dnsguard", lookup(good(100, OTHER), forged=OTHER))
        self.assertEqual((high.rechecked, high.exposed, high.time_ms), (True, False, 300))
        no_tcp = self.last("dnsguard", lookup(good(100, OTHER), forged=OTHER, tcp_ms=None))
        self.assertEqual((no_tcp.failed, no_tcp.poisoned), (True, False))

    def test_guard_hold_and_late_conflict(self):
        near = (1, 66)
        held = self.last("dnsguard", lookup(good(50, near), good(100), forged=near))
        self.assertEqual((held.exposed, held.rechecked, held.time_ms), (False, True, 300))
        alone = self.last("dnsguard", lookup(good(50)))
        self.assertEqual((alone.held, alone.audited, alone.time_ms), (True, True, 130))
        late = self.last("dnsguard", lookup(good(95, near), good(100), forged=near))
        self.assertEqual((late.exposed, late.poisoned, late.alarm), (True, False, True))
        self.assertTrue(self.last("without_late_conflict",
                                  lookup(good(95, near), good(100), forged=near)).poisoned)

    def test_silent_neighbour_gets_through(self):
        near = (1, 66)
        self.assertTrue(self.last("dnsguard", lookup(good(100, near), forged=near)).poisoned)

    def test_faster_server_is_held_only_once(self):
        runner = simulate.make_scheme("dnsguard", 0.6)
        for _ in range(20):
            runner(lookup(good(100)))
        self.assertEqual([runner(lookup(good(60))).held for _ in range(4)],
                         [True, False, False, False])


class Fairness(unittest.TestCase):
    def test_every_scheme_gets_the_same_unchanged_list(self):
        lookups = build_lookups(3, "early", SMALL)
        before = copy.deepcopy(lookups)
        for scheme in simulate.ALL_SCHEMES:
            run_scheme(scheme, lookups, 0.6, SMALL)
            self.assertEqual(lookups, before, scheme)

    def test_no_protection_stops_nothing(self):
        result = run_scheme("no_protection", build_lookups(3, "early", SMALL), 0.6, SMALL)
        self.assertEqual({result[(attack, "stopped")] for attack in ("all",) + ATTACKS}, {0})

    def test_detector_is_never_told_what_is_forged(self):
        calls = []
        real_score = simulate.Detector.score

        def spy(self, *args):
            calls.append(args)
            return real_score(self, *args)
        with mock.patch.object(simulate.Detector, "score", spy):
            run_scheme("dnsguard", build_lookups(3, "early", SMALL), 0.6, SMALL)
        for site, server, networks, ttl, reply_ms, count in calls:
            self.assertTrue(all(type(n) is int for n in (site, server, ttl, count, *networks)))
            self.assertIs(type(reply_ms), float)

    def test_same_seeds_give_the_same_file(self):
        with tempfile.TemporaryDirectory() as folder:
            texts = []
            for workers in (1, 2):
                path = Path(folder) / f"{workers}.csv"
                jobs = [(seed, "early", 0.01, "dnsguard", 0.6, SMALL) for seed in (1, 2)]
                simulate.save(path, ["seed", "timing", "scheme", "attack", "metric", "value"],
                              [(j[0], j[1], j[3], *row) for j, result in
                               zip(jobs, simulate.run_jobs(jobs, workers))
                               for row in simulate.result_rows(result)])
                texts.append(path.read_bytes())
        self.assertEqual(texts[0], texts[1])
        self.assertGreater(len(texts[0]), 500)

    def test_the_live_resolver_uses_the_frozen_threshold(self):
        self.assertEqual(simulate.Detector().threshold, simulate.frozen_threshold())

    def test_final_seeds_are_not_tuning_seeds(self):
        self.assertFalse(set(simulate.FINAL_SEEDS) & set(simulate.TUNING_SEEDS))


if __name__ == "__main__":
    unittest.main()
