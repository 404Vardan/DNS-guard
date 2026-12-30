import unittest

from dnsguard.detector import Detector, network_of

SITE, SERVER = "shop.test", "server-1"


def trained(lookups=20, networks=((1,),), threshold=0.6, **options):
    """A detector that has seen this site and a steady 100 ms server."""
    detector = Detector(threshold, **options)
    for i in range(lookups):
        detector.learn_answer(SITE, networks[i % len(networks)], 300)
        detector.learn_time(SERVER, 100)
    return detector


def score(detector, networks=(1,), ttl=300, reply_ms=100, wrong=0):
    return detector.score(SITE, SERVER, networks, ttl, reply_ms, wrong)


class Signals(unittest.TestCase):
    def test_ordinary_reply_is_quiet(self):
        decision = score(trained())
        self.assertEqual((decision.score, decision.level), (0, "normal"))
        self.assertEqual(decision.reasons, ["nothing unusual"])

    def test_wrong_guesses_stop_adding_at_the_cap(self):
        for wrong, points in ((1, 0.25), (3, 0.75), (6, 1.5), (100, 1.5)):
            self.assertEqual(score(trained(), wrong=wrong).points["wrong_guesses"], points)

    def test_new_network_on_a_steady_site(self):
        decision = score(trained(20), networks=(9,))
        self.assertAlmostEqual(decision.points["new_network"], 0.95)
        self.assertEqual(decision.reasons, ["network never seen for this site (0.95)"])
        self.assertEqual(decision.level, "high")

    def test_new_network_needs_three_lookups(self):
        self.assertEqual(score(trained(2), networks=(9,)).points["new_network"], 0)
        self.assertGreater(score(trained(3), networks=(9,)).points["new_network"], 0)

    def test_one_unseen_network_among_known_ones_counts(self):
        self.assertGreater(score(trained(), networks=(1, 9)).points["new_network"], 0)

    def test_changing_sites_get_fewer_points(self):
        points = [score(trained(12, [(k,) for k in range(n)]), networks=(99,)).points["new_network"]
                  for n in (1, 3, 6, 12)]
        self.assertEqual(points, sorted(points, reverse=True))
        self.assertEqual(points[-1], 0)

    def test_too_fast_limits(self):
        self.assertEqual(score(trained(), reply_ms=79).points["too_fast"], 0.5)
        self.assertEqual(score(trained(), reply_ms=80).points["too_fast"], 0)

    def test_too_fast_needs_five_samples(self):
        self.assertEqual(score(trained(4), reply_ms=1).points["too_fast"], 0)
        self.assertEqual(score(trained(5), reply_ms=1).points["too_fast"], 0.5)

    def test_too_fast_remembers_only_twenty_replies(self):
        detector = trained()
        detector.learn_time(SERVER, 10)
        self.assertEqual(score(detector, reply_ms=50).points["too_fast"], 0)
        for _ in range(20):
            detector.learn_time(SERVER, 100)
        self.assertEqual(score(detector, reply_ms=50).points["too_fast"], 0.5)

    def test_ttl_jump_limits(self):
        self.assertEqual(score(trained(), ttl=600).points["ttl_jump"], 0)
        self.assertEqual(score(trained(), ttl=601).points["ttl_jump"], 0.5)
        self.assertEqual(score(Detector(), ttl=86400).points["ttl_jump"], 0)

    def test_a_signal_can_be_switched_off(self):
        detector = trained(signals=("wrong_guesses",))
        self.assertEqual(score(detector, networks=(9,), ttl=9999, reply_ms=1, wrong=1).score, 0.25)


class Levels(unittest.TestCase):
    def test_score_equal_to_threshold_is_high(self):
        self.assertEqual(score(trained(threshold=0.75), wrong=3).level, "high")
        self.assertEqual(score(trained(threshold=0.8), wrong=3).level, "low_confidence")

    def test_little_known_site_is_low_confidence(self):
        self.assertEqual(score(trained(2)).level, "low_confidence")
        self.assertEqual(score(trained(3)).level, "normal")

    def test_little_known_site_says_why(self):
        self.assertEqual(score(trained(2)).reasons, ["too little history for this site"])

    def test_one_wrong_guess_is_low_confidence(self):
        self.assertEqual(score(trained(), wrong=1).level, "low_confidence")

    def test_known_site_that_suddenly_does_not_exist_is_low_confidence(self):
        decision = score(trained(), networks=())
        self.assertEqual((decision.score, decision.level), (0, "low_confidence"))
        self.assertEqual(decision.reasons, ["a known site suddenly does not exist"])

    def test_too_early_and_high_order(self):
        self.assertEqual(score(trained(threshold=0.6), reply_ms=1).level, "too_early")
        self.assertEqual(score(trained(threshold=0.5), reply_ms=1).level, "high")

    def test_hold_can_be_switched_off(self):
        self.assertEqual(score(trained(hold=False), reply_ms=1).level, "low_confidence")

    def test_hold_time_follows_smoothed_reply_time(self):
        detector = Detector()
        detector.learn_time(SERVER, 100)
        self.assertAlmostEqual(detector.hold_until_ms(SERVER), 130)
        detector.learn_time(SERVER, 180)
        self.assertAlmostEqual(detector.hold_until_ms(SERVER), 143)


class Memory(unittest.TestCase):
    def test_scoring_never_changes_memory(self):
        detector = trained()
        first = score(detector, networks=(9,), ttl=9999, reply_ms=1)
        self.assertEqual(first, score(detector, networks=(9,), ttl=9999, reply_ms=1))

    def test_no_such_name_teaches_nothing(self):
        detector = Detector()
        for _ in range(5):
            detector.learn_answer(SITE, (), 30)
        self.assertEqual(score(detector).level, "low_confidence")

    def test_network_of(self):
        self.assertEqual(network_of("10.7.1.2"), network_of("10.7.200.9"))
        self.assertNotEqual(network_of("10.7.1.2"), network_of("10.8.1.2"))


if __name__ == "__main__":
    unittest.main()
