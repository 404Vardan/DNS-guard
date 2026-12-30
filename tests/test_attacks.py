import csv
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import protocol_checks
from dnsguard.authserver import AuthServer
from dnsguard.detector import Detector
from dnsguard.lab_forger import ATTACKS, LabForger
from dnsguard.resolver import Resolver

SITE, REAL = "shop.test", "10.1.0.5"
ELSEWHERE, SAME_NETWORK = "10.66.0.9", "10.1.0.66"
DELAY_MS = 100


class AttackCase(unittest.TestCase):
    def attack(self, attack, mode, known=20):
        """Run one attack. Returns (what the user got, what is cached at the end)."""
        forged = SAME_NETWORK if "neighbour" in attack else ELSEWHERE
        silent = attack.startswith("silent")
        server = AuthServer({SITE: ([REAL], 300)}, delay_ms=DELAY_MS, tcp_delay_ms=0)
        server.start()
        server.set_mute_udp(silent)
        forger = LabForger(attack, forged, lab=True, delay_ms=DELAY_MS if silent else 5)
        detector = Detector()
        for _ in range(known):
            detector.learn_answer(SITE, ("10.1",), 300)
            detector.learn_time(server.address, DELAY_MS)
        resolver = Resolver(server.address, mode, detector, lab=True, window_ms=300,
                            on_query_sent=forger.on_query_sent, forger_address=forger.address)
        try:
            result = resolver.resolve(SITE)
            resolver.wait_idle()
            entry = resolver.cache_view().get(SITE)
            return result.ips, entry and entry["ips"]
        finally:
            resolver.close()
            forger.close()
            server.stop()


class Attacks(AttackCase):
    def test_unprotected_resolver_is_poisoned_by_every_attack(self):
        for attack in ATTACKS:
            with self.subTest(attack=attack):
                forged = SAME_NETWORK if "neighbour" in attack else ELSEWHERE
                self.assertEqual(self.attack(attack, "off"), ((forged,), (forged,)))

    def test_guard_protects_user_and_cache_on_a_known_site(self):
        for attack in ("flood", "low_rate", "single", "silent", "neighbour"):
            with self.subTest(attack=attack):
                self.assertEqual(self.attack(attack, "guard"), ((REAL,), (REAL,)))

    def test_silent_attack_on_a_new_site_exposes_the_user_then_is_repaired(self):
        self.assertEqual(self.attack("silent", "guard", known=0), ((ELSEWHERE,), (REAL,)))

    def test_known_limit_silent_neighbour_gets_through(self):
        self.assertEqual(self.attack("silent_neighbour", "guard"),
                         ((SAME_NETWORK,), (SAME_NETWORK,)))


class Safety(unittest.TestCase):
    def test_forger_needs_lab_mode_and_a_known_attack(self):
        with self.assertRaises(ValueError):
            LabForger("single", ELSEWHERE)
        with self.assertRaises(ValueError):
            LabForger("something", ELSEWHERE, lab=True)

    def test_forger_can_only_send_to_this_computer(self):
        forger = LabForger("single", ELSEWHERE, lab=True)
        self.addCleanup(forger.close)
        self.assertEqual(forger.address[0], "127.0.0.1")
        forger.sock.close()
        forger.sock = mock.Mock()
        forger._send_forged("shop.test", 5353, 1)
        targets = {call.args[1] for call in forger.sock.sendto.call_args_list}
        self.assertEqual(targets, {("127.0.0.1", 5353)})


class ProtocolChecks(unittest.TestCase):
    def test_all_ten_pass_and_are_saved(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checks.csv"
            protocol_checks.main(path)
            rows = list(csv.DictReader(path.open(encoding="utf-8")))
        self.assertEqual(len(rows), 10)
        self.assertEqual([r["check"] for r in rows if r["passed"] != "yes"], [])


if __name__ == "__main__":
    unittest.main()
