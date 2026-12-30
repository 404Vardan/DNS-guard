import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from dnsguard import wire
from dnsguard.authserver import AuthServer
from dnsguard.detector import Detector
from dnsguard.resolver import Exchange, Resolver

SITE = "shop.test"
REAL, FORGED, NEIGHBOUR = "10.1.0.5", "10.66.0.9", "10.1.0.66"
USUAL_MS = 100  # reply time the detector has learned for the toy server


def reply(query, ip, ttl=300, txid=None):
    txid = query.txid if txid is None else txid
    return wire.build_reply(txid, query.qname, [wire.Record(query.qname, wire.A, ip, ttl)])


def wrong_guess(query):
    return reply(query, FORGED, txid=(query.txid + 1) % 65536)


class ResolverCase(unittest.TestCase):
    def start(self, script=None, tcp=True, known=20, mode="guard", ips=(REAL,), **options):
        """A toy server and a resolver. `known` = lookups already learned."""
        server = AuthServer({SITE: (list(ips), 300)}, delay_ms=USUAL_MS, tcp_delay_ms=0,
                            tcp=tcp, script=script)
        server.start()
        self.addCleanup(server.stop)
        self.server = server
        self.detector = Detector()
        for _ in range(known):
            self.detector.learn_answer(SITE, ("10.1",), 300)
            self.detector.learn_time(server.address, USUAL_MS)
        waits = {"udp_wait_ms": 400, "tcp_wait_ms": 300, "window_ms": 200}
        resolver = Resolver(server.address, mode, self.detector, **{**waits, **options})
        self.addCleanup(resolver.close)
        return resolver

    def lookups_learned(self):
        return self.detector.sites[SITE].lookups

    def cached(self, resolver):
        entry = resolver.cache_view().get(SITE)
        return entry and (entry["ips"], entry["state"])

    def types(self, resolver):
        return [event["type"] for event in resolver.events]


class RiskLevels(ResolverCase):
    def test_normal_reply_is_answered_then_marked_clean(self):
        resolver = self.start()
        result = resolver.resolve(SITE)
        self.assertEqual((result.ips, result.source, result.decision.level),
                         ((REAL,), "udp", "normal"))
        self.assertEqual(self.lookups_learned(), 20)  # not before the window ends
        self.assertEqual(self.cached(resolver), ((REAL,), "unverified"))
        resolver.wait_idle()
        self.assertEqual(self.lookups_learned(), 21)
        self.assertEqual(self.cached(resolver), ((REAL,), "clean"))
        self.assertEqual(resolver.resolve(SITE).source, "cache")

    def test_new_site_is_answered_then_audited(self):
        resolver = self.start(known=0)
        result = resolver.resolve(SITE)
        self.assertEqual((result.source, result.decision.level), ("udp", "low_confidence"))
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))
        self.assertIn("audit", self.types(resolver))

    def test_audit_with_another_answer_is_not_called_an_attack(self):
        resolver = self.start(lambda q: [(0, reply(q, FORGED), False)], known=0)
        self.assertEqual(resolver.resolve(SITE).ips, (FORGED,))
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))
        audit = next(e for e in resolver.events if e["type"] == "audit")
        self.assertEqual(audit["cache_result"], "replaced")
        self.assertNotIn("attack", json.dumps(resolver.events))

    def test_forged_no_such_name_for_a_known_site_is_repaired(self):
        resolver = self.start(lambda q: [
            (USUAL_MS, wire.build_reply(q.txid, q.qname, [], wire.NXDOMAIN), False)])
        self.assertEqual(resolver.resolve(SITE).rcode, wire.NXDOMAIN)
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))

    def test_failed_audit_leaves_entry_unverified(self):
        resolver = self.start(known=0, tcp=False)
        resolver.resolve(SITE)
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "unverified"))
        self.assertNotIn(SITE, self.detector.sites)  # we do not trust it, so do not learn it

    def test_too_early_reply_is_held_and_the_real_one_exposes_it(self):
        resolver = self.start(lambda q: [(5, reply(q, NEIGHBOUR), False),
                                         (USUAL_MS, reply(q, REAL), False)])
        result = resolver.resolve(SITE)
        self.assertEqual((result.ips, result.source), ((REAL,), "tcp"))
        self.assertIn("conflict", self.types(resolver))
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))

    def test_faster_server_is_held_once_then_its_time_is_learned(self):
        resolver = self.start(lambda q: [(5, reply(q, REAL), False)])
        result = resolver.resolve(SITE)
        self.assertEqual((result.ips, result.source), ((REAL,), "udp"))
        self.assertGreaterEqual(result.elapsed_ms, 1.3 * USUAL_MS - 2)
        resolver.wait_idle()
        self.assertIn("hold", self.types(resolver))
        times = list(self.detector.servers.values())[0].times
        self.assertLess(times[-1], 0.8 * USUAL_MS)  # arrival time, not waiting time

    def test_held_time_is_not_learned_without_tcp_proof(self):
        resolver = self.start(lambda q: [(5, reply(q, REAL), False)], tcp=False)
        resolver.resolve(SITE)
        resolver.wait_idle()
        times = list(self.detector.servers.values())[0].times
        self.assertEqual(times[-1], USUAL_MS)

    def test_high_score_asks_over_tcp_before_answering(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, FORGED), False)])
        result = resolver.resolve(SITE)
        self.assertEqual((result.ips, result.source, result.decision.level),
                         ((REAL,), "tcp", "high"))
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))
        self.assertEqual(self.lookups_learned(), 21)

    def test_failed_recheck_gives_error_and_caches_nothing(self):
        for tcp in (False, "silent", "half"):
            with self.subTest(tcp=tcp):
                resolver = self.start(lambda q: [(USUAL_MS, reply(q, FORGED), False)], tcp=tcp)
                result = resolver.resolve(SITE)
                self.assertEqual((result.ips, result.source), ((), "error"))
                self.assertLess(result.elapsed_ms, 1000)
                self.assertEqual(resolver.cache_view(), {})


class LateReplies(ResolverCase):
    def test_different_late_answer_removes_and_repairs(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, NEIGHBOUR), False),
                                         (USUAL_MS + 40, reply(q, REAL), False)])
        self.assertEqual(resolver.resolve(SITE).ips, (NEIGHBOUR,))  # user was exposed
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))
        self.assertEqual([t for t in self.types(resolver) if t in ("conflict", "repair")],
                         ["conflict", "repair"])

    def test_late_reply_never_reaches_the_cache_itself(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, REAL), False),
                                         (USUAL_MS + 40, reply(q, FORGED), False)])
        with mock.patch.object(resolver.cache, "write", wraps=resolver.cache.write) as write:
            resolver.resolve(SITE)
            resolver.wait_idle()
        self.assertEqual({call.args[1] for call in write.call_args_list}, {(REAL,)})
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))

    def test_conflict_with_no_tcp_leaves_nothing_cached(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, NEIGHBOUR), False),
                                         (USUAL_MS + 40, reply(q, REAL), False)], tcp=False)
        resolver.resolve(SITE)
        resolver.wait_idle()
        self.assertEqual(resolver.cache_view(), {})
        self.assertEqual(self.lookups_learned(), 20)

    def test_identical_duplicate_is_ignored(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, REAL), False),
                                         (USUAL_MS + 40, reply(q, REAL), False)])
        resolver.resolve(SITE)
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "clean"))
        self.assertNotIn("conflict", self.types(resolver))

    def test_late_wrong_guesses_trigger_a_recheck(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, NEIGHBOUR), False)]
                              + [(USUAL_MS + 30, wrong_guess(q), False)] * 6)
        resolver.resolve(SITE)
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))


    def test_a_few_late_wrong_guesses_cause_an_audit(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, NEIGHBOUR), False)]
                              + [(USUAL_MS + 30, wrong_guess(q), False)] * 2)
        resolver.resolve(SITE)
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))

    def test_a_burst_of_junk_causes_an_audit(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, NEIGHBOUR), False)]
                              + [(USUAL_MS + 30, b"junk", False)] * 10)
        resolver.resolve(SITE)
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))

    def test_conflicting_entry_is_removed_before_a_slow_audit_ends(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, FORGED), False),
                                         (USUAL_MS + 20, reply(q, REAL), False)],
                              known=0, tcp_wait_ms=2000)
        self.server.tcp_delay_ms = 600
        self.assertEqual(resolver.resolve(SITE).ips, (FORGED,))
        time.sleep(0.2)
        self.assertEqual(resolver.cache_view(), {})
        resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))


class Network(ResolverCase):
    def test_no_free_port_is_an_error_not_a_crash(self):
        resolver = self.start()
        with mock.patch.object(resolver, "_open_random_port", side_effect=OSError("none")):
            self.assertEqual(resolver.resolve(SITE).source, "error")

    def test_flood_of_2000_does_not_drown_the_reply(self):
        def flood(q):
            bad = [(0, wrong_guess(q), False)] * 1000
            return bad + [(0, reply(q, FORGED), False)] + bad
        resolver = self.start(flood, tries=1, udp_wait_ms=3000)
        result = resolver.resolve(SITE)
        self.assertEqual((result.ips, result.source), ((REAL,), "tcp"))

    def test_nothing_is_read_after_the_deadline(self):
        # Otherwise a forger could keep a lookup waiting with endless junk.
        resolver, exchange = self.start(), Exchange()
        self.addCleanup(exchange.close)
        resolver._send_query(SITE, exchange)
        time.sleep(0.25)  # the reply is now waiting in the socket
        verdict, _ = resolver._receive(SITE, exchange, time.perf_counter() - 0.01)
        self.assertEqual(verdict, "timeout")

    def test_retry_counts_reply_to_old_id_as_wrong_guess(self):
        asked = []

        def slow_then_normal(q):
            asked.append(q.txid)
            return [(450 if len(asked) == 1 else 200, reply(q, REAL), False)]
        resolver = self.start(slow_then_normal)
        result = resolver.resolve(SITE)
        self.assertEqual(result.ips, (REAL,))
        self.assertEqual(len(asked), 2)
        self.assertEqual(result.decision.points["wrong_guesses"], 0.25)

    def test_nothing_listening_is_an_error_not_a_crash(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed = sock.getsockname()
        resolver = Resolver(closed, udp_wait_ms=50)
        self.addCleanup(resolver.close)
        self.assertEqual(resolver.resolve(SITE).source, "error")

    def test_no_such_name_is_cached_briefly(self):
        resolver = self.start()
        result = resolver.resolve("nothing.test")
        self.assertEqual((result.ips, result.rcode), ((), wire.NXDOMAIN))
        resolver.wait_idle()
        self.assertLessEqual(resolver.cache_view()["nothing.test"]["ttl_left"], 30)
        self.assertEqual(resolver.resolve("nothing.test").rcode, wire.NXDOMAIN)

    def test_impossible_name_is_an_error(self):
        self.assertEqual(self.start().resolve("bad..name").source, "error")

    def test_same_name_at_the_same_time_is_asked_once(self):
        asked = []

        def count(q):
            asked.append(q)
            return [(USUAL_MS, reply(q, REAL), False)]
        # One long try, so an ordinary retry on a busy laptop cannot look like a bug.
        resolver = self.start(count, tries=1, udp_wait_ms=3000)
        threads = [threading.Thread(target=resolver.resolve, args=(SITE,)) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(asked), 1)


class Modes(ResolverCase):
    def test_unprotected_takes_the_first_matching_reply(self):
        resolver = self.start(lambda q: [(0, reply(q, FORGED), False),
                                         (20, reply(q, REAL), False)], mode="off")
        self.assertEqual(resolver.resolve(SITE).ips, (FORGED,))
        resolver.wait_idle()
        self.assertEqual(resolver.cache_view()[SITE]["ips"], (FORGED,))

    def test_always_tcp(self):
        resolver = self.start(lambda q: [(0, reply(q, FORGED), False)], mode="always_tcp")
        result = resolver.resolve(SITE)
        self.assertEqual((result.ips, result.source), ((REAL,), "tcp"))

    def test_events_are_saved(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            resolver = self.start(events_path=path)
            resolver.resolve(SITE)
            resolver.wait_idle()
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(rows, resolver.events)
        wanted = {"session", "time", "site", "type", "points", "score", "level", "action",
                  "cache_result", "reason", "elapsed_ms", "rejected"}
        self.assertTrue(all(set(row) == wanted for row in rows))


class EventFile(ResolverCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "new" / "events.jsonl"

    def test_missing_folder_is_made(self):
        self.start(events_path=self.path).resolve(SITE)
        self.assertTrue(self.path.exists())

    def test_locked_file_does_not_stop_the_repair(self):
        resolver = self.start(lambda q: [(USUAL_MS, reply(q, NEIGHBOUR), False),
                                         (USUAL_MS + 40, reply(q, REAL), False)],
                              events_path=self.path)
        with mock.patch("dnsguard.resolver.open", create=True, side_effect=PermissionError):
            with self.assertWarns(UserWarning):
                resolver.resolve(SITE)
                resolver.wait_idle()
        self.assertEqual(self.cached(resolver), ((REAL,), "verified"))

    def test_two_resolvers_can_share_one_file(self):
        resolvers = [self.start(events_path=self.path) for _ in range(2)]

        def write(resolver):
            for _ in range(1000):
                resolver._log(SITE, "test", "", "none")
        threads = [threading.Thread(target=write, args=(r,)) for r in resolvers for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len([json.loads(line) for line in lines]), 4000)


class LabOnly(unittest.TestCase):
    def test_refuses_anything_that_is_not_this_computer(self):
        here, away = ("127.0.0.1", 5353), ("192.0.2.1", 53)
        hook = lambda name, port, txid: None
        for args, options in (
            ((away,), {}),
            ((here,), {"host": "0.0.0.0"}),
            ((here,), {"host": "0.0.0.0", "lab": True}),
            ((here,), {"on_query_sent": hook}),
            ((here,), {"forger_address": here}),
            ((here,), {"forger_address": away, "lab": True}),
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                Resolver(*args, **options)


if __name__ == "__main__":
    unittest.main()
