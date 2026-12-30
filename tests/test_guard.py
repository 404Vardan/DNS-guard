import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboard
import guard
import live_check
from dnsguard import wire
from dnsguard.authserver import AuthServer
from dnsguard.resolver import Query, Resolver, check_reply
from dnsguard.scenarios import Lab, neighbour_of
from guard import DnsServer, Guard, GuardError, clean_name

IPS = ["198.35.26.96", "198.35.26.97"]


def local_server(**options):
    """A toy server stands in for the internet, so these tests work offline."""
    server = AuthServer({"a.example": (IPS, 300), "example.com": (["192.0.2.1"], 300),
                         "big.example": ([f"198.51.100.{i}" for i in range(60)], 300)},
                        delay_ms=5, tcp_delay_ms=5, **options)
    server.start()
    return server


class Names(unittest.TestCase):
    def test_names_and_pasted_links(self):
        for text in ("wikipedia.org", " Wikipedia.ORG. ", "https://wikipedia.org/wiki/DNS?a=b",
                     "http://user@wikipedia.org:8080/"):
            self.assertEqual(clean_name(text), "wikipedia.org", text)
        self.assertEqual(clean_name("b\u00fccher.de"), "xn--bcher-kva.de")

    def test_things_that_are_not_websites(self):
        for text in ("", "localhost", "127.0.0.1", "8.8.8.8", "a b.com", "-x.com", "x..com",
                     "http://[::1]/", "http://[bad", "x" * 300 + ".com", None, 5):
            with self.assertRaises(GuardError, msg=text):
                clean_name(text)


class PublicMode(unittest.TestCase):
    def test_it_can_never_be_joined_with_the_forger(self):
        for options in ({"lab": True}, {"on_query_sent": print}, {"forger_address": ("127.0.0.1", 9)}):
            with self.assertRaises(ValueError):
                Resolver(("1.1.1.1", 53), public=True, **options)
        with self.assertRaises(ValueError):
            Resolver(("1.1.1.1", 80), public=True)
        with self.assertRaises(ValueError):
            Resolver(("1.1.1.1", 53))

    def test_cut_short_or_empty_replies_mean_ask_tcp_only_in_public(self):
        query, server = Query("a.example", 7, frozenset([("127.0.0.1", 53)])), ("127.0.0.1", 53)
        empty = wire.build_reply(7, "a.example", [])
        cut = bytearray(wire.build_reply(7, "a.example", [wire.Record("a.example", wire.A, IPS[0], 9)]))
        cut[2] |= 2
        for data in (empty, bytes(cut)):
            self.assertEqual(check_reply(query, data, server, public=True)[0], "ask_tcp")
        self.assertEqual(check_reply(query, empty, server)[0], "reject")
        self.assertEqual(check_reply(query, wire.build_reply(8, "a.example", []), server, public=True)[0],
                         "wrong_guess")

    def test_the_real_mode_has_no_attack_code(self):
        for name in ("guard.py", "real_check.py", "live_check.py"):
            text = (dashboard.HERE / name).read_text(encoding="utf-8")
            self.assertNotRegex(text, r"import.*(lab_forger|scenarios|LabForger)", name)


class Asking(unittest.TestCase):
    def setUp(self):
        self.server = local_server()
        self.addCleanup(self.server.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.memory = Path(folder.name) / "memory.json"
        self.guard = Guard([self.server.address], self.memory, window_ms=100)

    def test_first_lookup_cache_and_fresh(self):
        first = self.guard.ask("a.example")
        self.assertEqual((list(first["ips"]), first["source"], first["level"]), (IPS, "udp", "low_confidence"))
        self.assertEqual([p["label"] for p in first["packets"]], ["", "ANSWER", "", "TCP"])
        self.assertEqual(first["cache"]["state"], "verified")
        self.assertEqual(self.guard.ask("a.example")["source"], "cache")
        self.assertEqual(self.guard.ask("a.example", fresh=True)["history"], 1)
        json.dumps(first)

    def test_a_missing_site(self):
        found = self.guard.ask("gone.example")
        self.assertFalse(found["exists"] or found["ips"])
        self.assertNotIn("gone.example", self.guard.answers)

    def test_memory_survives_a_restart_and_damage(self):
        self.guard.ask("a.example")
        self.assertEqual(Guard([], self.memory).detector.sites["a.example"].networks, {"198.35"})
        for text in ("{broken", "[]", '{"a": 5}', '{"a": [1]}'):
            self.memory.write_text(text, encoding="utf-8")
            self.assertEqual(Guard([], self.memory).detector.sites, {}, text)

    def test_no_server_and_the_next_server(self):
        dead = local_server()
        dead.stop()
        with self.assertRaises(GuardError):
            Guard([dead.address]).ask("a.example")
        second = Guard([dead.address, self.server.address], window_ms=100)
        self.assertEqual(second.ask("a.example")["source"], "udp")


class Serving(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = local_server()
        cls.guard = Guard([cls.upstream.address], window_ms=100)
        cls.server = DnsServer(cls.guard, 0)
        cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.guard.close()
        cls.upstream.stop()

    def ask(self, data):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(data, self.server.address)
            return sock.recv(4096)

    def test_an_address_over_udp_and_tcp(self):
        reply = wire.parse(self.ask(wire.build_query(9, "A.Example")))
        ips, ttl = wire.answer_for(reply, "a.example")
        self.assertEqual((reply.txid, reply.qname, list(ips)), (9, "A.Example", IPS))
        self.assertLessEqual(ttl, 300)
        with socket.create_connection(self.server.address, 5) as sock:
            wire.send_tcp(sock, wire.build_query(10, "a.example"))
            self.assertEqual(wire.parse(wire.recv_tcp(sock, 5)).txid, 10)

    def test_an_unproven_answer_is_lent_only_briefly(self):
        cache = self.server.resolver.cache
        cache.write("lent.example", IPS, 300, "unverified", cache.new_version("lent.example"))
        self.assertLessEqual(self.server._ttl("lent.example"), guard.UNPROVEN_TTL)

    def test_missing_names_long_answers_and_other_types(self):
        self.assertEqual(wire.parse(self.ask(wire.build_query(1, "gone.example"))).rcode, wire.NXDOMAIN)
        self.assertTrue(wire.parse(self.ask(wire.build_query(2, "big.example"))).truncated)
        other = wire.build_query(3, "a.example")[:-4] + bytes([0, 28, 0, 1])  # AAAA
        self.assertEqual(wire.parse(self.ask(other)).txid, 3)

    def test_junk_gets_no_reply(self):
        for junk in (b"", b"x", b"\xff" * 5, wire.build_reply(1, "a.example", [])):
            self.assertIsNone(self.server.answer(junk), junk)

    def test_only_this_computer(self):
        self.assertEqual(self.server.address[0], "127.0.0.1")


class CopiedSite(unittest.TestCase):
    """A real answer is copied into the lab and attacked there."""

    @classmethod
    def setUpClass(cls):
        cls.lab = Lab(window_ms=300)
        cls.results = {name: cls.lab.run_site(name, "warm-site.example", IPS)
                       for name in dashboard.SITE_EVENTS}

    @classmethod
    def tearDownClass(cls):
        cls.lab.close()

    def test_who_gets_which_answer(self):
        wanted = {"normal": ("REAL", "REAL"), "flood": ("FORGED", "REAL"),
                  "single": ("FORGED", "REAL"), "neighbour": ("FORGED", "REAL"),
                  "silent_new_site": ("FORGED", "FORGED"), "silent_neighbour": ("FORGED", "FORGED")}
        for name, result in self.results.items():
            sides = result["sides"]
            self.assertEqual((sides["off"]["label"], sides["guard"]["label"]), wanted[name], name)

    def test_what_stays_in_the_cache(self):
        for name, result in self.results.items():
            rows = [r["label"] for r in result["sides"]["guard"]["cache"]
                    if r["site"] == "warm-site.example"]
            self.assertEqual(rows, ["FORGED" if name == "silent_neighbour" else "REAL"], name)

    def test_the_neighbour_is_never_a_real_address(self):
        self.assertEqual(neighbour_of(IPS), "198.35.66.1")
        self.assertEqual(neighbour_of(["198.35.66.1"]), "198.35.66.2")

    def test_the_built_in_events_still_work(self):
        self.assertEqual(self.lab.run_event("normal")["sides"]["guard"]["label"], "REAL")


class Page(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.upstream = local_server()
        with mock.patch.object(dashboard, "MEMORY", None):
            cls.server = dashboard.make_server(0, Path(cls.folder.name) / "events.jsonl", 300)
        cls.server.dashboard.guard.servers = [cls.upstream.address]
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.upstream.stop()
        cls.folder.cleanup()

    def post(self, path, body, headers=None):
        request = Request(self.url + path, body, headers or {}, method="POST")
        try:
            with urlopen(request, timeout=20) as reply:
                return reply.status, json.loads(reply.read())
        except HTTPError as problem:
            with problem:
                return problem.code, json.loads(problem.read())

    def test_ask_then_attack(self):
        early = b'{"site": "never-asked.example", "event": "single"}'
        self.assertEqual(self.post("/api/attack", early)[0], 400)
        status, found = self.post("/api/ask", b'{"site": "https://a.example/x"}')
        self.assertEqual((status, found["ips"]), (200, IPS))
        status, found = self.post("/api/attack", b'{"site": "a.example", "event": "single"}')
        self.assertEqual((status, found["real_ips"], found["forged_ip"]), (200, IPS, "10.66.0.9"))
        self.assertEqual(found["sides"]["guard"]["label"], "REAL")

    def test_bad_requests(self):
        for body in (b"", b"[]", b"{}", b"not json", b'{"site": "localhost"}', b"\xff\xfe"):
            self.assertEqual(self.post("/api/ask", body)[0], 400, body)
        good = b'{"site": "a.example"}'
        self.assertEqual(self.post("/api/ask", good, {"Origin": "http://evil.test"})[0], 403)

    def test_the_page(self):
        with urlopen(self.url + "/real", timeout=20) as reply:
            page = reply.read().decode("utf-8")
        self.assertNotRegex(page, r'(src|href)="https?:')
        for event in dashboard.SITE_EVENTS:
            self.assertEqual(page.count(f'value="{event}"'), 1, event)


class LiveCheck(unittest.TestCase):
    def test_rounds_and_summary(self):
        server = local_server()
        self.addCleanup(server.stop)
        ours = Resolver(server.address, "guard", public=True, window_ms=50)
        plain = Resolver(server.address, "off", public=True)
        with mock.patch("builtins.print"):
            rows = live_check.collect(ours, plain, ["a.example"], 5, 0, 0)
        self.assertEqual([row["history"] for row in rows], [0, 1, 2, 3, 4])
        found = live_check.summarise(rows)
        self.assertEqual((found["lookups"], found["failed"], found["judged"]), (5, 0, 2))
        self.assertEqual(found["normal"] + found["audited"] + found["held"] + found["rechecked"], 2)

    def test_too_little_data(self):
        self.assertEqual(live_check.summarise([])["guard median_ms"], "")


if __name__ == "__main__":
    unittest.main()
