"""Strange reply sequences, in the spirit of ResolverFuzz (2024)."""
import random
import unittest

from dnsguard import wire
from dnsguard.authserver import AuthServer
from dnsguard.cache import Cache
from dnsguard.resolver import Query, Resolver, check_reply

SERVER, STRANGER = ("127.0.0.1", 53), ("127.0.0.1", 54)
REAL, FORGED = "10.1.0.5", "10.66.0.9"


def make(query, ip, txid=None, name=None, **options):
    name = name or query.name
    records = [wire.Record(name, wire.A, ip, 300)]
    return wire.build_reply(query.txid if txid is None else txid, name, records, **options)


def broken_reply(query, rng):
    """One reply that must never be accepted. Returns (bytes, sender)."""
    kind = rng.randrange(9)
    good = make(query, FORGED)
    if kind == 0:
        return make(query, FORGED, txid=(query.txid + rng.randrange(1, 65536)) % 65536), SERVER
    if kind == 1:
        return good[:rng.randrange(len(good))], SERVER
    if kind == 2:
        return make(query, FORGED, name="other.test"), SERVER
    if kind == 3:
        return make(query, FORGED, qtype=16), SERVER
    if kind == 4:
        return make(query, FORGED, qclass=3), SERVER
    if kind == 5:
        return make(query, FORGED, name=query.name.swapcase()), SERVER
    if kind == 6:
        return good, STRANGER
    if kind == 7:
        return wire.build_query(query.txid, query.name), SERVER
    return rng.randbytes(rng.randrange(60)), SERVER


class Sequences(unittest.TestCase):
    def test_2000_damaged_and_reordered_sequences(self):
        rng = random.Random(7)
        cache = Cache()
        for number in range(2000):
            query = Query(wire.random_case(f"site{number}.test"), rng.randrange(65536), {SERVER})
            packets = [broken_reply(query, rng) for _ in range(rng.randrange(1, 8))]
            packets += [(make(query, REAL), SERVER)] * rng.randrange(1, 3)
            rng.shuffle(packets)
            accepted = 0
            for data, sender in packets:
                verdict, message = check_reply(query, data, sender)
                if verdict == "ok":
                    accepted += 1
                    ips, ttl = wire.answer_for(message, query.name)
                    cache.write(query.name.lower(), ips, ttl, "clean", 1)
            self.assertGreaterEqual(accepted, 1)
            self.assertEqual(cache.get(query.name.lower()).ips, (REAL,))

    def test_flipped_bytes_never_crash_or_break_the_match(self):
        rng = random.Random(8)
        query = Query("sHop.Test", 4242, {SERVER})
        good = make(query, REAL)
        question_end = 12 + len("shop.test") + 2 + 4
        for _ in range(5000):
            data = bytearray(good)
            data[rng.randrange(len(data))] ^= rng.randrange(1, 256)
            verdict, _ = check_reply(query, bytes(data), SERVER)
            if verdict == "ok":  # then the ID and the question are untouched
                self.assertEqual(data[:2], good[:2])
                self.assertEqual(data[12:question_end], good[12:question_end])

    def test_real_sockets_with_broken_replies_first(self):
        rng = random.Random(9)

        def script(message):
            query = Query(message.qname, message.txid, {SERVER})
            bad = [broken_reply(query, rng) for _ in range(5)]
            return ([(0, data, sender == STRANGER) for data, sender in bad]
                    + [(0, make(query, REAL), False)])
        server = AuthServer({}, script=script)
        server.start()
        self.addCleanup(server.stop)
        resolver = Resolver(server.address, "off")
        self.addCleanup(resolver.close)
        for number in range(100):
            self.assertEqual(resolver.resolve(f"site{number}.test").ips, (REAL,))


if __name__ == "__main__":
    unittest.main()
