import random
import socket
import unittest

from dnsguard import wire
from dnsguard.wire import A, CNAME, NXDOMAIN, Record, WireError


def sample_reply():
    records = [Record("www.shop.test", CNAME, "shop.test", 300),
               Record("shop.test", A, "10.1.0.5", 60),
               Record("shop.test", A, "10.2.0.5", 90)]
    return wire.build_reply(7, "www.Shop.test", records)


class RoundTrip(unittest.TestCase):
    def test_query_keeps_id_and_exact_case(self):
        message = wire.parse(wire.build_query(7, "sHoP.tEst"))
        self.assertEqual((message.txid, message.qname), (7, "sHoP.tEst"))
        self.assertEqual((message.qtype, message.qclass), (wire.A, wire.IN))
        self.assertFalse(message.is_reply)

    def test_reply_with_cname_and_two_addresses(self):
        message = wire.parse(sample_reply())
        self.assertTrue(message.is_reply)
        self.assertEqual(len(message.records), 3)
        # The answer lives only as long as its shortest-lived record.
        self.assertEqual(wire.answer_for(message, "www.shop.test"),
                         (("10.1.0.5", "10.2.0.5"), 60))

    def test_nxdomain(self):
        message = wire.parse(wire.build_reply(9, "no.test", [], NXDOMAIN))
        self.assertEqual((message.rcode, message.records), (NXDOMAIN, []))

    def test_random_case_only_changes_case(self):
        name = "a-long-example-name.test"
        mixed = {wire.random_case(name) for _ in range(20)}
        self.assertGreater(len(mixed), 1)
        self.assertEqual({m.lower() for m in mixed}, {name})

    def test_tcp_framing(self):
        left, right = socket.socketpair()
        with left, right:
            wire.send_tcp(left, b"hello")
            self.assertEqual(wire.recv_tcp(right, 1.0), b"hello")

    def test_tcp_half_message_is_an_error(self):
        left, right = socket.socketpair()
        with right:
            left.sendall(b"\x00\x09half")
            left.close()
            with self.assertRaises(WireError):
                wire.recv_tcp(right, 1.0)


class UntrustedRecords(unittest.TestCase):
    def test_other_names_in_the_answer_are_ignored(self):
        data = wire.build_reply(1, "a.test", [Record("bank.test", A, "10.66.0.1", 60),
                                              Record("a.test", A, "10.1.0.1", 60)])
        self.assertEqual(wire.answer_for(wire.parse(data), "a.test"), (("10.1.0.1",), 60))

    def test_additional_section_is_ignored(self):
        data = wire.build_reply(1, "a.test", [], additional=[Record("a.test", A, "10.66.0.1", 60)])
        self.assertEqual(wire.answer_for(wire.parse(data), "a.test"), ((), 0))

    def test_cname_loop_ends(self):
        data = wire.build_reply(1, "a.test", [Record("a.test", CNAME, "b.test", 60),
                                              Record("b.test", CNAME, "a.test", 60)])
        self.assertEqual(wire.answer_for(wire.parse(data), "a.test"), ((), 0))


class DamagedPackets(unittest.TestCase):
    def parse_or_wire_error(self, data):
        try:
            wire.parse(data)
        except WireError:
            pass

    def test_every_cut_short_reply(self):
        data = sample_reply()
        for size in range(len(data)):
            with self.assertRaises(WireError):
                wire.parse(data[:size])

    def test_random_bytes(self):
        rng = random.Random(1)
        for _ in range(5000):
            self.parse_or_wire_error(rng.randbytes(rng.randrange(80)))

    def test_flipped_bytes(self):
        rng = random.Random(2)
        for _ in range(5000):
            data = bytearray(sample_reply())
            data[rng.randrange(len(data))] = rng.randrange(256)
            self.parse_or_wire_error(bytes(data))

    def test_pointer_to_itself(self):
        header = b"\x00\x01\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
        with self.assertRaises(WireError):
            wire.parse(header + b"\xc0\x0c\x00\x01\x00\x01")

    def test_long_chain_of_pointers_is_refused(self):
        # Following 100 hops for every record would let junk packets stall us.
        start = wire.parse(wire.build_query(1, "a.test"))
        self.assertEqual(start.qname, "a.test")
        question = b"\x01a\x04test\x00\x00\x01\x00\x01"
        chain_at = 12 + len(question) + 11
        chain = b"\x00" + b"".join(
            (0xC000 | (chain_at + max(0, 2 * i - 1))).to_bytes(2, "big") for i in range(100))
        record = b"\x00" + b"\x00\x63\x00\x01" + bytes(4) + len(chain).to_bytes(2, "big") + chain
        last = (0xC000 | (chain_at + 199)).to_bytes(2, "big")
        address = last + b"\x00\x01\x00\x01" + bytes(4) + b"\x00\x04" + bytes(4)
        header = b"\x00\x01\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00"
        with self.assertRaisesRegex(WireError, "pointers"):
            wire.parse(header + question + record + address)

    def test_dot_inside_a_label_is_refused(self):
        # Otherwise the single label "a.test" would look like the name a.test.
        header = b"\x00\x01\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
        with self.assertRaises(WireError):
            wire.parse(header + b"\x06a.test\x00\x00\x01\x00\x01")

    def test_bad_names_cannot_be_built(self):
        for name in ("a..test", "x" * 64 + ".test", ".".join(["abcdefgh"] * 40), "sp ace.test"):
            with self.assertRaises(WireError):
                wire.build_query(1, name)


if __name__ == "__main__":
    unittest.main()
