import socket
import time
import unittest

from dnsguard import wire
from dnsguard.authserver import AuthServer


def ask_udp(address, name="Shop.test", seconds=1.0):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(seconds)
        sock.sendto(wire.build_query(5, name), address)
        return wire.parse(sock.recv(4096))


def ask_tcp(address, name="Shop.test"):
    with socket.create_connection(address, 1.0) as sock:
        wire.send_tcp(sock, wire.build_query(5, name))
        return wire.parse(wire.recv_tcp(sock, 1.0))


class AuthServerTest(unittest.TestCase):
    def start(self, **options):
        zone = {"shop.test": (["10.1.0.5"], 300)}
        server = AuthServer(zone, **{"delay_ms": 0, "tcp_delay_ms": 0, **options})
        server.start()
        self.addCleanup(server.stop)
        return server

    def test_udp_and_tcp_answer_with_same_letter_case(self):
        server = self.start()
        for ask in (ask_udp, ask_tcp):
            message = ask(server.address)
            self.assertEqual((message.txid, message.qname), (5, "Shop.test"))
            self.assertEqual(wire.answer_for(message, "shop.test"), (("10.1.0.5",), 300))

    def test_unknown_name(self):
        self.assertEqual(ask_udp(self.start().address, "no.test").rcode, wire.NXDOMAIN)

    def test_cname_and_changed_record(self):
        server = self.start()
        server.set_alias("www.test", "shop.test", 60)
        server.set_record("shop.test", ["10.2.0.5"], 200)
        message = ask_udp(server.address, "www.test")
        self.assertEqual(wire.answer_for(message, "www.test"), (("10.2.0.5",), 60))

    def test_delays(self):
        server = self.start(delay_ms=60, tcp_delay_ms=90)
        for ask, least in ((ask_udp, 0.055), (ask_tcp, 0.085)):
            started = time.perf_counter()
            ask(server.address)
            self.assertGreaterEqual(time.perf_counter() - started, least)

    def test_tcp_can_be_off(self):
        with self.assertRaises(OSError):
            ask_tcp(self.start(tcp=False).address)

    def test_udp_can_be_silenced(self):
        server = self.start()
        server.set_mute_udp(True)
        with self.assertRaises(TimeoutError):
            ask_udp(server.address, seconds=0.2)
        self.assertEqual(ask_tcp(server.address).rcode, 0)

    def test_survives_junk(self):
        server = self.start()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"junk", server.address)
        self.assertEqual(ask_udp(server.address).rcode, 0)


if __name__ == "__main__":
    unittest.main()
