"""A toy DNS server for the lab. It holds the REAL answers, on 127.0.0.1."""
import random
import socket
import threading
import time

from dnsguard import wire

LOCAL = "127.0.0.1"


class AuthServer:
    """zone is {name: (addresses, ttl)}. UDP and TCP share one port number.

    For tests: `tcp` may be False (refused), "silent" or "half", and `script`
    may replace the UDP answer. script(query) returns a list of
    (delay_ms, bytes, use_other_port).
    """

    def __init__(self, zone, delay_ms=20, tcp_delay_ms=40, tcp=True, script=None):
        self.delay_ms, self.tcp_delay_ms = delay_ms, tcp_delay_ms
        self.tcp, self.script = tcp, script
        self.muted = self.running = False
        self.records = {}
        for name, (ips, ttl) in zone.items():
            self.set_record(name, ips, ttl)

    def set_record(self, name, ips, ttl):
        self.records[name.lower()] = [wire.Record(name, wire.A, ip, ttl) for ip in ips]

    def set_alias(self, name, target, ttl):
        self.records[name.lower()] = [wire.Record(name, wire.CNAME, target, ttl)]

    def set_mute_udp(self, muted):
        self.muted = muted

    # ---------- start and stop ----------

    def start(self):
        self._open_sockets()
        self.other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.other.bind((LOCAL, 0))
        self.running = True
        self._in_background(self._serve_udp)
        if self.tcp_listener:
            self._in_background(self._serve_tcp)

    def _open_sockets(self):
        """UDP and TCP need the same number.

        We pick it at random. Windows hands ports out in order and reserves
        whole blocks, so taking "the next one" can fail many times in a row.
        """
        for _ in range(200):
            self.address = (LOCAL, random.randrange(10000, 65000))
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.tcp_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                self.udp.bind(self.address)
                if self.tcp:
                    self.tcp_listener.bind(self.address)
                    self.tcp_listener.listen(64)
                else:
                    self.tcp_listener.close()
                    self.tcp_listener = None
                return
            except OSError:  # taken or reserved, try another number
                self.udp.close()
                self.tcp_listener.close()
        raise OSError("no free port pair")

    def stop(self):
        self.running = False
        for sock in (self.udp, self.other, self.tcp_listener):
            if sock:
                sock.close()

    def _in_background(self, work, *args):
        threading.Thread(target=work, args=args, daemon=True).start()

    # ---------- answering ----------

    def _answer(self, query):
        records, name, seen = [], query.qname.lower(), set()
        while name in self.records and name not in seen:
            seen.add(name)
            found = self.records[name]
            records += found
            name = found[0].value.lower() if found[0].rtype == wire.CNAME else ""
        rcode = 0 if records else wire.NXDOMAIN
        return wire.build_reply(query.txid, query.qname, records, rcode)

    def _serve_udp(self):
        self.udp.settimeout(0.2)  # so that stop() is noticed on every system
        while self.running:
            try:
                data, client = self.udp.recvfrom(4096)
                query = wire.parse(data)
            except (OSError, wire.WireError):
                continue  # timeout, junk, or a client that has gone away
            if self.script:
                replies = self.script(query)
            elif self.muted:
                replies = []
            else:
                replies = [(self.delay_ms, self._answer(query), False)]
            if replies:
                self._in_background(self._send_later, replies, client)

    def _send_later(self, replies, client):
        started = time.perf_counter()
        for delay_ms, data, use_other_port in replies:
            time.sleep(max(0, delay_ms / 1000 - (time.perf_counter() - started)))
            try:
                (self.other if use_other_port else self.udp).sendto(data, client)
            except OSError:
                pass  # the server was stopped while we waited

    def _serve_tcp(self):
        self.tcp_listener.settimeout(0.2)
        while self.running:
            try:
                connection, _ = self.tcp_listener.accept()
            except OSError:
                continue
            self._in_background(self._answer_tcp, connection)

    def _answer_tcp(self, connection):
        with connection:
            try:
                query = wire.parse(wire.recv_tcp(connection, 2.0))
                time.sleep(self.tcp_delay_ms / 1000)
                reply = self._answer(query)
                if self.tcp == "silent":
                    time.sleep(3)
                elif self.tcp == "half":
                    connection.sendall(len(reply).to_bytes(2, "big") + reply[:10])
                else:
                    wire.send_tcp(connection, reply)
            except (OSError, wire.WireError):
                pass
