"""Forged replies for our own lab resolver, and nothing else.

It cannot attack a real resolver. It only works when our resolver tells it
the port and ID (the hook stands in for an attacker who has learned them),
and it only ever sends to 127.0.0.1.
"""
import random
import socket
import threading
import time

from dnsguard import wire

LOCAL = "127.0.0.1"
ATTACKS = ("flood", "low_rate", "single", "silent", "neighbour", "silent_neighbour")
LONG_TTL = 86400
# Wrong guesses before and after the correct one.
GUESSES = {"flood": (100, 100), "low_rate": (3, 0)}


class LabForger:
    def __init__(self, attack=None, forged_ip=None, lab=False, delay_ms=5, real_ttl=300):
        if not lab:
            raise ValueError("the forger only runs with lab=True")
        self.arm(attack, forged_ip, delay_ms, real_ttl)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((LOCAL, 0))
        self.address = self.sock.getsockname()

    def arm(self, attack, forged_ip=None, delay_ms=5, real_ttl=300):
        """Choose the next attack. None means: do nothing."""
        if attack is not None and attack not in ATTACKS:
            raise ValueError(f"unknown attack {attack!r}")
        self.attack, self.forged_ip, self.delay_ms = attack, forged_ip, delay_ms
        self.before, self.after = GUESSES.get(attack, (0, 0))
        # The guessing attacks want to stay cached; the quiet ones copy the TTL.
        self.ttl = LONG_TTL if attack in GUESSES else real_ttl

    def on_query_sent(self, name, port, txid):
        if self.attack is None:
            return
        threading.Thread(target=self._send_forged, args=(name, port, txid), daemon=True).start()

    def _send_forged(self, name, port, txid):
        time.sleep(self.delay_ms / 1000)
        others = [other for other in random.sample(range(65536), self.before + self.after + 1)
                  if other != txid]
        ids = others[:self.before] + [txid] + others[self.before:self.before + self.after]
        for guess in ids:
            record = wire.Record(name, wire.A, self.forged_ip, self.ttl)
            try:
                self.sock.sendto(wire.build_reply(guess, name, [record]), (LOCAL, port))
            except OSError:
                return  # the lab was closed

    def close(self):
        self.sock.close()
