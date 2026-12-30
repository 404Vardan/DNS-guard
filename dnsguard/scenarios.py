"""The demo events. Each one runs on an unprotected resolver and on DNSGuard.

Both sides get their own toy server, forger and cache, and real packets on
127.0.0.1. Only this file knows which addresses are forged; the resolver and
the detector are never told.
"""
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import groupby

from dnsguard.authserver import AuthServer
from dnsguard.detector import Detector
from dnsguard.lab_forger import LabForger
from dnsguard.resolver import Resolver

SERVER_DELAY_MS = 100  # slow enough that a busy laptop cannot change who wins
SHOP, VIDEO, BLOG = "shop.test", "video.test", "blog.test"
REAL_SHOP = "10.1.0.5"
ELSEWHERE, SAME_NETWORK = "10.66.0.9", "10.1.0.66"
FORGED = {ELSEWHERE, SAME_NETWORK}


@dataclass(frozen=True)
class Event:
    title: str
    about: str
    site: str = SHOP
    attack: str = None
    forged_ip: str = ELSEWHERE


EVENTS = {
    "normal": Event("Normal lookup", "Nothing unusual happens."),
    "cdn_change": Event("CDN change", "A site that often changes network does it again.", VIDEO),
    "site_moved": Event("Site moved", "A steady site really moves to a new network.", BLOG),
    "flood": Event("Flood", "200 wrong guesses with a correct one among them.", attack="flood"),
    "low_rate": Event("Low-rate", "Only 3 wrong guesses, then a correct one.", attack="low_rate"),
    "single": Event("Single", "One perfect forged reply. The real one still arrives.",
                    attack="single"),
    "silent": Event("Silent", "One perfect forged reply. The real one is blocked.",
                    attack="silent"),
    "neighbour": Event("Neighbour", "Forged address in a network the site already uses.",
                       attack="neighbour", forged_ip=SAME_NETWORK),
    "silent_new_site": Event("Silent, new site", "A silent attack on a site never seen before.",
                             "new-site.test", "silent"),
    "silent_neighbour": Event("Try to beat it: silent neighbour",
                              "The real reply is blocked and the forged address is in the "
                              "site's own network, so nothing looks wrong.",
                              attack="silent_neighbour", forged_ip=SAME_NETWORK),
}


def label(ips):
    if not ips:
        return "NO ANSWER"
    return "FORGED" if FORGED & set(ips) else "REAL"


class Side:
    """One resolver with its own server and forger."""

    def __init__(self, mode, window_ms, events_path):
        self.moves, self.started, self.packets = 0, 0.0, []
        warm_up = {f"warm{i}.test": (["10.9.0.1"], 300) for i in range(10)}
        self.server = AuthServer({SHOP: ([REAL_SHOP], 300), VIDEO: (["10.20.0.1"], 300),
                                  BLOG: (["10.40.0.1"], 300), "new-site.test": (["10.5.0.5"], 300),
                                  **warm_up}, delay_ms=SERVER_DELAY_MS)
        self.server.start()
        self.forger = LabForger(lab=True)
        self.detector = Detector()
        self.resolver = Resolver(self.server.address, mode, self.detector, lab=True,
                                 on_query_sent=self.forger.on_query_sent,
                                 forger_address=self.forger.address,
                                 on_packet=self._note_packet,
                                 window_ms=window_ms, events_path=events_path)
        self._give_history()
        for name in warm_up:  # real lookups, to learn how fast the server is
            self.resolver.resolve(name)
        self.resolver.wait_idle()

    def _give_history(self):
        """Pretend 20 earlier lookups per site, so the demo need not wait for them."""
        for i in range(20):
            self.detector.learn_answer(SHOP, ("10.1",), 300)
            self.detector.learn_answer(BLOG, ("10.40",), 300)
            self.detector.learn_answer(VIDEO, (f"10.{20 + i % 12}",), 300)

    def run(self, event):
        self._prepare(event)
        already = len(self.resolver.events)
        self.packets, self.started = [], time.perf_counter()
        result = self.resolver.resolve(event.site)
        self.resolver.wait_idle()
        decision = result.decision
        return {
            "ips": result.ips, "label": label(result.ips), "source": result.source,
            "elapsed_ms": round(result.elapsed_ms, 1),
            "score": decision.score if decision else None,
            "points": decision.points if decision else {},
            "level": decision.level if decision else None,
            "reasons": decision.reasons if decision else ["no checks beyond matching the query"],
            "threshold": self.detector.threshold,
            "log": self.resolver.events[already:],
            "packets": self._packet_rows(),
            "cache": self._cache_rows(),
        }

    def _prepare(self, event):
        cache = self.resolver.cache  # let the old entry expire, so we ask again
        cache.remove(event.site, cache.new_version(event.site))
        if event.site == VIDEO or event.site == BLOG:
            self.moves += 1
            first = 100 if event.site == VIDEO else 150
            self.server.set_record(event.site, [f"10.{first + self.moves % 50}.0.1"], 300)
        if event.site == "new-site.test":
            self.detector.sites.pop(event.site, None)
        silent = bool(event.attack) and event.attack.startswith("silent")
        self.server.set_mute_udp(silent)
        # A silent attacker has no race to win, so it copies the usual timing.
        self.forger.arm(event.attack, event.forged_ip, SERVER_DELAY_MS if silent else 5)

    def _note_packet(self, what, verdict, answer):
        ms = (time.perf_counter() - self.started) * 1000
        self.packets.append((ms, what, verdict, answer.ips if answer else ()))

    def _packet_rows(self):
        """In order of arrival. A run of wrong guesses becomes one row."""
        rows = []
        for (what, verdict, ips), group in groupby(self.packets, key=lambda packet: packet[1:]):
            times = [packet[0] for packet in group]
            rows.append({"ms": round(times[0], 1), "what": what, "verdict": verdict, "ips": ips,
                         "label": label(ips) if verdict == "ok" else "", "count": len(times)})
        return rows

    def _cache_rows(self):
        return [{"site": site, "label": label(entry["ips"]), **entry}
                for site, entry in self.resolver.cache_view().items()
                if not site.startswith("warm")]

    def close(self):
        self.resolver.close()
        self.forger.close()
        self.server.stop()


class Lab:
    def __init__(self, window_ms=1000, events_path=None):
        with ThreadPoolExecutor(2) as pool:
            sides = pool.map(lambda mode: Side(mode, window_ms, events_path), ("off", "guard"))
            self.sides = dict(zip(("off", "guard"), sides))

    def run_event(self, name):
        """Run one event on both sides at the same time."""
        event = EVENTS[name]
        with ThreadPoolExecutor(2) as pool:
            results = pool.map(lambda side: side.run(event), self.sides.values())
            return {"event": name, "title": event.title, "about": event.about,
                    "site": event.site, "sides": dict(zip(self.sides, results))}

    def close(self):
        for side in self.sides.values():
            side.close()
