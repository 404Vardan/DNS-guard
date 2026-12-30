"""Scores how suspicious a DNS reply looks.

No sockets and no clock here: the live resolver and the simulation both use
this same file. The point values are our design choices. Only the threshold
is tuned.
"""
from collections import deque
from dataclasses import dataclass, field

SIGNALS = ("wrong_guesses", "new_network", "too_fast", "ttl_jump")
KNOWN_AFTER = 3         # lookups before we trust a site's history
LOW_CONFIDENCE = 0.25   # a score from here up earns a background audit
TIME_SAMPLES = 5        # reply times needed before we judge speed
EARLY = 0.8             # "too early" = under 0.8 x the fastest recent reply
HOLD = 1.3              # hold until 1.3 x the usual reply time

REASONS = {
    "wrong_guesses": "wrong guesses arrived for this query",
    "new_network": "network never seen for this site",
    "too_fast": "reply came much faster than this server usually answers",
    "ttl_jump": "TTL far above anything seen for this site",
}


@dataclass
class Decision:
    score: float
    points: dict
    reasons: list
    level: str  # normal, low_confidence, too_early or high


@dataclass
class SiteMemory:
    lookups: int = 0
    novel: int = 0  # lookups that brought a network we had not seen
    networks: set = field(default_factory=set)
    highest_ttl: int = 0


@dataclass
class ServerMemory:
    times: deque = field(default_factory=lambda: deque(maxlen=20))
    smoothed: float = 0.0


def network_of(ip):
    """The /16 network of an IPv4 address, for example "10.7"."""
    return ".".join(ip.split(".")[:2])


class Detector:
    def __init__(self, threshold=0.6, signals=SIGNALS, hold=True):
        self.threshold = threshold
        self.signals = signals
        self.hold = hold
        self.sites = {}
        self.servers = {}

    def score(self, site, server, networks, ttl, reply_ms, wrong):
        """Judge one reply. This never changes what we remember."""
        memory = self.sites.get(site, SiteMemory())
        early = self._too_early(server, reply_ms)
        points = {
            "wrong_guesses": min(0.25 * wrong, 1.5),
            "new_network": self._new_network(memory, networks),
            "too_fast": 0.5 if early else 0,
            "ttl_jump": 0.5 if memory.lookups and ttl > 2 * memory.highest_ttl else 0,
        }
        points = {name: points[name] if name in self.signals else 0 for name in SIGNALS}
        total = sum(points.values())
        reasons = [f"{REASONS[name]} ({value:.2f})" for name, value in points.items() if value]
        if not reasons and memory.lookups < KNOWN_AFTER:
            reasons = ["too little history for this site"]
        vanished = memory.lookups > 0 and not networks
        if vanished:
            reasons.append("a known site suddenly does not exist")
        unsure = vanished or memory.lookups < KNOWN_AFTER
        level = self._level(total, early and self.hold, unsure)
        return Decision(total, points, reasons or ["nothing unusual"], level)

    def _too_early(self, server, reply_ms):
        times = self.servers.get(server, ServerMemory()).times
        return len(times) >= TIME_SAMPLES and reply_ms < EARLY * min(times)

    def _new_network(self, memory, networks):
        if memory.lookups < KNOWN_AFTER or set(networks) <= memory.networks:
            return 0
        # A site that keeps changing networks gets few points for one more.
        return 1 - memory.novel / memory.lookups

    def _level(self, total, early, unsure):
        if total >= self.threshold - 1e-9:  # allow for rounding of 0.1 steps
            return "high"
        if early:
            return "too_early"
        if unsure or total >= LOW_CONFIDENCE:
            return "low_confidence"
        return "normal"

    def hold_until_ms(self, server):
        return HOLD * self.servers.get(server, ServerMemory()).smoothed

    def learn_answer(self, site, networks, ttl):
        """Remember a trusted answer. "No such name" has nothing to teach."""
        if not networks:
            return
        memory = self.sites.setdefault(site, SiteMemory())
        memory.lookups += 1
        if not set(networks) <= memory.networks:
            memory.novel += 1
        memory.networks.update(networks)
        memory.highest_ttl = max(memory.highest_ttl, ttl)

    def learn_time(self, server, reply_ms):
        memory = self.servers.setdefault(server, ServerMemory())
        if memory.times:
            memory.smoothed += (reply_ms - memory.smoothed) / 8  # as TCP does
        else:
            memory.smoothed = reply_ms
        memory.times.append(reply_ms)
