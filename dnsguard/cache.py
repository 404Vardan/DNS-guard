"""The cache. One lock, and one function that is allowed to put entries in."""
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    ips: tuple      # empty means "no such name"
    expires: float
    state: str      # verified (TCP), clean (one quiet second) or unverified
    version: int


class Cache:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.RLock()
        self._entries = {}
        self._newest = {}   # site -> last version number given out
        self._written = {}  # site -> newest version that wrote or removed

    def new_version(self, site):
        """Each lookup takes a number, so slow old work can be recognised."""
        with self._lock:
            self._newest[site] = self._newest.get(site, 0) + 1
            return self._newest[site]

    def write(self, site, ips, ttl, state, version):
        """The only way in. Returns False if the write is refused."""
        with self._lock:
            if version < self._written.get(site, 0):
                return False  # a newer lookup has already decided
            old = self._entries.get(site)
            if old and old.version == version and old.state == "verified" != state:
                return False  # never replace a TCP answer with a weaker one
            self._written[site] = version
            self._entries[site] = Entry(tuple(ips), self._clock() + ttl, state, version)
            return True

    def mark_clean(self, site, version):
        with self._lock:
            entry = self.get(site)
            if not entry or entry.version != version:
                return False
            return self.write(site, entry.ips, entry.expires - self._clock(), "clean", version)

    def remove(self, site, version):
        with self._lock:
            if version < self._written.get(site, 0):
                return False
            self._written[site] = version
            return self._entries.pop(site, None) is not None

    def get(self, site):
        with self._lock:
            entry = self._entries.get(site)
            if entry and self._clock() >= entry.expires:
                del self._entries[site]
                return None
            return entry

    def view(self):
        """A copy for people to look at."""
        with self._lock:
            live = {site: self.get(site) for site in list(self._entries)}
            return {site: {"ips": entry.ips, "state": entry.state,
                           "ttl_left": round(entry.expires - self._clock())}
                    for site, entry in live.items() if entry}
