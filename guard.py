"""DNSGuard for real websites. It asks a real DNS server and judges every reply.

    python guard.py wikipedia.org          look up one or more sites
    python guard.py --random 10            ten random well-known sites
    python guard.py --serve                a DNS server for this computer, on port 53
    python guard.py --server 8.8.8.8 ...   choose the DNS server to ask

It only makes ordinary lookups. There is no attack code here, and the resolver
refuses the forger hooks in this mode. The DNS server answers only this computer.
"""
import argparse
import ipaddress
import json
import random
import re
import secrets
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from dnsguard import wire
from dnsguard.detector import Detector, SiteMemory
from dnsguard.resolver import LOCAL, Resolver
from real_check import SITES

SERVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")  # Cloudflare, Google, Quad9
MEMORY = Path(__file__).parent / "results" / "guard_memory.json"
PORT = 53  # Windows' own nslookup cannot use another port, whatever its help says
WAIT_SECONDS = 3
UNPROVEN_TTL = 5  # other programs keep an answer we may still have to repair only this long
NAME = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])")


class GuardError(ValueError):
    """The message can be shown to the user."""


def clean_name(text):
    """The site name from "wikipedia.org" or from a whole pasted link."""
    text = str(text).strip()
    try:
        host = urlsplit(text if "://" in text else "//" + text).hostname or ""
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except ValueError:  # also covers UnicodeError
        host = ""
    if not NAME.fullmatch(host):
        raise GuardError("Type a website name, such as wikipedia.org.")
    return host


def ask_raw(data, server):
    """Send one query over TCP under a new ID. Returns the reply with the old ID, or None."""
    txid = secrets.token_bytes(2)
    try:
        with socket.create_connection(server, WAIT_SECONDS) as sock:
            wire.send_tcp(sock, txid + data[2:])
            reply = wire.recv_tcp(sock, WAIT_SECONDS)
    except (OSError, wire.WireError):
        return None
    return data[:2] + reply[2:] if len(reply) >= 12 and reply[:2] == txid else None


def answers_us(server):
    """Some networks block outside DNS servers, so try UDP and TCP once."""
    query = wire.build_query(secrets.randbelow(65536), "example.com")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.5)
            sock.connect(server)
            sock.send(query)
            sock.recv(4096)
    except OSError:
        return False
    return ask_raw(query, server) is not None


def load_memory(path):
    """What we learned about each site earlier. A damaged file means a fresh start."""
    detector = Detector()
    try:
        saved = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
        detector.sites = {site: SiteMemory(int(lookups), int(novel), set(networks), int(ttl))
                          for site, (lookups, novel, networks, ttl) in saved.items()}
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return detector


class Guard:
    """The live resolver, its memory and its choice of DNS server."""

    def __init__(self, servers=SERVERS, memory=None, window_ms=1000):
        self.servers = [server if isinstance(server, tuple) else (server, 53) for server in servers]
        self.memory, self.window_ms = memory, window_ms
        self.detector = load_memory(memory)
        self.resolver, self.answers = None, {}
        self.packets, self.started = [], 0.0
        self.one_at_a_time, self.connecting = threading.Lock(), threading.Lock()

    def connect(self):
        with self.connecting:
            if self.resolver is None:
                server = next((s for s in self.servers if answers_us(s)), None)
                if server is None:
                    raise GuardError("No DNS server answered. Check the internet. Some networks "
                                     "block outside DNS servers.")
                self.resolver = Resolver(server, "guard", self.detector, public=True,
                                         on_packet=self._note_packet, window_ms=self.window_ms,
                                         tcp_wait_ms=WAIT_SECONDS * 1000)
            return self.resolver

    def ask(self, site, fresh=False):
        """One lookup with everything DNSGuard saw, for the page and the command line."""
        with self.one_at_a_time:
            resolver = self.connect()
            if fresh:
                resolver.cache.remove(site, resolver.cache.new_version(site))
            history = self.detector.sites.get(site, SiteMemory()).lookups
            already, self.packets, self.started = len(resolver.events), [], time.perf_counter()
            result = resolver.resolve(site)
            resolver.wait_idle()  # the late listening and any audit
            decision, entry = result.decision, resolver.cache.get(site)
            found = {
                "site": site, "server": resolver.upstream[0], "ips": result.ips,
                "source": result.source, "exists": result.rcode != wire.NXDOMAIN,
                "elapsed_ms": round(result.elapsed_ms, 1), "history": history,
                "score": decision.score if decision else None,
                "points": decision.points if decision else {},
                "reasons": decision.reasons if decision else [],
                "level": decision.level if decision else None,
                "threshold": self.detector.threshold,
                "log": resolver.events[already:], "packets": self.packets,
                "cache": {"ips": entry.ips, "state": entry.state,
                          "ttl_left": round(entry.expires - time.monotonic())} if entry else None,
            }
            if entry and entry.ips:
                self.answers[site] = list(entry.ips)
            self.save()
            if result.source == "error" and not answers_us(resolver.upstream):
                self.resolver = None  # the network changed: choose a server again next time
            return found

    def _note_packet(self, what, verdict, answer):
        # A real lookup has no label REAL or FORGED: nobody can know that for sure.
        label = {"udp reply": "ANSWER", "tcp reply": "TCP"}.get(what, "") if verdict == "ok" else ""
        self.packets.append({"ms": round((time.perf_counter() - self.started) * 1000, 1),
                             "what": what, "verdict": verdict, "count": 1, "label": label,
                             "ips": answer.ips if answer else ()})

    def save(self):
        if not self.memory:
            return
        rows = {site: [m.lookups, m.novel, sorted(m.networks), m.highest_ttl]
                for site, m in self.detector.sites.copy().items()}
        try:
            self.memory.parent.mkdir(exist_ok=True)
            self.memory.write_text(json.dumps(rows), encoding="utf-8")
        except OSError:
            pass  # OneDrive may hold the file for a moment; the next save will do

    def close(self):
        if self.resolver:
            self.resolver.close()
            self.save()


class DnsServer:
    """Lets other programs on this computer use DNSGuard as their DNS server.

    Questions for an IPv4 address (A) go through the detector. Every other type
    is passed on over TCP, unscored.
    """

    def __init__(self, guard, port=PORT):
        self.guard, self.resolver = guard, guard.connect()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.udp.bind((LOCAL, port))
            self.address = self.udp.getsockname()
            self.tcp.bind(self.address)
            self.tcp.listen(32)
        except OSError:
            self.udp.close()
            self.tcp.close()
            raise
        self.running, self.pool = True, ThreadPoolExecutor(64)

    def start(self):
        for work in (self._serve_udp, self._serve_tcp):
            threading.Thread(target=work, daemon=True).start()

    def answer(self, data):
        """The reply to one query packet, or None for junk."""
        try:
            query = wire.parse(data)
        except wire.WireError:
            query = None
        if query and query.is_reply or len(data) < 12:
            return None
        if query and (query.qtype, query.qclass) == (wire.A, wire.IN):
            result = self.resolver.resolve(query.qname)
            self._trim()
            if result.ips or result.rcode == wire.NXDOMAIN:
                ttl = self._ttl(query.qname.lower())
                records = [wire.Record(query.qname, wire.A, ip, ttl) for ip in result.ips]
                return wire.build_reply(query.txid, query.qname, records, result.rcode)
        # Another type, or no usable address: pass on what the real server says.
        failed = data[:2] + b"\x81\x82" + data[4:6] + bytes(6) + data[12:]
        return ask_raw(data, self.resolver.upstream) or failed

    def _ttl(self, site):
        entry = self.resolver.cache.get(site)
        if not entry:
            return 0
        left = max(0, int(entry.expires - time.monotonic()))
        return min(left, UNPROVEN_TTL) if entry.state == "unverified" else left

    def _trim(self):
        if len(self.resolver.events) > 5000:  # it may run for days
            del self.resolver.events[:-1000]
            self.guard.packets = []

    def _serve_udp(self):
        while self.running:
            try:
                data, client = self.udp.recvfrom(4096)
            except OSError:  # closed, or a client that has gone away
                continue
            self.pool.submit(self._reply_udp, data, client)

    def _reply_udp(self, data, client):
        reply = self.answer(data)
        if reply is None:
            return
        extended = data[10:12] != b"\0\0"  # the client allows longer packets (EDNS)
        if len(reply) > (1232 if extended else 512):  # too long: "ask me over TCP"
            query = wire.parse(data)
            reply = bytearray(wire.build_reply(query.txid, query.qname, [], 0, query.qtype, query.qclass))
            reply[2] |= 0x02
        try:
            self.udp.sendto(reply, client)
        except OSError:
            pass

    def _serve_tcp(self):
        while self.running:
            try:
                connection, _ = self.tcp.accept()
            except OSError:
                continue
            self.pool.submit(self._reply_tcp, connection)

    def _reply_tcp(self, connection):
        with connection:
            try:
                reply = self.answer(wire.recv_tcp(connection, WAIT_SECONDS))
                if reply:
                    wire.send_tcp(connection, reply)
            except (OSError, wire.WireError):
                pass

    def stop(self):
        self.running = False
        self.udp.close()
        self.tcp.close()
        self.pool.shutdown()


# ---------- the command line ----------

WHAT_IT_DID = {"normal": "answered at once", "low_confidence": "answered, then checked over TCP",
               "too_early": "waited for a second reply", "high": "asked over TCP before answering"}


def show(found):
    print(f"\n{found['site']}  (asked {found['server']})")
    if not found["exists"]:
        print("  there is no such site")
    elif not found["ips"]:
        print("  no IPv4 address")
    else:
        print(f"  address  : {', '.join(found['ips'])}")
    print(f"  time     : {found['elapsed_ms']:.0f} ms, from {found['source']}")
    if found["score"] is not None:
        print(f"  score    : {found['score']:.2f} (limit {found['threshold']}) -> "
              f"{WHAT_IT_DID[found['level']]}")
        print(f"  reasons  : {'; '.join(found['reasons'])}")
    for event in found["log"]:
        if event["type"] not in ("lookup", "window"):
            print(f"  then     : {event['type']}: {event['action']} -> {event['cache_result']}")


def summary(results):
    judged = [found for found in results if found["score"] is not None]
    count = lambda level: sum(found["level"] == level for found in judged)
    print(f"\n{sum(bool(found['ips']) for found in results)} of {len(results)} sites answered. "
          + ", ".join(f"{text}: {count(level)}" for level, text in WHAT_IT_DID.items()))


def serve(guard, port):
    try:
        server = DnsServer(guard, port)
    except OSError:
        raise SystemExit(f"Port {port} is in use, or needs admin rights here. Try --port 5300") from None
    server.start()
    print(f"DNSGuard answers on {LOCAL}, port {port}, and asks {server.resolver.upstream[0]}. "
          "Press Ctrl+C to stop.\nTry this in a second terminal:\n\n"
          + (f"    nslookup wikipedia.org {LOCAL}\n" if port == 53
             else f"    dig @{LOCAL} -p {port} wikipedia.org\n"), flush=True)
    seen = 0
    try:
        while True:
            time.sleep(0.5)
            events = list(server.resolver.events)
            for event in events[min(seen, len(events)):]:
                if event["type"] == "lookup" or event["type"] in ("conflict", "repair", "recheck"):
                    score = "" if event["score"] is None else f"  score {event['score']:.2f}"
                    print(f"{event['site']:<45} {event['action']}{score}", flush=True)
            seen = len(events)
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.stop()


def main():
    parser = argparse.ArgumentParser(description="DNSGuard for real websites")
    parser.add_argument("sites", nargs="*", help="for example wikipedia.org")
    parser.add_argument("--random", type=int, default=0, metavar="N", help="N random well-known sites")
    parser.add_argument("--serve", action="store_true", help="be a DNS server for this computer")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--server", type=ipaddress.IPv4Address, help="the DNS server to ask")
    options = parser.parse_args()
    if not (options.sites or options.random > 0 or options.serve):
        parser.error("name a website, or use --random 10 or --serve")
    guard = Guard([str(options.server)] if options.server else SERVERS, MEMORY)
    try:
        if options.serve:
            return serve(guard, options.port)
        names = options.sites + random.sample(SITES, min(max(options.random, 0), len(SITES)))
        results = []
        for name in names:
            results.append(guard.ask(clean_name(name)))
            show(results[-1])
        summary(results)
    except GuardError as problem:
        raise SystemExit(str(problem)) from None
    finally:
        guard.close()


if __name__ == "__main__":
    main()
