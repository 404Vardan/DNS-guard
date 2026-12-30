"""A small caching resolver that matches its reaction to the risk.

Modes: "off" takes the first matching reply, "guard" is DNSGuard, and
"always_tcp" never uses UDP. Everything stays on 127.0.0.1, except with
public=True: then it asks a real DNS server, and the forger hooks are refused.
"""
import json
import secrets
import select
import socket
import threading
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from dnsguard import wire
from dnsguard.cache import Cache
from dnsguard.detector import Detector, network_of

LOCAL = "127.0.0.1"
NO_NAME_TTL = 30             # seconds to remember "no such name"
JUNK_LIMIT = 5               # this many rejected packets is a reason to audit
FILE_LOCK = threading.Lock()  # both demo resolvers write to the same event file
RECEIVE_BUFFER = 4 * 2**20   # room for a flood, or the real reply is lost


@dataclass(frozen=True)
class Query:
    """What a reply has to match."""
    name: str           # exactly as sent, with its random letter case
    txid: int
    senders: frozenset  # addresses we accept a reply from


@dataclass(frozen=True)
class Answer:
    ips: tuple
    ttl: int
    rcode: int
    reply_ms: float = 0.0

    def differs_from(self, other):
        return (self.rcode, self.ips) != (other.rcode, other.ips)


@dataclass
class Result:
    ips: tuple
    rcode: int
    source: str              # cache, udp, tcp or error
    decision: object = None  # the detector's Decision, if it was asked
    elapsed_ms: float = 0.0


@dataclass
class Exchange:
    """One lookup: every UDP query we sent for it, and what came back."""
    tries: list = field(default_factory=list)  # (socket, Query, time sent)
    wrong: int = 0
    rejected: int = 0

    def close(self):
        for sock, _, _ in self.tries:
            sock.close()


def check_reply(query, data, sender, public=False):
    """The basic checks. Returns (verdict, message).

    "wrong_guess" means that only the ID or the letter case is wrong, which
    is what a guessing forger produces. No score can rescue a failed reply.
    Real servers also send replies that hold no address for us, or are cut
    short. With public=True those are "ask_tcp".
    """
    if sender not in query.senders:
        return "reject", None
    try:
        message = wire.parse(data)
    except wire.WireError:
        return "reject", None
    asked = (query.name.lower(), wire.A, wire.IN)
    if not message.is_reply or (message.qname.lower(), message.qtype, message.qclass) != asked:
        return "reject", None
    if message.txid != query.txid or message.qname != query.name:
        return "wrong_guess", None
    has_answer = message.rcode == 0 and wire.answer_for(message, query.name)[0]
    if public and (message.truncated or not has_answer and message.rcode != wire.NXDOMAIN):
        return "ask_tcp", None
    if not has_answer and message.rcode != wire.NXDOMAIN:
        return "reject", None
    return "ok", message


def to_answer(message, name, reply_ms=0.0):
    if message.rcode == wire.NXDOMAIN:
        return Answer((), NO_NAME_TTL, wire.NXDOMAIN, reply_ms)
    ips, ttl = wire.answer_for(message, name)
    return Answer(ips, ttl, 0, reply_ms)


class Resolver:
    def __init__(self, upstream, mode="guard", detector=None, lab=False, host=LOCAL,
                 on_query_sent=None, forger_address=None, on_packet=None, events_path=None,
                 udp_wait_ms=800, tries=3, window_ms=1000, tcp_wait_ms=1000,
                 public=False):
        if mode not in ("off", "guard", "always_tcp"):
            raise ValueError(f"unknown mode {mode!r}")
        addresses = [upstream] + ([forger_address] if forger_address else [])
        away = any(address[0] != LOCAL for address in addresses)
        if public and (lab or on_query_sent or forger_address):
            raise ValueError("a public resolver never works with the forger")
        if away and public and upstream[1] != 53:
            raise ValueError("a public resolver only talks to DNS servers, on port 53")
        if host != LOCAL or away and not public:
            raise ValueError("this lab resolver only works on 127.0.0.1")
        if (on_query_sent or forger_address) and not lab:
            raise ValueError("the forger hooks need lab=True")
        self.upstream, self.mode, self.public = tuple(upstream), mode, public
        self.bind_to = "0.0.0.0" if away else LOCAL
        self.detector = detector or Detector()
        self.on_query_sent = on_query_sent
        self.on_packet = on_packet  # only watches: (what, verdict, answer)
        # Accepting the forger's port stands in for a forged source address.
        self.senders = frozenset(tuple(address) for address in addresses)
        self.udp_wait, self.tries = udp_wait_ms / 1000, tries
        self.window, self.tcp_wait = window_ms / 1000, tcp_wait_ms / 1000
        self.cache = Cache()
        self.events, self.events_path = [], events_path
        if events_path:
            Path(events_path).parent.mkdir(parents=True, exist_ok=True)
        self.session = secrets.token_hex(4)
        self._lock = threading.Lock()  # guards the detector, events and lists below
        self._site_locks, self._watchers = {}, []

    # ---------- what callers use ----------

    def resolve(self, name):
        started = time.perf_counter()
        site = name.lower().rstrip(".")
        with self._lock:
            site_lock = self._site_locks.setdefault(site, threading.Lock())
        with site_lock:  # two equal questions at once would double a forger's chances
            result = self._from_cache(site) or self._look_up(site)
        result.elapsed_ms = (time.perf_counter() - started) * 1000
        self._log(site, "lookup", f"answered from {result.source}", "none",
                  decision=result.decision, elapsed_ms=round(result.elapsed_ms, 3))
        return result

    def cache_view(self):
        return self.cache.view()

    def wait_idle(self):
        """Wait until every listening window and audit has finished."""
        while True:
            with self._lock:
                self._watchers = [w for w in self._watchers if w.is_alive()]
                waiting = list(self._watchers)
            if not waiting:
                return
            for watcher in waiting:
                watcher.join()

    def close(self):
        self.wait_idle()

    # ---------- one lookup ----------

    def _from_cache(self, site):
        entry = self.cache.get(site)
        if entry:
            return Result(entry.ips, 0 if entry.ips else wire.NXDOMAIN, "cache")
        return None

    def _look_up(self, site):
        version = self.cache.new_version(site)
        try:
            wire.build_query(0, site)
        except wire.WireError:
            return Result((), wire.SERVFAIL, "error")
        if self.mode == "always_tcp":
            return self._answer_by_tcp(site, version, None, None)
        exchange = Exchange()
        try:
            reply = self._ask_udp(site, exchange)
        except OSError:  # no free port, or the system refused to send
            reply = None
        if reply is None:
            self._finish(site, exchange)
            if self.public:
                return self._answer_by_tcp(site, version, None, None)
            return Result((), wire.SERVFAIL, "error")
        if self.mode == "off":
            self._finish(site, exchange)
            self._store(site, reply, "unverified", version)
            return Result(reply.ips, reply.rcode, "udp")
        return self._react(site, version, exchange, reply)

    def _react(self, site, version, exchange, reply):
        """Choose what to do from the risk level."""
        decision, conflict = self._score(site, reply, exchange.wrong), False
        if decision.level == "too_early":
            decision, conflict = self._hold(site, exchange, reply, decision)
        if conflict or decision.level == "high":
            self._finish(site, exchange)
            return self._answer_by_tcp(site, version, decision, reply)
        self._store(site, reply, "unverified", version)
        self._in_background(self._watch, site, version, exchange, reply, decision)
        return Result(reply.ips, reply.rcode, "udp", decision)

    def _hold(self, site, exchange, reply, decision):
        """Wait a moment, because a real reply may still be on its way."""
        _, _, sent = exchange.tries[-1]
        deadline = sent + self.detector.hold_until_ms(self.upstream) / 1000
        conflict = self._listen(site, exchange, reply, deadline) == "conflict"
        decision = self._score(site, reply, exchange.wrong)
        self._log(site, "hold", "waited for a second answer", "none", decision=decision)
        if conflict:
            self._log(site, "conflict", "ask over TCP before answering", "none",
                      decision=decision, reason="two different answers to one question")
        return decision, conflict

    def _answer_by_tcp(self, site, version, decision, udp_reply):
        answer = self._ask_tcp(site)
        if answer is None:
            stored, result = "refused", Result((), wire.SERVFAIL, "error", decision)
        else:
            stored = self._store(site, answer, "verified", version)
            self._learn(site, answer, udp_reply)
            result = Result(answer.ips, answer.rcode, "tcp", decision)
        if decision:
            self._log(site, "recheck", "asked over TCP before answering", stored, decision=decision)
        return result

    # ---------- after the user has the answer ----------

    def _watch(self, site, version, exchange, reply, decision):
        """Keep listening for one second, and audit if we are not confident."""
        audited, audit = [], None
        rejected_before = exchange.rejected
        if decision.level != "normal":
            audit = threading.Thread(target=lambda: audited.append(
                self._audit(site, version, reply, decision)), daemon=True)
            audit.start()
        trouble = self._listen(site, exchange, reply, time.perf_counter() + self.window)
        self._finish(site, exchange)
        if trouble:
            self.cache.remove(site, version)  # at once: the audit may be slow
        if audit:
            audit.join()  # or it could put an entry back after our repair
        if trouble:
            self._repair(site, version, reply, exchange, trouble)
            return
        if not audit:
            decision = self._score(site, reply, exchange.wrong)  # count late guesses too
            junk = exchange.rejected - rejected_before >= JUNK_LIMIT
            if decision.level == "normal" and not junk:
                self._accept_clean(site, version, reply, decision)
                return
            audited.append(self._audit(site, version, reply, decision))
        if audited and audited[0]:  # without TCP proof we learn nothing
            self._learn(site, audited[0], reply)

    def _accept_clean(self, site, version, reply, decision):
        self._learn(site, reply, reply)
        marked = self.cache.mark_clean(site, version)
        self._log(site, "window", "nothing odd arrived afterwards",
                  "clean" if marked else "refused", decision=decision)

    def _listen(self, site, exchange, reply, deadline):
        """Read late replies. They are only compared, never cached."""
        while True:
            verdict, late = self._receive(site, exchange, deadline)
            if verdict == "timeout":
                return None
            if verdict == "ok" and late.differs_from(reply):
                return "conflict"
            if verdict == "wrong_guess":
                if self._score(site, reply, exchange.wrong).level == "high":
                    return "late guesses"

    def _audit(self, site, version, reply, decision):
        answer = self._ask_tcp(site)
        if answer is None:
            stored = "kept unverified"
        else:
            stored = self._store(site, answer, "verified", version)
            if stored == "stored" and answer.differs_from(reply):
                stored = "replaced"  # CDNs do this too, so it proves nothing
        self._log(site, "audit", "asked over TCP in the background", stored, decision=decision)
        return answer

    def _repair(self, site, version, reply, exchange, trouble):
        decision = self._score(site, reply, exchange.wrong)
        self.cache.remove(site, version)  # again, in case the audit stored something
        why = ("two different answers to one question" if trouble == "conflict"
               else "more wrong guesses arrived after the answer")
        self._log(site, "conflict" if trouble == "conflict" else "late_guesses",
                  "removed the entry", "removed",
                  decision=decision, reason=why)
        answer = self._ask_tcp(site)
        stored = "nothing cached"
        if answer:
            stored = self._store(site, answer, "verified", version)
            self._learn(site, answer, reply)
        changed = answer and answer.differs_from(reply)
        self._log(site, "repair" if changed else "confirm", "asked over TCP again", stored,
                  decision=decision)

    def _finish(self, site, exchange):
        """Stop listening. Every lookup ends here once, so nothing is counted twice."""
        exchange.close()
        count = exchange.rejected + exchange.wrong
        if count:
            self._log(site, "rejected", f"threw away {count} replies that did not match", "none",
                      rejected=count)

    # ---------- detector and cache helpers ----------

    def _score(self, site, reply, wrong):
        networks = {network_of(ip) for ip in reply.ips}
        with self._lock:
            return self.detector.score(site, self.upstream, networks, reply.ttl,
                                       reply.reply_ms, wrong)

    def _learn(self, site, answer, udp_reply):
        """udp_reply gives the reply time, if its answer was the trusted one."""
        with self._lock:
            self.detector.learn_answer(site, {network_of(ip) for ip in answer.ips}, answer.ttl)
            if udp_reply and not answer.differs_from(udp_reply):
                self.detector.learn_time(self.upstream, udp_reply.reply_ms)

    def _store(self, site, answer, state, version):
        done = self.cache.write(site, answer.ips, answer.ttl, state, version)
        return "stored" if done else "refused"

    def _log(self, site, kind, action, cache_result, decision=None, reason=None,
             elapsed_ms=None, rejected=0):
        event = {
            "session": self.session, "time": round(time.time(), 3), "site": site, "type": kind,
            "points": decision.points if decision else {},
            "score": round(decision.score, 4) if decision else None,
            "level": decision.level if decision else None,
            "action": action, "cache_result": cache_result,
            "reason": reason or ("; ".join(decision.reasons) if decision else ""),
            "elapsed_ms": elapsed_ms, "rejected": rejected,
        }
        with self._lock:
            self.events.append(event)
            if self.events_path:
                self._save(event)

    def _save(self, event):
        """OneDrive can lock the file for a moment. Never let that stop a repair."""
        for _ in range(3):
            try:
                with FILE_LOCK, open(self.events_path, "a", encoding="utf-8") as file:
                    file.write(json.dumps(event) + "\n")
                return
            except OSError:
                time.sleep(0.02)
        warnings.warn(f"could not write to {self.events_path}", stacklevel=2)

    def _in_background(self, work, *args):
        watcher = threading.Thread(target=work, args=args, daemon=True)
        with self._lock:  # started inside the lock, so wait_idle never sees it half ready
            self._watchers.append(watcher)
            watcher.start()

    # ---------- packets ----------

    def _ask_udp(self, site, exchange):
        for _ in range(self.tries):
            self._send_query(site, exchange)
            deadline = exchange.tries[-1][2] + self.udp_wait
            while True:
                verdict, answer = self._receive(site, exchange, deadline)
                if verdict == "ok":
                    return answer
                if verdict == "ask_tcp":
                    return None
                if verdict == "timeout":
                    break
        return None

    def _send_query(self, site, exchange):
        """Every try gets a new port, a new ID and new random letter case."""
        sock = self._open_random_port()
        query = Query(wire.random_case(site), secrets.randbelow(65536), self.senders)
        exchange.tries.append((sock, query, time.perf_counter()))
        self._show_packet("udp query")
        sock.sendto(wire.build_query(query.txid, query.name), self.upstream)
        if self.on_query_sent:
            self.on_query_sent(query.name, sock.getsockname()[1], query.txid)

    def _show_packet(self, what, verdict="", answer=None):
        if self.on_packet:
            self.on_packet(what, verdict, answer)

    def _open_random_port(self):
        """Pick the port ourselves: some systems hand ports out in order."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
        for _ in range(100):
            try:
                sock.bind((self.bind_to, 1024 + secrets.randbelow(65536 - 1024)))
                return sock
            except OSError:
                continue  # that port is taken or reserved
        sock.close()
        raise OSError("no free port")

    def _receive(self, site, exchange, deadline):
        """Next useful packet: ("ok", Answer), ("wrong_guess", None) or timeout."""
        while True:
            left = deadline - time.perf_counter()
            if left <= 0:  # checked first, so endless junk cannot keep us here
                return "timeout", None
            sockets = {sock: (query, sent) for sock, query, sent in exchange.tries}
            ready = select.select(list(sockets), [], [], left)[0]
            if not ready:
                return "timeout", None
            sock = ready[0]
            query, sent = sockets[sock]
            try:
                data, sender = sock.recvfrom(4096)
            except OSError:
                continue  # Windows reports "port closed" here; just keep waiting
            reply_ms = (time.perf_counter() - sent) * 1000
            verdict, message = check_reply(query, data, sender, self.public)
            if verdict == "ok" and sock is not exchange.tries[-1][0]:
                verdict = "wrong_guess"  # it answers an ID we have given up on
            answer = to_answer(message, site, reply_ms) if verdict == "ok" else None
            self._show_packet("udp reply", verdict, answer)
            if verdict in ("ok", "ask_tcp"):
                return verdict, answer
            if verdict == "wrong_guess":
                exchange.wrong += 1
                return "wrong_guess", None
            exchange.rejected += 1

    def _ask_tcp(self, site):
        """Much harder to forge blindly than UDP, but it does not prove who answered."""
        query = Query(wire.random_case(site), secrets.randbelow(65536), frozenset([self.upstream]))
        self._show_packet("tcp query")
        try:
            with socket.create_connection(self.upstream, self.tcp_wait) as sock:
                wire.send_tcp(sock, wire.build_query(query.txid, query.name))
                data = wire.recv_tcp(sock, self.tcp_wait)
        except (OSError, wire.WireError):
            self._show_packet("tcp reply", "failed")
            return None
        verdict, message = check_reply(query, data, self.upstream)
        answer = to_answer(message, site) if verdict == "ok" else None
        self._show_packet("tcp reply", verdict, answer)
        return answer
