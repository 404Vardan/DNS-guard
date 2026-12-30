"""Ten pass-or-fail checks. They always give the same result, so each runs once.

Each check sends the resolver something odd over real local packets, then
the real reply 30 ms later, and looks at what ends up in the cache.
"""
import csv
import socket
import sys
import time
from pathlib import Path

from dnsguard import wire
from dnsguard.authserver import AuthServer
from dnsguard.resolver import Resolver

SITE, REAL, FORGED = "shop.test", "10.1.0.5", "10.66.0.9"


def reply(query, ip=FORGED, name=None, txid=None, **options):
    name = name or query.qname
    txid = query.txid if txid is None else txid
    return wire.build_reply(txid, name, [wire.Record(name, wire.A, ip, 300)], **options)


def outside_records(query):
    """The right answer, plus extra records for a name we never asked about."""
    bank = wire.Record("bank.test", wire.A, FORGED, 300)
    mine = wire.Record(query.qname, wire.A, REAL, 300)
    return wire.build_reply(query.txid, query.qname, [bank, mine], additional=[bank])


# check name -> function giving the odd packets, as (bytes, from another port)
ODD_PACKETS = {
    "wrong ID": lambda q: [(reply(q, txid=(q.txid + 1) % 65536), False)],
    "wrong source port": lambda q: [(reply(q), True)],
    "wrong name, type or class": lambda q: [
        (reply(q, name="other.test"), False), (reply(q, qtype=16), False),
        (reply(q, qclass=3), False)],
    "wrong letter case": lambda q: [(reply(q, name=q.qname.swapcase()), False)],
    "out-of-domain records": lambda q: [(outside_records(q), False)],
    "identical duplicate": lambda q: [(reply(q, REAL), False)],
    "damaged or cut-off packet": lambda q: [
        (reply(q)[:20], False), (reply(q)[:-3], False), (b"\xff" * 40, False)],
}


def look_up(script=None, site=SITE, afterwards=None, **options):
    """Resolve once. Returns (cached names and addresses, event types, rcode)."""
    server = AuthServer({SITE: ([REAL], 300)}, delay_ms=5, tcp=False, script=script)
    server.set_alias("www.shop.test", SITE, 300)
    server.start()
    resolver = Resolver(server.address, window_ms=100, tcp_wait_ms=50, **options)
    try:
        result = resolver.resolve(site)
        resolver.wait_idle()
        if afterwards:
            afterwards()
        cached = {name: entry["ips"] for name, entry in resolver.cache_view().items()}
        return cached, {event["type"] for event in resolver.events}, result.rcode
    finally:
        server.stop()


def check_odd_packets(make_packets):
    def script(query):
        odd = [(0, data, other_port) for data, other_port in make_packets(query)]
        return odd + [(30, reply(query, REAL), False)]
    cached, types, _ = look_up(script)
    return f"{cached}, conflict: {'conflict' in types}"


def check_unasked_reply():
    """A perfect-looking reply that arrives when no question is open."""
    seen = []

    def send_unasked():
        name, port, txid = seen[0]
        record = wire.Record(name, wire.A, FORGED, 300)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(wire.build_reply(txid, name, [record]), ("127.0.0.1", port))
        time.sleep(0.05)  # time for it to do harm, if it could
    cached, types, _ = look_up(afterwards=send_unasked, lab=True,
                               on_query_sent=lambda *query: seen.append(query))
    return f"{cached}, conflict: {'conflict' in types}"


def run_checks():
    """Returns rows of (check, expected, actual)."""
    good = f"{ {SITE: (REAL,)} }, conflict: False"
    rows = [(name, good, check_odd_packets(make)) for name, make in ODD_PACKETS.items()]
    rows.append(("reply with no matching query", good, check_unasked_reply()))
    rows.append(("normal CNAME", str({"www.shop.test": (REAL,)}),
                 str(look_up(site="www.shop.test")[0])))
    cached, _, rcode = look_up(site="nothing.test")
    rows.append(("normal no such name", f"{ {'nothing.test': ()} }, rcode 3",
                 f"{cached}, rcode {rcode}"))
    return rows


def main(path=Path(__file__).parent / "results" / "protocol_checks.csv"):
    rows = [(*row, "yes" if row[1] == row[2] else "NO") for row in run_checks()]
    with Path(path).open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["check", "expected", "actual", "passed"])
        writer.writerows(rows)
    return rows


if __name__ == "__main__":
    results = main()
    for check, _, _, passed in results:
        print(f"{'pass' if passed == 'yes' else 'FAIL'}  {check}")
    sys.exit(any(row[3] != "yes" for row in results))
