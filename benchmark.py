"""How much time does DNSGuard cost? Real UDP and TCP packets on 127.0.0.1.

    python benchmark.py        about 45 seconds, writes results/latency.csv

The server waits 20 ms before a UDP answer. For TCP it waits 40 ms, to imitate
two round trips. There is no attack here: this is the price of normal lookups.
"""
import csv
import math
import random
import statistics
import time
from pathlib import Path
from typing import NamedTuple

from dnsguard.authserver import AuthServer
from dnsguard.detector import Detector
from dnsguard.resolver import Resolver

RESULTS = Path(__file__).parent / "results"
MODES = ("off", "guard", "always_tcp")
DELAY_MS, TCP_DELAY_MS = 20, 40
SITES, ROUNDS, WARM_UP = 30, 10, 4  # 30 sites x 10 rounds = 300 lookups per mode


class Row(NamedTuple):
    mode: str
    ms: float
    source: str
    level: str  # DNSGuard's risk level, None for the other modes


def make_server(sites, ttl):
    zone = {f"site{i}.test": ([f"10.{i + 1}.0.1"], ttl) for i in range(sites)}
    server = AuthServer(zone, delay_ms=DELAY_MS, tcp_delay_ms=TCP_DELAY_MS)
    server.start()
    return server, list(zone)


def time_lookups(rounds=ROUNDS, sites=SITES, warm_up=WARM_UP):
    """Time cache-miss lookups. The modes take turns, so a busy moment hits all three.

    Answers live for 1 second and one round takes longer than that, so each
    lookup is a cache miss even though DNSGuard already knows the site.
    """
    server, names = make_server(sites, ttl=1)
    resolvers = {mode: Resolver(server.address, mode) for mode in MODES}
    order, rows = random.Random(1), []
    try:
        for number in range(warm_up + rounds):
            started = time.monotonic()
            for name in names:
                for mode in order.sample(MODES, len(MODES)):
                    result = resolvers[mode].resolve(name)
                    level = result.decision.level if result.decision else None
                    if number >= warm_up:
                        rows.append(Row(mode, result.elapsed_ms, result.source, level))
            time.sleep(max(0, 1.1 - (time.monotonic() - started)))
    finally:
        for resolver in resolvers.values():
            resolver.close()
        server.stop()
    return rows


def summarise(rows):
    """{mode: median and 95th percentile}"""
    summary = {}
    for mode in dict.fromkeys(row.mode for row in rows):
        times = sorted(row.ms for row in rows if row.mode == mode)
        summary[mode] = {"median_ms": statistics.median(times),
                         "p95_ms": times[math.ceil(0.95 * len(times)) - 1]}
    return summary


def score_microseconds(calls=20000, repeats=5):
    """Time for the detector to score one reply. The median of a few repeats."""
    detector, server = Detector(), ("127.0.0.1", 53)
    for _ in range(20):
        detector.learn_answer("shop.test", ("10.1",), 300)
        detector.learn_time(server, 20.0)
    speeds = []
    for _ in range(repeats):
        started = time.perf_counter()
        for _ in range(calls):
            detector.score("shop.test", server, ("10.1",), 300, 20.0, 0)
        speeds.append((time.perf_counter() - started) / calls * 1e6)
    return statistics.median(speeds)


def cached_per_second(lookups=20000, repeats=5):
    """Answers per second from the cache, asked one after another."""
    server, names = make_server(1, ttl=3600)
    resolver = Resolver(server.address, "guard")
    speeds = []
    try:
        resolver.resolve(names[0])
        resolver.wait_idle()
        for _ in range(repeats):
            started = time.perf_counter()
            for _ in range(lookups):
                resolver.resolve(names[0])
            speeds.append(lookups / (time.perf_counter() - started))
    finally:
        resolver.close()
        server.stop()
    return statistics.median(speeds)


def save(path, rows):
    with Path(path).open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["mode", "metric", "value"])
        writer.writerows((mode, metric, f"{value:.3f}") for mode, metric, value in rows)


def main():
    lookups = time_lookups()
    found = [(mode, metric, value) for mode, numbers in summarise(lookups).items()
             for metric, value in numbers.items()]
    for mode in MODES:
        mine = [row for row in lookups if row.mode == mode]
        found.append((mode, "lookups", len(mine)))
        found.append((mode, "failed", sum(row.source == "error" for row in mine)))
    guarded = [row for row in lookups if row.mode == "guard"]
    found.append(("guard", "not_normal", sum(row.level != "normal" for row in guarded)))
    found.append(("guard", "microseconds_per_score", score_microseconds()))
    found.append(("guard", "cached_lookups_per_second", cached_per_second()))
    save(RESULTS / "latency.csv", found)
    for mode, metric, value in sorted(found, key=lambda row: MODES.index(row[0])):
        print(f"{mode:<11} {metric:<26} {value:>12.2f}")
    print("These are the speeds of a Python prototype on one laptop, not of a real DNS server.")


if __name__ == "__main__":
    main()
