"""How does DNSGuard behave on real, normal traffic? Uses the internet.

    python live_check.py             12 rounds of 50 sites, about 12 minutes
    python live_check.py --report    summary of the saved lookups

Each site is asked once per round through DNSGuard and once through the same
resolver without protection, in random order, with the caches emptied. Nobody is
attacking, so every wait is a cost. No history is kept from earlier runs.
The numbers go to results/live_check.csv and results/live_check_report.csv.
"""
import csv
import random
import statistics
import sys
import time
from pathlib import Path

from dnsguard.detector import KNOWN_AFTER, SIGNALS
from dnsguard.resolver import Resolver
from guard import SERVERS, Guard, GuardError
from real_check import SITES

FILE = Path(__file__).parent / "results" / "live_check.csv"
REPORT = FILE.with_name("live_check_report.csv")
ROUNDS, ROUND_SECONDS, PAUSE = 12, 60, 0.2
HEADER = ["round", "site", "server", "history", "source", "level", "score", *SIGNALS,
          "guard_ms", "plain_ms"]


def look_up(resolver, site):
    resolver.cache.remove(site, resolver.cache.new_version(site))
    return resolver.resolve(site)


def collect(guard, plain, sites=SITES, rounds=ROUNDS, round_seconds=ROUND_SECONDS,
            pause=PAUSE, sleep=time.sleep):
    rows, memory = [], guard.detector.sites
    for number in range(1, rounds + 1):
        started = time.monotonic()
        for site in sites:
            history = memory[site].lookups if site in memory else 0
            both = [guard, plain]
            random.shuffle(both)  # the second one may profit from the first
            done = {resolver: look_up(resolver, site) for resolver in both}
            ours, decision = done[guard], done[guard].decision
            rows.append({"round": number, "site": site, "server": guard.upstream[0],
                         "history": history, "source": ours.source,
                         "level": decision.level if decision else "",
                         "score": f"{decision.score:.2f}" if decision else "",
                         **{name: f"{decision.points[name]:.2f}" if decision else ""
                            for name in SIGNALS},
                         "guard_ms": f"{ours.elapsed_ms:.1f}",
                         "plain_ms": f"{done[plain].elapsed_ms:.1f}" if done[plain].source != "error" else ""})
            sleep(pause)
        guard.wait_idle()  # so that every answer of this round has been learned
        print(f"round {number} of {rounds} done", flush=True)
        if number < rounds:
            sleep(max(0, round_seconds - (time.monotonic() - started)))
    return rows


def count_conflicts(events):
    return sum(event["type"] in ("conflict", "late_guesses") for event in events)


def summarise(rows):
    """Only sites with enough history are judged, or the result would look too good."""
    answered = [row for row in rows if row["source"] != "error"]
    judged = [row for row in answered if int(row["history"]) >= KNOWN_AFTER and row["level"]]
    level = lambda name: sum(row["level"] == name for row in judged)
    timed = [row for row in judged if row["plain_ms"]]
    ours, plain = ([float(row[name]) for row in timed] for name in ("guard_ms", "plain_ms"))
    return {
        "lookups": len(rows), "failed": len(rows) - len(answered), "judged": len(judged),
        "normal": level("normal"), "audited": level("low_confidence"), "held": level("too_early"),
        "rechecked": level("high"),
        **{f"signal {name}": sum(float(row[name]) > 0 for row in judged) for name in SIGNALS},
        "guard median_ms": round(statistics.median(ours), 1) if ours else "",
        "plain median_ms": round(statistics.median(plain), 1) if plain else "",
        "guard mean_ms": round(statistics.fmean(ours), 1) if ours else "",
        "plain mean_ms": round(statistics.fmean(plain), 1) if plain else "",
    }


def save(path, rows, header):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def report(conflicts=None):
    with FILE.open(encoding="utf-8", newline="") as file:
        found = summarise(list(csv.DictReader(file)))
    if conflicts is None:  # not in the row file, so keep the number of that run
        with REPORT.open(encoding="utf-8", newline="") as file:
            conflicts = next(row["value"] for row in csv.DictReader(file) if row["metric"] == "conflicts")
    found["conflicts"] = conflicts
    save(REPORT, [{"metric": name, "value": value} for name, value in found.items()], ["metric", "value"])
    for name, value in found.items():
        print(f"{name:<22} {value}")


def main():
    if sys.argv[1:] == ["--report"]:
        return report()
    try:
        guard = Guard(SERVERS).connect()
    except GuardError as problem:
        raise SystemExit(str(problem)) from None
    plain = Resolver(guard.upstream, "off", public=True, tcp_wait_ms=3000)
    rows = collect(guard, plain)
    save(FILE, rows, HEADER)
    report(count_conflicts(guard.events))


if __name__ == "__main__":
    main()
