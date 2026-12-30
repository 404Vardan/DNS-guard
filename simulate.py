"""Compare DNSGuard with simpler rules, in virtual time.

First we build the full list of packets for every lookup. Then every scheme
gets that identical list, so the comparison is fair.

    python simulate.py --quick    small check on two tuning seeds
    python simulate.py --tune     choose the threshold (seeds 101-105)
    python simulate.py --final    final results (seeds 1-20)

We measure what happens AFTER an attacker has won the race: every counted
attack has a forged reply that arrives before the real one. The results say
nothing about how often attackers win that race.
"""
import argparse
import csv
import json
import math
import os
import platform
import random
import statistics
from collections import defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
from datetime import date
from pathlib import Path
from typing import NamedTuple

from dnsguard.detector import SIGNALS, Detector

RESULTS = Path(__file__).parent / "results"

# Every number here is an assumption of ours, not a measurement.
CONFIG = {
    "sites": 1000, "zipf_exponent": 1.0, "servers": 60,
    "base_ms": (5, 200),            # log-uniform
    "cdn_share": 0.25, "cdn_networks": (3, 20),
    "ttls": (60, 300, 3600, 14400), "longest_ttl": 86400,
    "move_chance": 0.002, "ttl_rise_chance": 0.01, "ttl_rise": 10,
    "jitter": 0.08, "slow_chance": 0.01, "slow": (3, 10),
    "speed_change_chance": 0.0005, "speed_change": (0.6, 1.6),
    "loss": 0.01, "retry_ms": 800, "tries": 3,
    "tcp_loss_ms": 1000, "no_tcp_share": 0.02,
    "window_ms": 1000,
    "lookups": 30000, "warm_up": 5000, "attack_chance": 0.02,  # per attack type
}
ATTACKS = ("flood", "low_rate", "single", "silent", "neighbour", "silent_neighbour")
TIMINGS = ("early", "careful")
MAIN_SCHEMES = ("no_protection", "count_rule", "any_change", "hold_on", "always_tcp", "dnsguard")
ABLATIONS = ("without_wrong_guesses", "without_new_network", "without_too_fast",
             "without_ttl_jump", "without_late_conflict", "without_hold", "without_audit")
ALL_SCHEMES = MAIN_SCHEMES + ABLATIONS
TUNING_SEEDS, FINAL_SEEDS, LOSS_SEEDS = range(101, 106), range(1, 21), range(1, 11)
THRESHOLDS = [round(0.1 * step, 1) for step in range(3, 16)]
LOSSES = (0.0, 0.01, 0.05, 0.1, 0.2)
UNRELATED = 1_000_000  # network numbers from here up belong to no site
T_95 = {5: 2.776, 10: 2.262, 20: 2.093}  # Student's t for a 95% interval


class Packet(NamedTuple):
    """A reply to one of our tries, or (answer None) a burst of wrong guesses."""
    time: float      # ms after the first query; a burst runs from time to end
    attempt: int
    answer: tuple    # (network, host)
    ttl: int
    count: int
    end: float


class Lookup(NamedTuple):
    site: int
    server: int
    attack: str      # only used to mark the results
    packets: tuple
    tcp_answer: tuple
    tcp_ttl: int
    tcp_ms: float    # None if this server has no TCP
    forged: tuple    # only used to mark the results


class Outcome(NamedTuple):
    time_ms: float = 0.0
    poisoned: bool = False   # the forged record is in the cache at the end
    exposed: bool = False    # the user received the forged answer
    rechecked: bool = False  # asked over TCP before answering
    held: bool = False
    audited: bool = False
    failed: bool = False
    alarm: bool = False


# ---------- building the packet list ----------

class World:
    """The sites and servers, which slowly change during a run."""

    def __init__(self, seed, timing, config):
        self.rng, self.timing, self.config = random.Random(seed), timing, config
        self.next_network = 0
        rng = self.rng
        low, high = (math.log(ms) for ms in config["base_ms"])
        self.base = [math.exp(rng.uniform(low, high)) for _ in range(config["servers"])]
        no_tcp = max(1, round(config["no_tcp_share"] * config["servers"]))
        self.no_tcp = set(rng.sample(range(config["servers"]), no_tcp))
        self.sizes = [rng.randint(*config["cdn_networks"]) if rng.random() < config["cdn_share"]
                      else 1 for _ in range(config["sites"])]
        self.networks = [self._new_networks(size) for size in self.sizes]
        self.server_of = [rng.randrange(config["servers"]) for _ in range(config["sites"])]
        self.ttl_of = [rng.choice(config["ttls"]) for _ in range(config["sites"])]
        weights = [1 / rank ** config["zipf_exponent"] for rank in range(1, config["sites"] + 1)]
        self.order = rng.choices(range(config["sites"]), weights, k=config["lookups"])

    def _new_networks(self, size):
        self.next_network += size
        return list(range(self.next_network - size, self.next_network))

    def _reply_time(self, base):
        time = base * (1 + self.rng.expovariate(1 / self.config["jitter"]))
        if self.rng.random() < self.config["slow_chance"]:
            time *= self.rng.uniform(*self.config["slow"])
        return time

    def _lost(self):
        return self.rng.random() < self.config["loss"]

    def lookup(self, number):
        rng, config = self.rng, self.config
        site = self.order[number]
        server = self.server_of[site]
        if rng.random() < config["speed_change_chance"]:
            self.base[server] *= rng.uniform(*config["speed_change"])
        if rng.random() < config["move_chance"]:
            self.networks[site] = self._new_networks(self.sizes[site])
        ttl = self.ttl_of[site]
        if rng.random() < config["ttl_rise_chance"]:
            ttl = min(ttl * config["ttl_rise"], config["longest_ttl"])
        real = (rng.choice(self.networks[site]), 0)
        attack = None
        if number >= config["warm_up"]:
            slot = int(rng.random() / config["attack_chance"])
            attack = ATTACKS[slot] if slot < len(ATTACKS) else None
        real_packets = self._real_packets(self.base[server], real, ttl)
        forged, packets = None, real_packets
        if attack:
            forged = self._forged_answer(attack, site)
            packets = self._attack_packets(attack, self.base[server], real_packets, forged, ttl)
        # A CDN may well give another of its addresses when asked again.
        tcp_answer = (rng.choice(self.networks[site]), 0)
        return Lookup(site, server, attack, tuple(sorted(packets, key=lambda p: p.time)),
                      tcp_answer, ttl, self._tcp_time(server), forged)

    def _real_packets(self, base, answer, ttl):
        """Replies to each try we would send if nothing had been accepted."""
        packets = []
        for attempt in range(self.config["tries"]):
            query_lost, reply_lost = self._lost(), self._lost()
            time = self._reply_time(base)
            if query_lost or reply_lost:
                continue
            sent = attempt * self.config["retry_ms"]
            packets.append(Packet(sent + time, attempt, answer, ttl, 0, sent + time))
            if time < self.config["retry_ms"]:
                break
        return packets

    def _tcp_time(self, server):
        """Two round trips. Each lost packet costs one more second."""
        time = self._reply_time(self.base[server]) + self._reply_time(self.base[server])
        for _ in range(4):
            while self._lost():
                time += self.config["tcp_loss_ms"]
        return None if server in self.no_tcp else time

    def _forged_answer(self, attack, site):
        if "neighbour" in attack:
            return self.rng.choice(self.networks[site]), 66
        return UNRELATED + self.rng.randrange(1000), 66

    def _attack_packets(self, attack, base, real_packets, forged, ttl):
        rng = self.rng
        silent = attack.startswith("silent")
        real_time = real_packets[0].time if real_packets else base
        if silent:  # the real server is blocked, so the forger copies normal timing
            time = base * (1 + rng.expovariate(1 / self.config["jitter"]))
        elif self.timing == "early":
            time = rng.uniform(0, real_time)
        else:
            time = rng.uniform(0.9, 1.0) * base
        time = min(time, self.config["retry_ms"] - 1.0)  # it must answer our first try
        guesses_before = guesses_after = 0
        if attack == "flood":
            total = rng.randint(100, 2000)
            guesses_before = rng.randrange(total)
            guesses_after = total - 1 - guesses_before
        elif attack == "low_rate":
            guesses_before = rng.randint(1, 4)
        if attack in ("flood", "low_rate"):
            ttl = self.config["longest_ttl"]
        packets = [] if silent else [p for p in real_packets if p.time > time]
        if guesses_before:
            packets.append(Packet(0.0, 0, None, 0, guesses_before, time))
        if guesses_after:
            packets.append(Packet(time, 0, None, 0, guesses_after, max(real_time, time + 10)))
        return packets + [Packet(time, 0, forged, ttl, 0, time)]


def build_lookups(seed, timing, config=CONFIG):
    world = World(seed, timing, config)
    return [world.lookup(number) for number in range(config["lookups"])]


# ---------- what every scheme sees ----------

class First(NamedTuple):
    time: float       # when it arrived, counted from the first query
    reply_ms: float   # counted from the try it answers
    answer: tuple
    ttl: int
    wrong: int        # wrong guesses seen before it
    later: list       # packets after it, for schemes that keep listening


def guesses_until(packet, time):
    """How many guesses of a burst have arrived by this time."""
    if time >= packet.end:
        return packet.count
    return int(packet.count * max(0, time - packet.time) / (packet.end - packet.time))


def receive(lookup):
    """Find the first reply that matches a question we still have open."""
    retry_ms, tries = CONFIG["retry_ms"], CONFIG["tries"]
    old = 0  # replies to tries we had already given up on
    for packet in lookup.packets:
        if packet.answer is None or packet.time >= retry_ms * tries:
            continue
        current = int(packet.time // retry_ms)
        if packet.attempt != current:
            old += 1
            continue
        wrong = old + sum(guesses_until(p, packet.time)
                          for p in lookup.packets if p.answer is None)
        later = [p for p in lookup.packets if p is not packet and p.attempt <= current
                 and p.end > packet.time]
        return First(packet.time, packet.time - current * retry_ms, packet.answer, packet.ttl,
                     wrong, later)
    return None


def listen(first, start, deadline):
    """Late packets as (time, answer or None, wrong guesses by then), in order."""
    attempt = int(first.time // CONFIG["retry_ms"])
    heard = []
    for packet in first.later:
        if packet.answer is None:
            seen_before = guesses_until(packet, start)
            count = guesses_until(packet, deadline) - seen_before
            if count:
                heard.append((min(packet.end, deadline), None, count))
        elif start < packet.time <= deadline:
            old = packet.attempt != attempt
            heard.append((packet.time, None if old else packet.answer, 1 if old else 0))
    return sorted(heard, key=lambda item: item[0])


# ---------- the simple schemes ----------

FAILED = Outcome(failed=True)


def by_tcp(lookup, waited, **marks):
    """Answer the user from TCP, after `waited` ms spent on UDP."""
    if lookup.tcp_ms is None:
        return Outcome(failed=True, **marks)
    return Outcome(time_ms=waited + lookup.tcp_ms, **marks)


def accept(lookup, first, time=None, **marks):
    """Give the user the UDP answer and keep it."""
    forged = first.answer == lookup.forged
    return Outcome(time_ms=first.time if time is None else time, poisoned=forged, exposed=forged,
                   **marks)


def no_protection():
    def run(lookup):
        first = receive(lookup)
        return accept(lookup, first) if first else FAILED
    return run


def count_rule(limit=5):
    """Inspired by DNS-CPM, but simplified: we count wrong guesses per query."""
    def run(lookup):
        first = receive(lookup)
        if not first:
            return FAILED
        if first.wrong >= limit:
            return by_tcp(lookup, first.time, rechecked=True, alarm=True)
        late = listen(first, first.time, first.time + CONFIG["window_ms"])
        if first.wrong + sum(count for _, _, count in late) >= limit:
            return accept(lookup, first, alarm=True)._replace(poisoned=False)
        return accept(lookup, first)
    return run


def any_change():
    seen = defaultdict(set)

    def run(lookup):
        first = receive(lookup)
        if not first:
            return FAILED
        known, network = seen[lookup.site], first.answer[0]
        if known and network not in known:
            if lookup.tcp_ms is not None:
                known.add(lookup.tcp_answer[0])
            return by_tcp(lookup, first.time, rechecked=True, alarm=True)
        known.add(network)
        return accept(lookup, first)
    return run


def hold_on(wait_ms=800):
    """Inspired by Hold-On, but simplified: it uses reply timing only.

    The expected time is the fastest of the last 20 replies. We never learn a
    time from a lookup that waited, or the waiting would feed on itself.
    """
    times = defaultdict(lambda: deque(maxlen=20))

    def run(lookup):
        first = receive(lookup)
        if not first:
            return FAILED
        recent = times[lookup.server]
        if len(recent) < 5 or first.reply_ms >= 0.5 * min(recent):
            recent.append(first.reply_ms)
            return accept(lookup, first)
        for time, answer, _ in listen(first, first.time, first.time + wait_ms):
            if answer:  # the later reply wins
                return accept(lookup, first._replace(answer=answer), time, held=True,
                              alarm=answer != first.answer)
        return accept(lookup, first, first.time + wait_ms, held=True)
    return run


def always_tcp():
    return lambda lookup: by_tcp(lookup, 0.0)


# ---------- DNSGuard: the same rules as dnsguard/resolver.py ----------

class Guard:
    def __init__(self, threshold, without=None):
        signals = tuple(name for name in SIGNALS if name != without)
        self.detector = Detector(threshold, signals, hold=without != "hold")
        self.check_conflict = without != "late_conflict"
        self.audit = without != "audit"

    def __call__(self, lookup):
        first = receive(lookup)
        if not first:
            return FAILED
        decision, conflict, waited = self._score(lookup, first, first.wrong), False, first.time
        wrong, held = first.wrong, decision.level == "too_early"
        if held:
            wrong, conflict, waited = self._hold(lookup, first)
            decision = self._score(lookup, first, wrong)
        if conflict or decision.level == "high":
            self._learn_tcp(lookup, first)
            return by_tcp(lookup, waited, rechecked=True, held=held, alarm=True)
        return self._answer_first(lookup, first, decision, wrong, waited, held)

    def _score(self, lookup, first, wrong):
        return self.detector.score(lookup.site, lookup.server, (first.answer[0],), first.ttl,
                                   first.reply_ms, wrong)

    def _hold(self, lookup, first):
        """Returns (wrong guesses, conflict seen, time the user has waited)."""
        sent = first.time - first.reply_ms
        deadline = max(first.time, sent + self.detector.hold_until_ms(lookup.server))
        wrong = first.wrong
        for time, answer, count in listen(first, first.time, deadline):
            wrong += count
            if answer and answer != first.answer:
                return wrong, True, time
        return wrong, False, deadline

    def _answer_first(self, lookup, first, decision, wrong, waited, held):
        """The user has the answer. Keep listening, and audit if unsure."""
        out = accept(lookup, first, waited, held=held)
        trouble = False
        for _, answer, count in listen(first, waited, waited + CONFIG["window_ms"]):
            wrong += count
            if count and self._score(lookup, first, wrong).level == "high":
                trouble = True
            if self.check_conflict and answer and answer != first.answer:
                trouble = True
        if trouble:  # remove the entry and ask again; without TCP nothing is kept
            self._learn_tcp(lookup, first)
            return out._replace(poisoned=False, alarm=True,
                                audited=self.audit and decision.level != "normal")
        if decision.level == "normal":
            decision = self._score(lookup, first, wrong)  # late guesses count too
        if decision.level != "normal" and self.audit:
            if lookup.tcp_ms is None:
                return out._replace(audited=True)  # stays unverified, nothing learned
            self._learn_tcp(lookup, first)
            return out._replace(audited=True, poisoned=False)
        self.detector.learn_answer(lookup.site, (first.answer[0],), first.ttl)
        if not held:
            self.detector.learn_time(lookup.server, first.reply_ms)
        return out

    def _learn_tcp(self, lookup, first):
        if lookup.tcp_ms is None:
            return
        self.detector.learn_answer(lookup.site, (lookup.tcp_answer[0],), lookup.tcp_ttl)
        if lookup.tcp_answer == first.answer:
            self.detector.learn_time(lookup.server, first.reply_ms)


def make_scheme(name, threshold):
    simple = {"no_protection": no_protection, "count_rule": count_rule, "any_change": any_change,
              "hold_on": hold_on, "always_tcp": always_tcp}
    if name in simple:
        return simple[name]()
    return Guard(threshold, None if name == "dnsguard" else name.removeprefix("without_"))


# ---------- measuring ----------

def percent(part, whole):
    return 100 * part / whole if whole else 0.0


def run_scheme(name, lookups, threshold, config=CONFIG):
    """Returns {(attack or "normal" or "all", metric): value}."""
    scheme = make_scheme(name, threshold)
    outcomes = [scheme(lookup) for lookup in lookups]
    groups = defaultdict(list)
    for lookup, outcome in list(zip(lookups, outcomes))[config["warm_up"]:]:
        groups[lookup.attack or "normal"].append(outcome)
    normal = groups["normal"]
    groups["all"] = [outcome for attack in ATTACKS for outcome in groups[attack]]
    result = {}
    for attack in ("all",) + ATTACKS:
        group = groups[attack]
        result[attack, "stopped"] = percent(sum(not o.poisoned for o in group), len(group))
        result[attack, "exposed"] = percent(sum(o.exposed for o in group), len(group))
    for metric in ("rechecked", "held", "audited", "failed"):
        result["normal", metric] = percent(sum(getattr(o, metric) for o in normal), len(normal))
    times = sorted(o.time_ms for o in normal if not o.failed)
    result["normal", "mean_ms"] = statistics.fmean(times)
    result["normal", "p95_ms"] = times[math.ceil(0.95 * len(times)) - 1]
    true_alarms = sum(o.alarm for o in groups["all"])
    alarms = true_alarms + sum(o.alarm for o in normal)
    precision, recall = percent(true_alarms, alarms), percent(true_alarms, len(groups["all"]))
    result["all", "precision"], result["all", "recall"] = precision, recall
    result["all", "f1"] = 2 * precision * recall / (precision + recall) if true_alarms else 0.0
    result["all", "attack_share"] = percent(len(groups["all"]), len(groups["all"]) + len(normal))
    return result


# ---------- running many at once, and saving ----------

_built = {}  # each process keeps its latest packet list, since schemes share it


def run_job(job):
    seed, timing, loss, scheme, threshold, config = job
    key = (seed, timing, loss, config["lookups"])
    if key not in _built:
        _built.clear()
        _built[key] = build_lookups(seed, timing, {**config, "loss": loss})
    return run_scheme(scheme, _built[key], threshold, config)


def run_jobs(jobs, workers=None):
    """Results come back in the order of the jobs, whoever finishes first."""
    workers = workers or max(1, min(12, (os.cpu_count() or 2) - 2))
    if workers == 1:
        return [run_job(job) for job in jobs]
    # Jobs with the same packet list are neighbours, so send them together.
    same_list = sum(job[:3] == jobs[0][:3] for job in jobs)
    with ProcessPoolExecutor(workers) as pool:
        return list(pool.map(run_job, jobs, chunksize=max(1, same_list)))


def result_rows(result):
    return [(attack, metric, f"{value:.6f}") for (attack, metric), value in result.items()]


def save(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def load(path):
    """{(timing, scheme, ...): [one value per seed]}, using every column but seed and value."""
    values = defaultdict(list)
    with open(path, encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            key = tuple(text for name, text in row.items() if name not in ("seed", "value"))
            values[key].append(float(row["value"]))
    return dict(values)


def interval(values):
    """Mean and half the width of the 95% confidence interval."""
    if len(values) < 2:
        return values[0], 0.0
    spread = statistics.stdev(values) / math.sqrt(len(values))
    return statistics.fmean(values), T_95.get(len(values), 12.7) * spread


def table(jobs, results, columns, label=3):
    """A text table: one row per scheme (or loss rate), mean +- 95% interval."""
    grouped = defaultdict(list)
    for job, result in zip(jobs, results):
        grouped[job[label]].append(result)
    lines = [f"{'':24}" + "".join(f"{title:>18}" for title, _ in columns)]
    for name, group in grouped.items():
        cells = ("{:.2f} +-{:.2f}".format(*interval([r[key] for r in group])) for _, key in columns)
        lines.append(f"{name!s:24}" + "".join(f"{cell:>18}" for cell in cells))
    return "\n".join(lines)


MAIN_COLUMNS = [("stopped %", ("all", "stopped")), ("exposed %", ("all", "exposed")),
                ("re-checked %", ("normal", "rechecked")), ("held %", ("normal", "held")),
                ("audited %", ("normal", "audited")), ("failed %", ("normal", "failed")),
                ("mean ms", ("normal", "mean_ms")), ("p95 ms", ("normal", "p95_ms"))]
ALARM_COLUMNS = [(name, ("all", name)) for name in ("precision", "recall", "f1", "attack_share")]


def by_type(metric):
    return [(attack, (attack, metric)) for attack in ATTACKS]


def report(jobs, results):
    parts = []
    for timing in TIMINGS:
        chosen = [(j, r) for j, r in zip(jobs, results) if j[1] == timing]
        some_jobs, some_results = zip(*chosen)
        for title, columns in (("Overall, and cost for normal lookups", MAIN_COLUMNS),
                               ("Attacks stopped (%) by type", by_type("stopped")),
                               ("Users exposed (%) by type", by_type("exposed")),
                               ("Alarms (precision depends on our attack share)", ALARM_COLUMNS)):
            parts.append(f"[{timing} attacker] {title}\n" + table(some_jobs, some_results, columns))
    return "\n\n".join(parts)


def frozen_threshold():
    return json.loads((RESULTS / "threshold.json").read_text(encoding="utf-8"))["threshold"]


# ---------- the three commands ----------

def quick():
    jobs = [(seed, timing, CONFIG["loss"], scheme, Detector().threshold, CONFIG)
            for seed in (101, 102) for timing in TIMINGS for scheme in ALL_SCHEMES]
    print(report(jobs, run_jobs(jobs)))


def tune():
    """Goal: users who never got a forged answer %, minus normal lookups re-checked %."""
    jobs = [(seed, timing, CONFIG["loss"], "dnsguard", threshold, CONFIG)
            for seed in TUNING_SEEDS for timing in TIMINGS for threshold in THRESHOLDS]
    results = run_jobs(jobs)
    save(RESULTS / "tuning.csv", ["seed", "timing", "threshold", "attack", "metric", "value"],
         [(j[0], j[1], j[4], *row) for j, r in zip(jobs, results) for row in result_rows(r)])
    print(table(jobs, results, MAIN_COLUMNS, label=4))
    goal = {}
    for threshold in THRESHOLDS:
        goal[threshold] = statistics.fmean(
            100 - r["all", "exposed"] - r["normal", "rechecked"]
            for j, r in zip(jobs, results) if j[4] == threshold)
        print(f"threshold {threshold}: goal {goal[threshold]:.3f}")
    best = max(THRESHOLDS, key=lambda t: (round(goal[t], 6), -t))  # a tie goes to the lower one
    (RESULTS / "threshold.json").write_text(
        json.dumps({"threshold": best, "seeds": list(TUNING_SEEDS)}) + "\n", encoding="utf-8")
    print("frozen threshold:", best)


def final():
    threshold, header = frozen_threshold(), ["seed", "timing", "scheme", "attack", "metric", "value"]
    jobs = [(seed, timing, CONFIG["loss"], scheme, threshold, CONFIG)
            for seed in FINAL_SEEDS for timing in TIMINGS for scheme in ALL_SCHEMES]
    results = run_jobs(jobs)
    for name, schemes in (("main.csv", MAIN_SCHEMES), ("ablation.csv", ("dnsguard",) + ABLATIONS)):
        save(RESULTS / name, header, [(j[0], j[1], j[3], *row) for j, r in zip(jobs, results)
                                      if j[3] in schemes for row in result_rows(r)])
    loss_jobs = [(seed, timing, loss, scheme, threshold, CONFIG) for seed in LOSS_SEEDS
                 for timing in TIMINGS for loss in LOSSES for scheme in ("count_rule", "dnsguard")]
    loss_results = run_jobs(loss_jobs)
    save(RESULTS / "loss.csv", header[:2] + ["loss"] + header[2:],
         [(*j[:4], *row) for j, r in zip(loss_jobs, loss_results) for row in result_rows(r)])
    parts = [report(jobs, results)]
    for timing in TIMINGS:
        for scheme in ("count_rule", "dnsguard"):
            chosen = [(j, r) for j, r in zip(loss_jobs, loss_results)
                      if j[1] == timing and j[3] == scheme]
            parts.append(f"[{timing} attacker] Packet loss, {scheme}\n"
                         + table(*zip(*chosen), MAIN_COLUMNS, label=2))
    about = (f"DNSGuard simulation, {date.today()}, Python {platform.python_version()}\n"
             f"Final seeds {FINAL_SEEDS.start}-{FINAL_SEEDS.stop - 1}, loss sweep seeds "
             f"{LOSS_SEEDS.start}-{LOSS_SEEDS.stop - 1}, tuning seeds {TUNING_SEEDS.start}-"
             f"{TUNING_SEEDS.stop - 1}\nFrozen threshold {threshold}\nConfig {json.dumps(CONFIG)}\n"
             "Every attack here has already won the race. Numbers are mean +- 95% interval.\n")
    text = about + "\n" + "\n\n".join(parts) + "\n"
    (RESULTS / "summary.txt").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DNSGuard simulation")
    group = parser.add_mutually_exclusive_group(required=True)
    for command in (quick, tune, final):
        group.add_argument(f"--{command.__name__}", dest="run", action="store_const", const=command)
    parser.parse_args().run()
