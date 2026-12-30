"""Log which addresses 50 well-known sites really use, over many hours.

This asks the operating system for ordinary lookups, like a browser does, at
most one per second. It contains no attack code. Stop it with Ctrl+C and
start it again at any time: it adds to the same file.

    python real_check.py             collect
    python real_check.py --report    how often would DNSGuard re-check these?

The report tests one signal only: "network never seen for this site". It says
nothing about TTL or timing, because the operating system hides both.
"""
import csv
import io
import socket
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from dnsguard.detector import KNOWN_AFTER, Detector, network_of

FILE = Path(__file__).parent / "results" / "real_check.csv"
REPORT = FILE.with_name("real_check_report.csv")
HEADER = ["time", "site", "addresses", "error"]
ROUND_SECONDS = 600
SITES = """
google.com youtube.com wikipedia.org facebook.com instagram.com amazon.in amazon.com
flipkart.com microsoft.com apple.com github.com stackoverflow.com linkedin.com reddit.com
netflix.com x.com whatsapp.com bing.com yahoo.com cloudflare.com mozilla.org python.org
ubuntu.com debian.org kernel.org w3.org ietf.org ieee.org acm.org arxiv.org nature.com
mit.edu stanford.edu harvard.edu ox.ac.uk iitb.ac.in iitd.ac.in nptel.ac.in irctc.co.in
sbi.co.in rbi.org.in isro.gov.in india.gov.in timesofindia.com thehindu.com ndtv.com
bbc.com cnn.com spotify.com zoom.us
""".split()


def ask_system(site):
    """IPv4 addresses from the operating system's own resolver."""
    found = socket.getaddrinfo(site, 443, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({item[4][0] for item in found})


def patiently(work, sleep):
    """OneDrive can lock a file for a moment, so try for a while."""
    for _ in range(30):
        try:
            return work()
        except OSError as problem:
            error = problem
            sleep(1)
    raise error


def prepare(path):
    """Write the header, and drop a last line that was cut off by a shutdown."""
    path.parent.mkdir(exist_ok=True)
    data = path.read_bytes() if path.exists() else b""
    whole = data[:data.rfind(b"\n") + 1]
    if not whole:
        path.write_text(",".join(HEADER) + "\n", encoding="utf-8")
    elif whole != data:
        path.write_bytes(whole)


def add_row(path, row, sleep):
    def write():
        with open(path, "a", newline="", encoding="utf-8") as file:
            csv.writer(file, lineterminator="\n").writerow(row)
    try:
        patiently(write, sleep)
    except OSError:
        print("could not write to", path, "- skipped one row")


def collect(path=FILE, sites=SITES, rounds=None, lookup=ask_system,
            sleep=time.sleep, clock=time.time):
    """Ask for every site once per round. rounds=None means until stopped."""
    patiently(lambda: prepare(path), sleep)
    done = 0
    while rounds is None or done < rounds:
        started = clock()
        failed = 0
        for site in sites:
            addresses, error = [], ""
            try:
                addresses = lookup(site)
            except OSError as problem:  # no Wi-Fi, or the site has no address
                error, failed = str(problem), failed + 1
            now = datetime.fromtimestamp(clock()).isoformat(timespec="seconds")
            add_row(path, [now, site, " ".join(addresses), error], sleep)
            sleep(1)
        done += 1
        print(f"round {done}: {len(sites) - failed} answered, {failed} failed", flush=True)
        if rounds is None or done < rounds:
            sleep(max(0, ROUND_SECONDS - (clock() - started)))


# ---------- the report ----------

def read_log(path=FILE):
    """Only whole lines: the logger may be writing the last one right now."""
    text = path.read_text(encoding="utf-8")
    return list(csv.DictReader(io.StringIO(text[:text.rfind("\n") + 1])))


def replay(rows):
    """Show the logged answers to the detector, oldest first."""
    detector = Detector(signals=("new_network",), hold=False)
    lookups, sites, audited = Counter(), Counter(), 0
    for row in rows:
        networks = {network_of(ip) for ip in row["addresses"].split()}
        if not networks:
            continue
        decision = detector.score(row["site"], "system", networks, 0, 0, 0)
        lookups[row["site"]] += 1
        if decision.level == "high":
            sites[row["site"]] += 1
        elif decision.points["new_network"] >= 0.25:
            audited += 1
        detector.learn_answer(row["site"], networks, 0)
    answered = sum(lookups.values())
    # A site's first lookups cannot be judged, so they must not flatter the result.
    judged = sum(max(0, count - KNOWN_AFTER) for count in lookups.values())
    times = [datetime.fromisoformat(row["time"]) for row in rows]
    return {
        "hours": (max(times) - min(times)).total_seconds() / 3600 if times else 0,
        "answered": answered, "failed": len(rows) - answered, "judged": judged,
        "rechecked": sum(sites.values()), "audited": audited, "sites": dict(sites.most_common()),
    }


def report():
    found = replay(read_log())
    judged = found["judged"]
    with REPORT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["metric", "value"])
        writer.writerows((name, f"{value:.2f}" if name == "hours" else value)
                         for name, value in found.items() if name != "sites")
        writer.writerows((f"rechecked {site}", count) for site, count in found["sites"].items())
    print(f"{found['answered']} answers over {found['hours']:.1f} hours, {found['failed']} failed")
    if not judged:
        print(f"Too early to say: each site needs more than {KNOWN_AFTER} answers.")
        return
    print(f"Judged: {judged} (after each site's first {KNOWN_AFTER})")
    print(f"Re-checked before answering: {found['rechecked']} ({100 * found['rechecked'] / judged:.2f}%)")
    print(f"Audited in the background  : {found['audited']} ({100 * found['audited'] / judged:.2f}%)")
    for site, count in found["sites"].items():
        print(f"  {site:<24} {count}")
    print("Only the new-network signal is tested here, not TTL or timing.")


def start_logging():
    print(f"Logging {len(SITES)} sites every {ROUND_SECONDS // 60} minutes to {FILE}. "
          "Press Ctrl+C to stop.")
    try:
        collect()
    except KeyboardInterrupt:
        print("Stopped. Run the same command to carry on.")


if __name__ == "__main__":
    report() if sys.argv[1:] == ["--report"] else start_logging()
