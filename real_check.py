"""Log which addresses 50 well-known sites really use, over many hours.

This asks the operating system for ordinary lookups, like a browser does, at
most one per second. It contains no attack code. Stop it with Ctrl+C and
start it again at any time: it adds to the same file.
"""
import csv
import socket
import time
from datetime import datetime
from pathlib import Path

FILE = Path(__file__).parent / "results" / "real_check.csv"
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


if __name__ == "__main__":
    print(f"Logging {len(SITES)} sites every {ROUND_SECONDS // 60} minutes to {FILE}. "
          "Press Ctrl+C to stop.")
    try:
        collect()
    except KeyboardInterrupt:
        print("Stopped. Run the same command to carry on.")
