"""The project page (/), the demo (/demo) and DNSGuard on real sites (/real), at http://127.0.0.1:8080.

    python dashboard.py               stop with Ctrl+C
    python dashboard.py --port 8090   if 8080 is taken
    python dashboard.py --open        also opens your browser

It works without internet, except /real. "Live demo" runs real packets on this computer and
counts only what happened since the start or the last reset. "Saved results"
shows the files in results/. The two are never mixed.
"""
import argparse
import json
import statistics
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dnsguard.scenarios import EVENTS, Lab, is_warm_up
from guard import MEMORY, Guard, GuardError, clean_name
from real_check import SITES
from simulate import MAIN_SCHEMES, TIMINGS, frozen_threshold, interval, load

HERE = Path(__file__).parent
RESULTS, FIGURES, PAGE = HERE / "results", HERE / "figures", HERE / "dashboard.html"
LANDING, REAL = HERE / "web" / "index.html", HERE / "web" / "real.html"
PAGES = {"/": LANDING, "/demo": PAGE, "/real": REAL}
SITE_EVENTS = ("normal", "flood", "single", "neighbour", "silent_new_site", "silent_neighbour")
WEB = {"landing.css": "text/css; charset=utf-8", "landing.js": "text/javascript; charset=utf-8",
       "real.css": "text/css; charset=utf-8", "real.js": "text/javascript; charset=utf-8",
       "scene.js": "text/javascript; charset=utf-8", "three.min.js": "text/javascript; charset=utf-8",
       "saira.woff2": "font/woff2"}
LOCAL = "127.0.0.1"
COUNTED = {"recheck": "rechecked", "hold": "held", "audit": "audited",
           "conflict": "conflicts", "repair": "repairs"}  # event type -> counter
CAPTIONS = {
    "1_attacks_by_type.png": "Attacks stopped, by type and scheme",
    "2_stopped_against_cost.png": "Protection against cost",
    "3_what_each_part_adds.png": "What each part of DNSGuard adds",
    "4_packet_loss.png": "When packets get lost",
    "5_live_speed.png": "Speed on real packets",
}


def count_events(path, start, session):
    """Count one resolver's events, from the file position where this lab began."""
    counters = dict.fromkeys(["lookups", "rejected", *COUNTED.values()], 0)
    times = []
    with open(path, "rb") as file:
        file.seek(start)
        whole_lines = file.read().rpartition(b"\n")[0]  # the last one may be half written
        for line in whole_lines.splitlines():
            event = json.loads(line)
            if event["session"] != session or is_warm_up(event["site"]):
                continue  # another program, or our own warm-up
            counters["rejected"] += event["rejected"]
            if event["type"] == "lookup":
                counters["lookups"] += 1
                times.append(event["elapsed_ms"])
            elif event["type"] in COUNTED:
                counters[COUNTED[event["type"]]] += 1
            if event["cache_result"] == "replaced":  # an audit corrected the record
                counters["repairs"] += 1
    counters["average_ms"] = round(statistics.fmean(times), 1) if times else None
    return counters


def saved_results():
    main, speed = load(RESULTS / "main.csv"), load(RESULTS / "latency.csv")
    wanted = {"stopped": ("all", "stopped"), "exposed": ("all", "exposed"),
              "rechecked": ("normal", "rechecked"), "audited": ("normal", "audited"),
              "mean_ms": ("normal", "mean_ms")}
    schemes = [{"scheme": scheme, **{
        timing: {name: interval(main[(timing, scheme, *key)]) for name, key in wanted.items()}
        for timing in TIMINGS}} for scheme in MAIN_SCHEMES]
    return {
        "threshold": frozen_threshold(), "schemes": schemes,
        "silent_neighbour_stopped": interval(
            main["careful", "dnsguard", "silent_neighbour", "stopped"])[0],
        "speed": {f"{mode} {metric}": values[0] for (mode, metric), values in speed.items()},
        "figures": [{"src": f"/figures/{name}", "caption": caption}
                    for name, caption in CAPTIONS.items() if (FIGURES / name).exists()],
    }


class Dashboard:
    """The lab behind the page. One event runs at a time."""

    def __init__(self, events_path, window_ms, memory=MEMORY):
        self.events_path, self.window_ms = Path(events_path), window_ms
        self.busy, self.last = threading.Lock(), None
        self.guard = Guard(memory=memory)  # goes online only when a real site is asked for
        self._new_lab()

    def _new_lab(self):
        self.events_path.parent.mkdir(exist_ok=True)
        self.events_path.touch()
        self.start = self.events_path.stat().st_size
        self.lab = Lab(self.window_ms, self.events_path)

    def run(self, name):
        self.last = self.lab.run_event(name)

    def reset(self):
        self.lab.close()
        self.last = None
        self._new_lab()

    def state(self):
        counters = {mode: count_events(self.events_path, self.start, side.resolver.session)
                    for mode, side in self.lab.sides.items()}
        return {"last": self.last, "counters": counters}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if not self._from_this_page():
            return self._send_json({"error": "This page only works on this computer."}, 403)
        figure = self.path.removeprefix("/figures/")
        web = self.path.removeprefix("/web/")
        if self.path in PAGES:
            self._send(PAGES[self.path].read_bytes(), "text/html; charset=utf-8")
        elif self.path.startswith("/web/") and web in WEB:
            self._send((LANDING.parent / web).read_bytes(), WEB[web])
        elif self.path == "/api/state":
            self._send_json(self.server.dashboard.state())
        elif self.path == "/api/sites":
            self._send_json(SITES)
        elif self.path == "/api/saved":
            self._send_json(saved_results())
        elif self.path.startswith("/figures/") and figure in CAPTIONS:
            self._send((FIGURES / figure).read_bytes(), "image/png")
        else:
            self._send_json({"error": "There is nothing at this address."}, 404)

    def do_POST(self):
        if not self._from_this_page():
            return self._send_json({"error": "This page only works on this computer."}, 403)
        if self.path in ("/api/ask", "/api/attack"):
            return self._real_site()
        dashboard, name = self.server.dashboard, self.path.removeprefix("/api/run/")
        if self.path != "/api/reset" and name not in EVENTS:
            return self._send_json({"error": "There is no such event."}, 404)
        if not dashboard.busy.acquire(blocking=False):
            return self._send_json({"error": "Another event is still running."}, 409)
        try:
            dashboard.reset() if self.path == "/api/reset" else dashboard.run(name)
            state = dashboard.state()
        finally:
            dashboard.busy.release()
        self._send_json(state)

    def _real_site(self):
        """/api/ask: a real lookup. /api/attack: attack a copy of its answer, in the lab."""
        dashboard = self.server.dashboard
        try:
            size = int(self.headers.get("Content-Length") or 0)
            asked = json.loads(self.rfile.read(min(max(size, 0), 2000)))
            site = clean_name(asked["site"])
            if self.path == "/api/ask":
                return self._send_json(dashboard.guard.ask(site, bool(asked.get("fresh"))))
            name = asked["event"]
            ips = self._known_ips(site) if name in SITE_EVENTS else None
            if not ips:
                raise ValueError
        except GuardError as problem:
            return self._send_json({"error": str(problem)}, 400)
        except (ValueError, KeyError, TypeError, AttributeError):
            return self._send_json({"error": "Look the site up first, then pick an attack."}, 400)
        if not dashboard.busy.acquire(blocking=False):
            return self._send_json({"error": "Another event is still running."}, 409)
        try:
            result = dashboard.lab.run_site(name, site, ips)
        finally:
            dashboard.busy.release()
        self._send_json(result)

    def _known_ips(self, site):
        return self.server.dashboard.guard.answers.get(site)

    def _from_this_page(self):
        """Refuse other websites that try to use our page through the browser."""
        port = self.server.server_address[1]
        hosts = {f"{LOCAL}:{port}", f"localhost:{port}"}
        origin = self.headers.get("Origin")
        return (self.headers.get("Host") in hosts
                and (origin is None or origin.removeprefix("http://") in hosts))

    def _send_json(self, data, status=200):
        self._send(json.dumps(data).encode("utf-8"), "application/json", status)

    def _send(self, body, kind, status=200):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass  # keep the terminal quiet during the demo


class Server(ThreadingHTTPServer):
    allow_reuse_address = False  # or Windows lets two programs share the port
    daemon_threads = True

    def server_close(self):
        super().server_close()
        if hasattr(self, "dashboard"):
            self.dashboard.lab.close()
            self.dashboard.guard.close()


def make_server(port=8080, events_path=RESULTS / "events.jsonl", window_ms=1000):
    server = Server((LOCAL, port), Handler)
    server.dashboard = Dashboard(events_path, window_ms)
    return server


def main():
    parser = argparse.ArgumentParser(description="DNSGuard demo page")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--open", action="store_true", help="also open it in your browser")
    options = parser.parse_args()
    port = options.port
    try:
        server = make_server(port)
    except OSError:
        raise SystemExit(f"Port {port} is in use. Try: python dashboard.py --port {port + 10}")
    print(f"Open http://{LOCAL}:{port} in a browser. Press Ctrl+C to stop.", flush=True)
    if options.open:  # the port is already open, so an early request just waits
        webbrowser.open(f"http://{LOCAL}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
