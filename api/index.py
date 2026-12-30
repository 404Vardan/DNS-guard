"""The dashboard's /api/... addresses on Vercel. vercel.json serves the pages themselves.

The lab still runs on 127.0.0.1, inside Vercel's own container. Vercel may start several
containers, and each one has its own cache, history and counters.
"""
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dashboard import Dashboard, Handler  # noqa: E402

FOLDER = Path(tempfile.gettempdir()) / "dnsguard"  # the only place Vercel lets us write
starting, shared = threading.Lock(), []


def dashboard():
    with starting:
        if not shared:
            shared.append(Dashboard(FOLDER / "events.jsonl", 1000, FOLDER / "guard_memory.json"))
        return shared[0]


class handler(Handler, BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.server.dashboard = dashboard()

    def parse_request(self):
        if not super().parse_request():
            return False
        address = urlsplit(self.path)
        name = parse_qs(address.query).get("path")  # added by the rewrite in vercel.json
        self.path = "/api/" + name[0] if name else address.path
        return True

    def _from_this_page(self):
        """Refuse other websites that try to use our page through the browser."""
        origin = self.headers.get("Origin")
        ours = {self.headers.get("Host"), self.headers.get("X-Forwarded-Host")}
        return origin is None or urlsplit(origin).netloc in ours

    def _known_ips(self, site):
        """The lookup may have been answered by another container, so ask again if needed."""
        guard = self.server.dashboard.guard
        if site not in guard.answers:
            guard.ask(site)
        return guard.answers.get(site)
