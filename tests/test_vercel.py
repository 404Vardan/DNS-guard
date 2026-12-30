"""The version that runs on Vercel. No internet is needed here."""
import importlib.util
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).parent.parent


class Vercel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("vercel_api", ROOT / "api" / "index.py")
        cls.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.api)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.api.handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        for dashboard in cls.api.shared:
            dashboard.lab.close()

    def ask(self, path, body=None, origin="https://site.vercel.app"):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.server.server_port}{path}",
            None if body is None else json.dumps(body).encode(),
            {"Host": "site.vercel.app", "Origin": origin})
        try:
            with urllib.request.urlopen(request, timeout=20) as reply:
                return reply.status, json.load(reply)
        except urllib.error.HTTPError as reply:
            return reply.code, json.load(reply)

    def test_every_page_address_leads_to_a_file(self):
        rules = json.loads((ROOT / "vercel.json").read_text())["rewrites"]
        pages = {rule["source"]: rule["destination"] for rule in rules}
        for page in ("/", "/real", "/demo"):
            self.assertTrue((ROOT / pages[page].lstrip("/")).is_file(), page)

    def test_reads_the_address_with_and_without_the_rewrite(self):
        for path in ("/api/saved", "/api/index?path=saved", "/api/saved?path=saved"):
            status, saved = self.ask(path)
            self.assertEqual((status, saved["threshold"]), (200, 0.6), path)

    def test_an_attack_runs_in_the_lab(self):
        status, state = self.ask("/api/index?path=run/single", {})
        self.assertEqual(status, 200)
        self.assertEqual(state["last"]["sides"]["guard"]["label"], "REAL")

    def test_attacks_a_site_that_another_container_looked_up(self):
        guard = self.api.dashboard().guard
        guard.ask = lambda site: guard.answers.update({site: ["93.184.216.34"]})
        status, _ = self.ask("/api/attack", {"site": "example.com", "event": "single"})
        self.assertEqual(status, 200)

    def test_refuses_other_websites(self):
        self.assertEqual(self.ask("/api/saved", origin="https://other.example")[0], 403)


if __name__ == "__main__":
    unittest.main()
