import json
import re
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboard
from dnsguard.scenarios import EVENTS


class Dashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.events = Path(cls.folder.name) / "events.jsonl"
        old = {"session": "old", "site": "shop.test", "type": "lookup", "elapsed_ms": 9999,
               "rejected": 50}
        cls.events.write_text(json.dumps(old) + "\n", encoding="utf-8")
        cls.server = dashboard.make_server(port=0, events_path=cls.events, window_ms=300)
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.folder.cleanup()

    def ask(self, path, method="GET", headers=None):
        request = Request(self.url + path, method=method, headers=headers or {})
        with urlopen(request, timeout=20) as reply:
            return reply.read()

    def json(self, path, method="GET"):
        return json.loads(self.ask(path, method))

    def status(self, *args, **kwargs):
        with self.assertRaises(HTTPError) as caught:
            self.ask(*args, **kwargs)
        caught.exception.close()
        return caught.exception.code

    def test_run_counts_and_reset(self):
        self.json("/api/reset", "POST")
        empty = self.json("/api/state")
        self.assertIsNone(empty["last"])
        self.assertEqual(empty["counters"]["guard"]["lookups"], 0)
        self.assertIsNone(empty["counters"]["guard"]["average_ms"])

        state = self.json("/api/run/flood", "POST")
        self.assertEqual(state["last"]["sides"]["off"]["label"], "FORGED")
        self.assertEqual(state["last"]["sides"]["guard"]["label"], "REAL")
        guard = state["counters"]["guard"]
        self.assertEqual((guard["lookups"], guard["rechecked"]), (1, 1))
        self.assertGreaterEqual(guard["rejected"], 90)
        self.assertLess(guard["average_ms"], 5000)
        self.assertEqual(self.json("/api/state"), state)

        state = self.json("/api/run/neighbour", "POST")
        self.assertEqual(state["counters"]["guard"]["held"], 1)
        self.assertEqual(state["counters"]["guard"]["conflicts"], 1)
        state = self.json("/api/run/silent_new_site", "POST")  # the audit replaces the record
        self.assertEqual((state["counters"]["guard"]["audited"], state["counters"]["guard"]["repairs"]), (1, 1))
        self.json("/api/reset", "POST")
        self.assertEqual(self.json("/api/state")["counters"]["off"]["lookups"], 0)

    def test_a_line_still_being_written_is_left_for_later(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            row = {"session": "s", "site": "a.test", "type": "lookup", "elapsed_ms": 10,
                   "rejected": 0, "cache_result": "none"}
            path.write_text(json.dumps(row) + "\n" + json.dumps(row)[:30], encoding="utf-8")
            self.assertEqual(dashboard.count_events(path, 0, "s")["lookups"], 1)

    def test_two_clicks_at_once(self):
        with self.server.dashboard.busy:
            self.assertEqual(self.status("/api/run/normal", "POST"), 409)

    def test_unknown_things_are_refused(self):
        self.assertEqual(self.status("/api/run/nothing", "POST"), 404)
        self.assertEqual(self.status("/figures/..%2Fdashboard.py"), 404)
        self.assertEqual(self.status("/figures/../dashboard.py"), 404)

    def test_other_websites_cannot_use_it(self):
        self.assertEqual(self.status("/api/state", headers={"Host": "evil.test"}), 403)
        self.assertEqual(self.status("/api/run/normal", "POST", {"Origin": "http://evil.test"}), 403)

    def test_only_this_computer(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_saved_results_come_from_the_files(self):
        saved = self.json("/api/saved")
        guard = next(row for row in saved["schemes"] if row["scheme"] == "dnsguard")
        self.assertAlmostEqual(guard["careful"]["stopped"][0], 83.9, delta=0.1)
        self.assertEqual(len(saved["figures"]), 5)
        for figure in saved["figures"]:
            self.assertTrue(self.ask(figure["src"]).startswith(b"\x89PNG"))
        self.assertNotIn("counters", saved)

    def test_page_works_offline_and_has_a_button_for_every_event(self):
        page = self.ask("/demo").decode("utf-8")
        self.assertEqual(re.findall(r"(?:https?:)?//[a-z]+\.[a-z]", page), [])
        for event in EVENTS:
            self.assertEqual(page.count(f'data-event="{event}"'), 1, event)

    def test_landing_page_loads_nothing_from_the_internet(self):
        page = self.ask("/").decode("utf-8")
        parts = re.findall(r'(?:src|<link[^>]*href)="([^"]+)"', page)
        self.assertIn("/web/landing.js", parts)
        for name in dashboard.WEB:
            text = self.ask(f"/web/{name}")
            if not name.endswith(".woff2"):
                self.assertNotRegex(text.decode("utf-8"), r"""(?:url\(|from |import\(|fetch\()["']?https?:""")
        for part in parts:
            self.assertTrue(part.startswith(("/web/", "data:")), part)

    def test_landing_buttons_are_real_events(self):
        page = self.ask("/").decode("utf-8")
        names = re.findall(r'data-event="([^"]+)"', page)
        self.assertEqual(len(names), 6)
        self.assertTrue(set(names) <= set(EVENTS))

    def test_only_listed_web_files_are_served(self):
        self.assertEqual(self.status("/web/index.html"), 404)
        self.assertEqual(self.status("/web/../dashboard.py"), 404)

    def test_a_busy_port_is_reported(self):
        with self.assertRaises(OSError):
            dashboard.make_server(self.server.server_address[1], self.events, 300)


if __name__ == "__main__":
    unittest.main()
