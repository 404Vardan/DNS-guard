import threading
import unittest
from pathlib import Path

from dnsguard.cache import Cache

ROOT = Path(__file__).parent.parent / "dnsguard"


class CacheTest(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.cache = Cache(clock=lambda: self.now)

    def put(self, ip="10.1.0.1", ttl=60, state="unverified", version=None):
        version = version or self.cache.new_version("a.test")
        return self.cache.write("a.test", (ip,), ttl, state, version)

    def test_entries_expire(self):
        self.put(ttl=60)
        self.now = 59.9
        self.assertEqual(self.cache.get("a.test").ips, ("10.1.0.1",))
        self.now = 60
        self.assertIsNone(self.cache.get("a.test"))
        self.assertEqual(self.cache.view(), {})

    def test_older_lookup_cannot_overwrite_or_remove_newer_entry(self):
        old, new = self.cache.new_version("a.test"), self.cache.new_version("a.test")
        self.assertTrue(self.put("10.2.0.1", version=new))
        self.assertFalse(self.put("10.66.0.1", version=old))
        self.assertFalse(self.cache.remove("a.test", old))
        self.assertEqual(self.cache.get("a.test").ips, ("10.2.0.1",))

    def test_old_lookup_cannot_return_after_a_removal(self):
        old, new = self.cache.new_version("a.test"), self.cache.new_version("a.test")
        self.put(version=new)
        self.assertTrue(self.cache.remove("a.test", new))
        self.assertFalse(self.put("10.66.0.1", version=old))
        self.assertIsNone(self.cache.get("a.test"))

    def test_tcp_answer_is_not_replaced_by_a_weaker_one(self):
        version = self.cache.new_version("a.test")
        self.put("10.1.0.1", version=version)
        self.assertTrue(self.put("10.2.0.1", state="verified", version=version))
        self.assertFalse(self.put("10.66.0.1", state="clean", version=version))
        self.assertEqual(self.cache.view()["a.test"]["state"], "verified")

    def test_marking_clean_keeps_the_expiry_time(self):
        version = self.cache.new_version("a.test")
        self.put(ttl=60, version=version)
        self.now = 10
        self.assertTrue(self.cache.mark_clean("a.test", version))
        self.assertEqual(self.cache.get("a.test").state, "clean")
        self.now = 60
        self.assertIsNone(self.cache.get("a.test"))

    def test_only_write_puts_entries_in(self):
        lines = [line for path in ROOT.glob("*.py")
                 for line in path.read_text(encoding="utf-8").splitlines()]
        # Reading and removing are fine. Everything else that touches _entries is a write.
        harmless = ("_entries = {}", "_entries.get(", "_entries.pop(", "del self._entries[",
                    "list(self._entries)")
        writes = [line for line in lines if "_entries" in line
                  and not any(word in line for word in harmless)]
        self.assertEqual(len(writes), 1, writes)
        others = [p for p in ROOT.glob("*.py") if p.name != "cache.py"]
        self.assertFalse(any("_entries" in p.read_text(encoding="utf-8") for p in others))

    def test_many_threads(self):
        def work(n):
            for _ in range(200):
                self.put(f"10.{n}.0.1")
                self.cache.view()
        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(self.cache.new_version("a.test"), 1601)


if __name__ == "__main__":
    unittest.main()
