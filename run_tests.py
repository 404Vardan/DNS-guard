"""Run every test class, a few at a time, each in its own process."""
import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def find_classes(suite):
    """Names such as tests.test_wire.RoundTrip, found the way unittest finds them."""
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from find_classes(item)
        elif isinstance(item, unittest.loader._FailedTest):
            yield item.id().split(".", 3)[-1]  # a file that cannot be imported
        else:
            yield f"{type(item).__module__}.{type(item).__name__}"


def run(name):
    command = [sys.executable, "-m", "unittest", name]
    return name, subprocess.run(command, capture_output=True, text=True)


def main():
    names = sorted(set(find_classes(unittest.defaultTestLoader.discover("tests", top_level_dir="."))))
    if not names:
        print("NO TESTS FOUND")
        return 1
    # Some tests measure time, so leave cores free instead of using them all.
    workers = max(1, min(6, (os.cpu_count() or 2) // 2))
    failed = 0
    with ThreadPoolExecutor(workers) as pool:
        for name, done in pool.map(run, names):
            lines = done.stderr.strip().splitlines()
            summary = next((line for line in lines if line.startswith("Ran ")), "did not run")
            skipped = lines and "skipped" in lines[-1]
            state = "FAIL" if done.returncode else "skip" if skipped else "ok  "
            print(f"{state} {name.removeprefix('tests.'):<34} {summary}")
            if done.returncode:
                failed += 1
                print(done.stderr)
    print("ALL PASSED" if not failed else f"{failed} test class(es) FAILED")
    return 1 if failed else 0


if __name__ == "__main__":
    os.chdir(Path(__file__).parent)
    sys.exit(main())
