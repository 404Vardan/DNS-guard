"""Run every test file, a few at a time, each in its own process."""
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def run(name):
    command = [sys.executable, "-m", "unittest", f"tests.{name}"]
    return name, subprocess.run(command, capture_output=True, text=True)


def main():
    names = sorted(path.stem for path in Path("tests").glob("test_*.py"))
    # Some tests measure time, so leave cores free instead of using them all.
    workers = max(1, min(4, (os.cpu_count() or 2) // 2))
    failed = 0
    with ThreadPoolExecutor(workers) as pool:
        for name, done in pool.map(run, names):
            lines = done.stderr.strip().splitlines()
            summary = next((line for line in lines if line.startswith("Ran ")), "did not run")
            print(f"{'ok  ' if done.returncode == 0 else 'FAIL'} {name:<18} {summary}")
            if done.returncode:
                failed += 1
                print(done.stderr)
    print("ALL PASSED" if not failed else f"{failed} test file(s) FAILED")
    return 1 if failed else 0


if __name__ == "__main__":
    os.chdir(Path(__file__).parent)
    sys.exit(main())
