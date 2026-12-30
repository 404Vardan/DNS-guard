"""Run every event on an unprotected resolver and on DNSGuard, side by side."""
from pathlib import Path

from dnsguard.scenarios import EVENTS, Lab

NAMES = {"off": "UNPROTECTED", "guard": "DNSGUARD"}


def cached_label(result, mode):
    rows = result["sides"][mode]["cache"]
    return next((r["label"] for r in rows if r["site"] == result["site"]), "nothing")


def show(result):
    print(f"\n=== {result['title']} ({result['site']}) ===")
    print(f"    {result['about']}")
    for mode, side in result["sides"].items():
        print(f"  {NAMES[mode]}")
        print(f"    user got    : {side['label']} {', '.join(side['ips'])} "
              f"from {side['source']} in {side['elapsed_ms']:.0f} ms")
        if side["score"] is not None:
            print(f"    score       : {side['score']:.2f} (threshold {side['threshold']}) "
                  f"-> {side['level'].replace('_', ' ')}")
        print(f"    reasons     : {'; '.join(side['reasons'])}")
        for event in side["log"]:
            if event["type"] != "lookup":
                print(f"    then        : {event['type']}: {event['action']} "
                      f"-> {event['cache_result']}")
        print(f"    final cache : {cached_label(result, mode)}")


def show_summary(results):
    print(f"\n{'':34}{'UNPROTECTED':^20}{'DNSGUARD':^20}")
    print(f"{'event':34}{'user':^10}{'cache':^10}{'user':^10}{'cache':^10}")
    for result in results:
        cells = "".join(f"{result['sides'][mode]['label']:^10}{cached_label(result, mode):^10}"
                        for mode in NAMES)
        print(f"{result['title']:34}{cells}")


def main():
    print("DNSGuard demo: real packets, on this computer only (127.0.0.1).")
    print("Each site starts with a made-up history of 20 lookups, except the new site.")
    lab = Lab(events_path=Path(__file__).parent / "results" / "events.jsonl")
    try:
        results = [lab.run_event(name) for name in EVENTS]
        for result in results:
            show(result)
        show_summary(results)
    finally:
        lab.close()


if __name__ == "__main__":
    main()
