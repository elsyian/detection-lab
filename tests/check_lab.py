"""End-to-end assertions for CI: did every lab detection fire?

Usage: python tests/check_lab.py [reports/lab-report.json]

Exit 0 if beaconhunter ranked victim -> c2 as the top HIGH channel, the
sinkhole blocked the lab ad domains and flagged a DGA-like name, and
tripwire recorded at least one hit. Otherwise print what was missing and
exit 1. Stdlib only, so it runs on a bare CI runner.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

VICTIM_IP = "10.66.0.10"
C2_IP = "10.66.0.66"
C2_PORT = 8080


def check(report: dict[str, Any]) -> list[str]:
    """Return a list of human-readable failures (empty = all good)."""
    failures: list[str] = []

    results = report.get("beacon_results") or []
    top = results[0] if results else None
    if top is None:
        failures.append("beaconhunter scored no channels (is Zeek writing conn.log?)")
    elif (top.get("src"), top.get("dst"), top.get("port")) != (VICTIM_IP, C2_IP, C2_PORT):
        failures.append(
            f"top beaconhunter channel is {top.get('src')} -> {top.get('dst')}:{top.get('port')}, "
            f"expected {VICTIM_IP} -> {C2_IP}:{C2_PORT}"
        )
    elif top.get("severity") != "HIGH":
        failures.append(f"victim -> c2 ranked first but only {top.get('severity')} (score {top.get('score')})")

    sink = report.get("sinkhole") or {}
    expected = set(sink.get("ads_expected") or [])
    blocked = set(sink.get("ads_blocked") or [])
    if not blocked:
        failures.append("sinkhole blocked none of the lab ad domains")
    elif len(blocked) < max(1, len(expected) // 2):
        failures.append(f"sinkhole blocked only {sorted(blocked)} of {sorted(expected)}")
    if not sink.get("dga_alerts"):
        failures.append("sinkhole raised no high-entropy (DGA) alert")

    trip = report.get("tripwire") or {}
    if not trip.get("hits"):
        failures.append("tripwire recorded no honeytoken hits")

    return failures


def main(argv: list[str]) -> int:
    path = Path(argv[1] if len(argv) > 1 else "reports/lab-report.json")
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"check_lab: cannot read {path}: {exc}")
        return 1
    failures = check(report)
    for err in report.get("errors") or []:
        print(f"note: collection error: {err}")
    if failures:
        print("check_lab: FAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    top = report["beacon_results"][0]
    sink, trip = report["sinkhole"], report["tripwire"]
    print("check_lab: PASS")
    print(f"  beacon   {top['src']} -> {top['dst']}:{top['port']} score {top['score']} {top['severity']}")
    print(f"  sinkhole {len(sink['ads_blocked'])} ad domains blocked, {sink['dga_alerts']} DGA alerts")
    print(f"  tripwire {trip['hits']} hit(s) {trip['by_kind']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
