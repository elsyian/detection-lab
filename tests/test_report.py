import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from labkit.report import (
    Settings,
    beacon_verdict,
    dns_overview,
    parse_jsonl,
    parse_zeek_tsv,
    render_html,
    render_markdown,
    sinkhole_verdict,
    tripwire_verdict,
    write_reports,
)
from labkit.schedule import AD_DOMAINS
from tests.check_lab import check

ZEEK_DNS = """#separator \\x09
#set_separator\t,
#fields\tts\tuid\tid.orig_h\tquery\trcode_name
#types\ttime\tstring\taddr\tstring\tstring
1797500000.1\tC1\t10.66.0.10\tcdn-sync.lab.internal\tNOERROR
1797500001.2\tC2\t10.66.0.10\tk3v9q0x7m2p1z8w4r6tb.top\tNXDOMAIN
1797500002.3\tC3\t10.66.0.10\tads.doubleclick.net\tNOERROR
#close\t2026-12-17-12-00-00
"""


def beacon(dst: str, score: float, severity: str, port: int = 8080) -> dict[str, Any]:
    return {
        "src": "10.66.0.10",
        "dst": dst,
        "port": port,
        "score": score,
        "severity": severity,
        "conn_count": 22,
        "period": 9.4,
        "jitter": 0.1,
    }


def sample_report() -> dict[str, Any]:
    scan = {
        "connections": 160,
        "channels_scored": 3,
        "results": [beacon("10.66.0.66", 89.4, "HIGH"), beacon("10.66.0.53", 38.7, "LOW", 53)],
    }
    summary = {"total": 120, "blocked": 12, "top_blocked": [{"qname": d, "n": 2} for d in AD_DOMAINS]}
    alerts = [
        {"qname": "k3v9q0x7m2p1z8w4r6tb.top", "kind": "entropy+tld", "detail": "high entropy"},
        {"qname": "x.top", "kind": "burst", "detail": "25 never-seen domains"},
    ]
    events = [
        {
            "ts": "2026-12-17T12:01:30Z",
            "token": {"kind": "url", "label": "lab: finance share"},
            "source_ip": "10.66.0.10",
            "request_path": "/t/abc",
            "detail": "beacon fetched",
        }
    ]
    return {
        "generated_at": "2026-12-17T12:05:00Z",
        "beacon": beacon_verdict(scan, "10.66.0.10", "10.66.0.66"),
        "beacon_results": scan["results"],
        "beacon_detail": "channel detail",
        "sinkhole": sinkhole_verdict(summary, alerts),
        "tripwire": tripwire_verdict(events),
        "zeek_dns": dns_overview(parse_zeek_tsv(ZEEK_DNS.splitlines())),
        "attack_bingo": "4 techniques covered",
        "errors": [],
    }


class ParsingTests(unittest.TestCase):
    def test_zeek_tsv(self) -> None:
        rows = parse_zeek_tsv(ZEEK_DNS.splitlines())
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1]["query"], "k3v9q0x7m2p1z8w4r6tb.top")
        self.assertEqual(dns_overview(rows), {"queries": 3, "by_rcode": {"NOERROR": 2, "NXDOMAIN": 1}})
        with self.assertRaises(ValueError):
            parse_zeek_tsv(["1\t2\t3"])

    def test_jsonl_tolerates_partial_last_line(self) -> None:
        events = parse_jsonl(['{"a": 1}', "", '{"b": 2', "[1, 2]"])
        self.assertEqual(events, [{"a": 1}])

    def test_settings_from_env(self) -> None:
        s = Settings.from_env({"SINKHOLE_API": "http://x:1/", "MIN_CONNS": "6", "ZEEK_DIR": "/z"})
        self.assertEqual((s.sinkhole_api, s.min_conns, s.zeek_dir), ("http://x:1", 6, Path("/z")))


class VerdictTests(unittest.TestCase):
    def test_beacon_pass_and_fail(self) -> None:
        ok = beacon_verdict({"results": [beacon("10.66.0.66", 90, "HIGH")]}, "10.66.0.10", "10.66.0.66")
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["c2_rank"], 1)
        medium = beacon_verdict({"results": [beacon("10.66.0.66", 70, "MEDIUM")]}, "10.66.0.10", "10.66.0.66")
        self.assertFalse(medium["passed"])
        second = beacon_verdict(
            {"results": [beacon("10.66.0.80", 95, "HIGH"), beacon("10.66.0.66", 90, "HIGH")]},
            "10.66.0.10",
            "10.66.0.66",
        )
        self.assertFalse(second["passed"])
        self.assertEqual(second["c2_rank"], 2)
        self.assertFalse(beacon_verdict({}, "a", "b")["passed"])

    def test_sinkhole(self) -> None:
        v = sinkhole_verdict({"top_blocked": [{"qname": "ads.doubleclick.net", "n": 3}]}, [{"kind": "entropy+tld"}])
        self.assertTrue(v["passed"])
        self.assertEqual(v["ads_blocked"], ["ads.doubleclick.net"])
        self.assertFalse(sinkhole_verdict({"top_blocked": []}, [{"kind": "entropy"}])["passed"])
        self.assertFalse(sinkhole_verdict({"top_blocked": [{"qname": "ib.adnxs.com", "n": 1}]}, [])["passed"])

    def test_tripwire(self) -> None:
        self.assertFalse(tripwire_verdict([])["passed"])
        v = tripwire_verdict([{"token": {"kind": "url"}}, {"token": {"kind": "aws-creds"}}])
        self.assertEqual(v["by_kind"], {"aws-creds": 1, "url": 1})


class RenderingTests(unittest.TestCase):
    def test_markdown_and_html(self) -> None:
        report = sample_report()
        md = render_markdown(report)
        self.assertIn("| C2 beaconing (T1071.001) | beaconhunter | PASS |", md)
        self.assertIn("`ads.doubleclick.net`", md)
        page = render_html(report, md + "<script>")
        self.assertIn("All lab detections fired", page)
        self.assertNotIn("<script>", page)

    def test_write_reports_and_ci_check(self) -> None:
        report = sample_report()
        self.assertEqual(check(report), [])
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_reports(report, Path(tmp))
            self.assertEqual([p.name for p in paths], ["lab-report.json", "lab-report.md", "lab-report.html"])
            self.assertEqual(check(json.loads(paths[0].read_text(encoding="utf-8"))), [])

    def test_ci_check_reports_each_failure(self) -> None:
        report = sample_report()
        report["beacon_results"] = [beacon("10.66.0.66", 70, "MEDIUM")]
        report["sinkhole"]["dga_alerts"] = 0
        report["tripwire"]["hits"] = 0
        failures = check(report)
        self.assertEqual(len(failures), 3)
        self.assertIn("MEDIUM", failures[0])


if __name__ == "__main__":
    unittest.main()
