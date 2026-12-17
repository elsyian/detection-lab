"""Collect what each tool saw and write ``lab-report.{json,md,html}``.

Sources (paths/URLs come from environment variables, see ``Settings``):

* Zeek ``conn.log``   -> ``beaconhunter scan --json`` (+ ``show`` for the top channel)
* Zeek ``dns.log``    -> query / NXDOMAIN counts
* sinkhole API        -> ``/api/summary`` (blocked names) and ``/api/alerts``
* tripwire alert log  -> JSON lines written by ``tripwire listen --log``
* Sigma rules         -> ``attack-bingo scan`` (HTML heatmap + Navigator layer)

Each verdict is computed by a small pure function so it can be unit-tested
and re-used by ``tests/check_lab.py`` in CI.
"""

from __future__ import annotations

import html
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .schedule import AD_DOMAINS

JSON = dict[str, Any]


@dataclass
class Settings:
    zeek_dir: Path = Path("/zeek")
    sinkhole_api: str = "http://10.66.0.53:8053"
    tripwire_alerts: Path = Path("/tripwire/tripwire-alerts.jsonl")
    rules_dir: Path = Path("/detections/sigma")
    report_dir: Path = Path("/reports")
    victim_ip: str = "10.66.0.10"
    c2_ip: str = "10.66.0.66"
    min_conns: int = 8

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        d = cls()
        return cls(
            zeek_dir=Path(env.get("ZEEK_DIR", str(d.zeek_dir))),
            sinkhole_api=env.get("SINKHOLE_API", d.sinkhole_api).rstrip("/"),
            tripwire_alerts=Path(env.get("TRIPWIRE_ALERTS", str(d.tripwire_alerts))),
            rules_dir=Path(env.get("RULES_DIR", str(d.rules_dir))),
            report_dir=Path(env.get("REPORT_DIR", str(d.report_dir))),
            victim_ip=env.get("VICTIM_IP", d.victim_ip),
            c2_ip=env.get("C2_IP", d.c2_ip),
            min_conns=int(env.get("MIN_CONNS", str(d.min_conns))),
        )


# ------------------------------------------------------------------ parsing


def parse_zeek_tsv(lines: Iterable[str]) -> list[dict[str, str]]:
    """Rows of a Zeek ASCII log as dicts keyed by the ``#fields`` header."""
    fields: list[str] = []
    rows: list[dict[str, str]] = []
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            continue
        if not fields:
            raise ValueError("Zeek log has no #fields header")
        rows.append(dict(zip(fields, line.split("\t"), strict=False)))
    return rows


def parse_jsonl(lines: Iterable[str]) -> list[JSON]:
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue  # a half-written last line while the listener is running
        if isinstance(obj, dict):
            out.append(obj)
    return out


# ------------------------------------------------------------------ verdicts


def beacon_verdict(scan: JSON, victim_ip: str, c2_ip: str) -> JSON:
    """Did beaconhunter rank victim -> c2 first, at HIGH severity?"""
    results = scan.get("results") or []
    top = results[0] if results else None
    c2_rank = next((i + 1 for i, r in enumerate(results) if r.get("src") == victim_ip and r.get("dst") == c2_ip), None)
    passed = bool(top and top.get("src") == victim_ip and top.get("dst") == c2_ip and top.get("severity") == "HIGH")
    return {
        "passed": passed,
        "top": top,
        "c2_rank": c2_rank,
        "channels_scored": scan.get("channels_scored", 0),
        "connections": scan.get("connections", 0),
    }


def sinkhole_verdict(summary: JSON, alerts: list[JSON], ad_domains: Iterable[str] = AD_DOMAINS) -> JSON:
    """Were the lab's ad domains blocked, and was at least one DGA-like name flagged?"""
    blocked = {row.get("qname", ""): int(row.get("n", 0)) for row in summary.get("top_blocked") or []}
    expected = sorted(set(ad_domains))
    blocked_ads = [d for d in expected if d in blocked]
    dga_alerts = [a for a in alerts if "entropy" in str(a.get("kind", ""))]
    burst_alerts = [a for a in alerts if "burst" in str(a.get("kind", ""))]
    return {
        "passed": bool(blocked_ads) and bool(dga_alerts),
        "ads_blocked": blocked_ads,
        "ads_expected": expected,
        "blocked_counts": blocked,
        "dga_alerts": len(dga_alerts),
        "burst_alerts": len(burst_alerts),
        "example_alert": dga_alerts[0] if dga_alerts else None,
        "total_queries": summary.get("total", 0),
        "blocked_queries": summary.get("blocked", 0),
    }


def tripwire_verdict(events: list[JSON]) -> JSON:
    kinds = Counter(str((e.get("token") or {}).get("kind", "?")) for e in events)
    return {
        "passed": bool(events),
        "hits": len(events),
        "by_kind": dict(sorted(kinds.items())),
        "events": [
            {
                "ts": e.get("ts"),
                "kind": (e.get("token") or {}).get("kind"),
                "label": (e.get("token") or {}).get("label"),
                "source_ip": e.get("source_ip"),
                "request_path": e.get("request_path"),
                "detail": e.get("detail"),
            }
            for e in events
        ],
    }


def dns_overview(rows: list[dict[str, str]]) -> JSON:
    rcodes = Counter(r.get("rcode_name", "-") for r in rows)
    return {"queries": len(rows), "by_rcode": dict(sorted(rcodes.items()))}


# ------------------------------------------------------------------ rendering

_TICK = {True: "PASS", False: "FAIL"}


def render_markdown(report: JSON) -> str:
    b, s, t = report["beacon"], report["sinkhole"], report["tripwire"]
    top = b.get("top") or {}
    lines = [
        "# detection-lab report",
        "",
        f"Generated {report['generated_at']} - every alert below comes from simulated, benign lab traffic.",
        "",
        "| Scenario | Tool | Result | Evidence |",
        "|---|---|---|---|",
        f"| C2 beaconing (T1071.001) | beaconhunter | {_TICK[b['passed']]} | top channel "
        f"`{top.get('src', '-')} -> {top.get('dst', '-')}:{top.get('port', '-')}` score "
        f"{top.get('score', '-')} ({top.get('severity', '-')}) |",
        f"| Ad / tracker lookups | sinkhole blocklist | {_TICK[bool(s['ads_blocked'])]} | "
        f"{len(s['ads_blocked'])}/{len(s['ads_expected'])} lab ad domains blocked |",
        f"| DGA lookups (T1568.002) | sinkhole detector | {_TICK[s['dga_alerts'] > 0]} | "
        f"{s['dga_alerts']} high-entropy alerts, {s['burst_alerts']} burst alerts |",
        f"| Decoy access (T1083 / T1552.001) | tripwire | {_TICK[t['passed']]} | "
        f"{t['hits']} hit(s): {', '.join(f'{k}={v}' for k, v in t['by_kind'].items()) or 'none'} |",
        "",
        "## Beaconing (beaconhunter on Zeek conn.log)",
        "",
        f"{b['connections']} connections, {b['channels_scored']} channels scored.",
        "",
        "| # | Channel | Score | Severity | Conns | Period | Jitter |",
        "|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(report.get("beacon_results", [])[:10], 1):
        lines.append(
            f"| {i} | `{r['src']} -> {r['dst']}:{r['port']}` | {r['score']} | {r['severity']} | "
            f"{r['conn_count']} | {r['period']:.1f}s | {100 * r['jitter']:.0f}% |"
        )
    if report.get("beacon_detail"):
        lines += ["", "```text", report["beacon_detail"].rstrip(), "```"]
    lines += [
        "",
        "## DNS (sinkhole + Zeek dns.log)",
        "",
        f"sinkhole answered {s['total_queries']} queries and blocked {s['blocked_queries']}. "
        f"Zeek logged {report['zeek_dns']['queries']} DNS transactions "
        f"({', '.join(f'{k}={v}' for k, v in report['zeek_dns']['by_rcode'].items()) or 'none'}).",
        "",
        "| Blocked name | Count |",
        "|---|---|",
    ]
    lines += [f"| `{name}` | {n} |" for name, n in s["blocked_counts"].items()] or ["| (none) | |"]
    if s.get("example_alert"):
        a = s["example_alert"]
        lines += ["", f"Example detector alert: `{a.get('qname')}` [{a.get('kind')}] - {a.get('detail')}"]
    lines += [
        "",
        "## Honeytokens (tripwire)",
        "",
        "| Time (UTC) | Token | Source | Request | Detail |",
        "|---|---|---|---|---|",
    ]
    lines += [
        f"| {e['ts']} | {e['kind']}: {e['label']} | {e['source_ip']} | `{e['request_path']}` | {e['detail']} |"
        for e in t["events"]
    ] or ["| (none) | | | | |"]
    lines += [
        "",
        "## ATT&CK coverage of detections/sigma (attack-bingo)",
        "",
        "```text",
        report.get("attack_bingo", "").rstrip() or "(not run)",
        "```",
        "",
    ]
    errors = report.get("errors") or []
    if errors:
        lines += ["## Collection errors", ""] + [f"- {e}" for e in errors] + [""]
    return "\n".join(lines)


def render_html(report: JSON, markdown: str) -> str:
    """A self-contained HTML page: a status banner plus the Markdown report, preformatted."""
    ok = all(report[k]["passed"] for k in ("beacon", "sinkhole", "tripwire"))
    colour = "#1a7f37" if ok else "#cf222e"
    banner = "All lab detections fired" if ok else "Some lab detections did not fire"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>detection-lab report</title><style>"
        "body{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem}"
        f".banner{{padding:.8rem 1rem;border-radius:6px;color:#fff;background:{colour}}}"
        "pre{background:#f6f8fa;padding:1rem;overflow-x:auto;border-radius:6px;white-space:pre-wrap}"
        "</style></head><body>"
        f"<div class='banner'><strong>{banner}</strong> - generated "
        f"{html.escape(report['generated_at'])}</div>"
        "<p>ATT&amp;CK heatmap: <a href='attack-coverage.html'>attack-coverage.html</a></p>"
        f"<pre>{html.escape(markdown)}</pre></body></html>\n"
    )


# ------------------------------------------------------------------ collection


def _http_json(url: str, timeout: float = 10.0) -> Any:
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"refusing non-HTTP URL {url!r}")
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - scheme checked above
        return json.load(resp)


def _run(argv: list[str]) -> str:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=300, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"{' '.join(argv[:2])} exited {proc.returncode}: {proc.stderr.strip()[:500]}")
    return proc.stdout


def collect(cfg: Settings) -> JSON:
    errors: list[str] = []
    conn_log = cfg.zeek_dir / "conn.log"
    scan: JSON = {"results": []}
    detail = ""
    try:
        scan = json.loads(
            _run(["beaconhunter", "scan", str(conn_log), "--json", "--top", "15", "--min-conns", str(cfg.min_conns)])
        )
        top = (scan.get("results") or [None])[0]
        if top:
            detail = _run(["beaconhunter", "show", str(conn_log), top["src"], top["dst"], "--port", str(top["port"])])
    except (OSError, RuntimeError, ValueError) as exc:
        errors.append(f"beaconhunter: {exc}")

    summary: JSON = {}
    alerts: list[JSON] = []
    try:
        summary = _http_json(f"{cfg.sinkhole_api}/api/summary?minutes=1440")
        alerts = _http_json(f"{cfg.sinkhole_api}/api/alerts?limit=500")
    except (OSError, ValueError, urllib.error.URLError) as exc:
        errors.append(f"sinkhole API: {exc}")

    events: list[JSON] = []
    try:
        events = parse_jsonl(cfg.tripwire_alerts.read_text(encoding="utf-8").splitlines())
    except FileNotFoundError:
        pass  # no hits yet: the listener only creates the log on the first alert
    except OSError as exc:
        errors.append(f"tripwire log: {exc}")

    dns_rows: list[dict[str, str]] = []
    try:
        dns_rows = parse_zeek_tsv((cfg.zeek_dir / "dns.log").read_text(encoding="utf-8").splitlines())
    except (OSError, ValueError) as exc:
        errors.append(f"zeek dns.log: {exc}")

    bingo = ""
    try:
        cfg.report_dir.mkdir(parents=True, exist_ok=True)
        bingo = _run(
            [
                "attack-bingo",
                "scan",
                str(cfg.rules_dir),
                "--no-color",
                "--title",
                "detection-lab Sigma rules",
                "--html",
                str(cfg.report_dir / "attack-coverage.html"),
                "--navigator",
                str(cfg.report_dir / "attack-layer.json"),
            ]
        )
    except (OSError, RuntimeError) as exc:
        errors.append(f"attack-bingo: {exc}")

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "beacon": beacon_verdict(scan, cfg.victim_ip, cfg.c2_ip),
        "beacon_results": scan.get("results") or [],
        "beacon_detail": detail,
        "sinkhole": sinkhole_verdict(summary, alerts),
        "tripwire": tripwire_verdict(events),
        "zeek_dns": dns_overview(dns_rows),
        "attack_bingo": bingo,
        "errors": errors,
    }


def write_reports(report: JSON, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md = render_markdown(report)
    paths = [out_dir / "lab-report.json", out_dir / "lab-report.md", out_dir / "lab-report.html"]
    paths[0].write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    paths[1].write_text(md, encoding="utf-8")
    paths[2].write_text(render_html(report, md), encoding="utf-8")
    return paths


def main() -> int:
    cfg = Settings.from_env()
    report = collect(cfg)
    for path in write_reports(report, cfg.report_dir):
        print(f"wrote {path}")
    for key in ("beacon", "sinkhole", "tripwire"):
        print(f"  {key:<9} {_TICK[report[key]['passed']]}")
    for err in report["errors"]:
        print(f"  warning: {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
