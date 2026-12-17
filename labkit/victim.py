"""The lab "victim": replays :mod:`labkit.schedule` against the lab services.

Everything it does is benign and stays on the isolated lab network:

* intranet browsing to the ``web`` container,
* lookups of ad hostnames (answered by the sinkhole, never forwarded),
* lookups of random DGA-looking names (NXDOMAIN from the lab's fake upstream),
* a jittered HTTP "check-in" to the ``c2`` container, which only ever returns
  a fixed JSON document,
* one read of each decoy planted by tripwire, followed by the request a
  snooping user (or script) would make with it.

Configuration comes from environment variables (see ``Config.from_env``).
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import random
import re
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .dnsclient import DnsAnswer, DNSError, resolve
from .schedule import Event, ScheduleSettings, plan

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) detection-lab-victim/0.1"


def _float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name, "").strip()
    return float(raw) if raw else default


@dataclass
class Config:
    dns_server: str = "10.66.0.53"
    dns_port: int = 53
    c2_host: str = "cdn-sync.lab.internal"
    c2_port: int = 8080
    c2_path: str = "/api/v1/checkin"
    web_port: int = 8080
    decoy_dir: Path = Path("/decoys")
    aws_endpoint: str = "http://tripwire.lab.internal:8088/aws/"
    start_delay: float = 15.0
    run_seconds: float = 0.0  # 0 = run until stopped
    seed: int | None = 42
    schedule: ScheduleSettings = field(default_factory=ScheduleSettings)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Config:
        env = os.environ if env is None else env
        seed_raw = env.get("LAB_SEED", "42").strip()
        schedule = ScheduleSettings(
            beacon_interval=_float(env, "BEACON_INTERVAL", 10.0),
            beacon_jitter=_float(env, "BEACON_JITTER", 0.15),
            browse_mean=_float(env, "BROWSE_MEAN", 6.0),
            ad_mean=_float(env, "AD_MEAN", 20.0),
            dga_burst_at=_float(env, "DGA_BURST_AT", 60.0),
            snoop_at=_float(env, "SNOOP_AT", 90.0),
        )
        schedule.validate()
        return cls(
            dns_server=env.get("LAB_DNS", cls.dns_server),
            dns_port=int(env.get("LAB_DNS_PORT", str(cls.dns_port))),
            c2_host=env.get("C2_HOST", cls.c2_host),
            c2_port=int(env.get("C2_PORT", str(cls.c2_port))),
            web_port=int(env.get("WEB_PORT", str(cls.web_port))),
            decoy_dir=Path(env.get("DECOY_DIR", str(cls.decoy_dir))),
            aws_endpoint=env.get("TRIPWIRE_AWS_ENDPOINT", cls.aws_endpoint),
            start_delay=_float(env, "START_DELAY", 15.0),
            run_seconds=_float(env, "RUN_SECONDS", 0.0),
            seed=None if seed_raw.lower() in ("", "random", "none") else int(seed_raw),
            schedule=schedule,
        )


def log(event_name: str, /, **fields: object) -> None:
    record = {"ts": round(time.time(), 3), "event": event_name, **fields}
    print(json.dumps(record, sort_keys=True), flush=True)


def http_get(
    ip: str, port: int, host: str, path: str, headers: Mapping[str, str] | None = None, timeout: float = 5.0
) -> tuple[int, int]:
    """GET ``path`` from ``ip``:``port`` with a ``Host`` header; returns (status, body bytes)."""
    conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        hdrs = {"Host": host, "User-Agent": USER_AGENT, "Connection": "close", **(headers or {})}
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, len(resp.read())
    finally:
        conn.close()


_URL_LINE = re.compile(r"^URL=(\S+)", re.MULTILINE)
_AWS_KEY_LINE = re.compile(r"^aws_access_key_id\s*=\s*(\S+)", re.MULTILINE)


def find_url_decoy(decoy_dir: Path) -> str | None:
    """Return the URL inside the first ``.url`` shortcut in ``decoy_dir``."""
    for path in sorted(decoy_dir.rglob("*.url")):
        m = _URL_LINE.search(path.read_text(encoding="utf-8", errors="replace"))
        if m:
            return m.group(1)
    return None


def find_aws_key(decoy_dir: Path) -> str | None:
    """Return the access key id from the first credentials-style file."""
    for path in sorted(decoy_dir.rglob("credentials")):
        m = _AWS_KEY_LINE.search(path.read_text(encoding="utf-8", errors="replace"))
        if m:
            return m.group(1)
    return None


def sigv4_header(key_id: str, when: time.struct_time) -> str:
    """An Authorization header shaped like AWS SigV4. The signature is a dummy;
    tripwire only needs the access key id to recognise its decoy."""
    day = time.strftime("%Y%m%d", when)
    return (
        f"AWS4-HMAC-SHA256 Credential={key_id}/{day}/eu-west-2/sts/aws4_request, "
        f"SignedHeaders=host;x-amz-date, Signature={'0' * 64}"
    )


class Victim:
    def __init__(self, cfg: Config, resolver: Callable[[str], DnsAnswer] | None = None) -> None:
        self.cfg = cfg
        self._rng = random.Random(cfg.seed)
        self._resolver = resolver or self._resolve

    def _resolve(self, name: str) -> DnsAnswer:
        return resolve(name, self.cfg.dns_server, self.cfg.dns_port, rng=self._rng)

    def lookup(self, name: str) -> DnsAnswer | None:
        try:
            return self._resolver(name)
        except (OSError, DNSError) as exc:
            log("dns-error", name=name, error=str(exc))
            return None

    def fetch(self, host: str, port: int, path: str, headers: Mapping[str, str] | None = None) -> None:
        answer = self.lookup(host)
        if answer is None or not answer.addresses or answer.sinkholed:
            log("unresolved", host=host, rcode=answer.rcode_name if answer else "error")
            return
        ip = answer.addresses[0]
        try:
            status, size = http_get(ip, port, host, path, headers)
            log("http", host=host, ip=ip, port=port, path=path, status=status, bytes=size)
        except OSError as exc:
            log("http-error", host=host, ip=ip, port=port, error=str(exc))

    def handle(self, event: Event) -> None:
        if event.kind == "beacon":
            self.fetch(self.cfg.c2_host, self.cfg.c2_port, self.cfg.c2_path)
        elif event.kind == "browse":
            self.fetch(event.target, self.cfg.web_port, "/")
        elif event.kind in ("ad", "dga"):
            answer = self.lookup(event.target)
            if answer is not None:
                log(
                    "dns",
                    kind=event.kind,
                    name=event.target,
                    rcode=answer.rcode_name,
                    addresses=answer.addresses,
                    sinkholed=answer.sinkholed,
                )
        elif event.kind == "snoop-url":
            url = find_url_decoy(self.cfg.decoy_dir)
            if url is None:
                log("snoop-skipped", reason="no .url decoy found", dir=str(self.cfg.decoy_dir))
                return
            parts = urlsplit(url)
            self.fetch(parts.hostname or "", parts.port or 80, parts.path or "/")
        elif event.kind == "snoop-creds":
            key = find_aws_key(self.cfg.decoy_dir)
            if key is None:
                log("snoop-skipped", reason="no credentials decoy found", dir=str(self.cfg.decoy_dir))
                return
            parts = urlsplit(self.cfg.aws_endpoint)
            header = {"Authorization": sigv4_header(key, time.gmtime())}
            self.fetch(parts.hostname or "", parts.port or 80, parts.path or "/", header)
        else:
            log("unknown-event", kind=event.kind)

    def run(self, sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> None:
        log(
            "start",
            config={
                "c2": f"{self.cfg.c2_host}:{self.cfg.c2_port}",
                "beacon_interval": self.cfg.schedule.beacon_interval,
                "beacon_jitter": self.cfg.schedule.beacon_jitter,
                "seed": self.cfg.seed,
                "start_delay": self.cfg.start_delay,
            },
        )
        sleep(self.cfg.start_delay)
        started = clock()
        for event in plan(self.cfg.schedule, self.cfg.seed):
            if self.cfg.run_seconds and event.at > self.cfg.run_seconds:
                break
            wait = started + event.at - clock()
            if wait > 0:
                sleep(wait)
            self.handle(event)
        log("done")


def main() -> int:
    try:
        cfg = Config.from_env()
    except ValueError as exc:
        print(f"victim: bad configuration: {exc}", file=sys.stderr)
        return 2
    with contextlib.suppress(KeyboardInterrupt):
        Victim(cfg).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
