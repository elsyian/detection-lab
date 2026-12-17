"""Traffic schedule for the victim: a lazy, time-ordered stream of events.

Kept free of I/O so it can be unit-tested and replayed: the same seed always
produces the same plan. Times are seconds from the start of the run.

Streams merged into one timeline:

* ``beacon``  - the implant checking in to the "C2" every ``beacon_interval``
  seconds, +/- ``beacon_jitter`` (a fraction, 0.15 = 15%).
* ``browse``  - a user opening intranet pages; exponential (Poisson) gaps.
* ``ad``      - pages pulling in ad / tracker hostnames (the sinkhole blocks them).
* ``dga``     - a burst of random-looking names (a DGA hunting for its C2),
  then an occasional straggler.
* ``snoop``   - someone opening a decoy shortcut and trying decoy AWS keys,
  once each, part-way through the run.
"""

from __future__ import annotations

import heapq
import random
import string
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import count

BROWSE_SITES = (
    "intranet.lab.internal",
    "wiki.lab.internal",
    "git.lab.internal",
    "docs.lab.internal",
    "status.lab.internal",
    "mail.lab.internal",
)

# Ad / tracker hostnames. They are on the lab blocklist, so the queries are
# answered by the sinkhole and never leave the lab network.
AD_DOMAINS = (
    "ads.doubleclick.net",
    "pagead2.googlesyndication.com",
    "adservice.google.com",
    "pixel.adsafeprotected.com",
    "track.adform.net",
    "ib.adnxs.com",
)

DGA_TLDS = ("top", "xyz", "info", "biz")
DGA_ALPHABET = string.ascii_lowercase + string.digits


@dataclass(frozen=True)
class Event:
    """One thing the victim should do, ``at`` seconds after the run starts."""

    at: float
    kind: str
    target: str = ""


@dataclass(frozen=True)
class ScheduleSettings:
    beacon_interval: float = 10.0
    beacon_jitter: float = 0.15
    browse_mean: float = 6.0
    ad_mean: float = 20.0
    dga_burst_at: float = 60.0
    dga_burst_size: int = 30
    dga_burst_spacing: float = 0.25
    dga_trickle_mean: float = 90.0
    snoop_at: float = 90.0
    snoop_creds_delay: float = 20.0

    def validate(self) -> None:
        if self.beacon_interval <= 0:
            raise ValueError("beacon_interval must be positive")
        if not 0 <= self.beacon_jitter < 1:
            raise ValueError("beacon_jitter must be in [0, 1)")
        for name in ("browse_mean", "ad_mean", "dga_trickle_mean"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.dga_burst_size < 0:
            raise ValueError("dga_burst_size must be >= 0")


def jittered(rng: random.Random, interval: float, jitter: float) -> float:
    """``interval`` scaled by a uniform factor in [1 - jitter, 1 + jitter]."""
    return max(0.05, interval * (1.0 + rng.uniform(-jitter, jitter)))


def dga_name(rng: random.Random, length: int = 20) -> str:
    """A random-looking domain such as ``k3v9q0x7m2p1z8w4r6tb.top``."""
    label = "".join(rng.choice(DGA_ALPHABET) for _ in range(length))
    return f"{label}.{rng.choice(DGA_TLDS)}"


def _beacons(rng: random.Random, s: ScheduleSettings) -> Iterator[Event]:
    t = rng.uniform(0.5, 2.0)
    while True:
        yield Event(t, "beacon")
        t += jittered(rng, s.beacon_interval, s.beacon_jitter)


def _poisson(rng: random.Random, mean: float, kind: str, targets: tuple[str, ...]) -> Iterator[Event]:
    t = 0.0
    while True:
        t += rng.expovariate(1.0 / mean)
        yield Event(t, kind, rng.choice(targets))


def _dga(rng: random.Random, s: ScheduleSettings) -> Iterator[Event]:
    t = s.dga_burst_at
    for _ in range(s.dga_burst_size):
        yield Event(t, "dga", dga_name(rng))
        t += s.dga_burst_spacing
    while True:
        t += rng.expovariate(1.0 / s.dga_trickle_mean)
        yield Event(t, "dga", dga_name(rng))


def _snoop(s: ScheduleSettings) -> Iterator[Event]:
    yield Event(s.snoop_at, "snoop-url")
    yield Event(s.snoop_at + s.snoop_creds_delay, "snoop-creds")


def plan(settings: ScheduleSettings, seed: int | None = None) -> Iterator[Event]:
    """Infinite, time-ordered event stream. Each stream gets its own RNG so
    changing one knob (e.g. the beacon interval) doesn't reshuffle the others."""
    settings.validate()
    master = random.Random(seed)
    rngs = [random.Random(master.getrandbits(64)) for _ in range(4)]
    streams = [
        _beacons(rngs[0], settings),
        _poisson(rngs[1], settings.browse_mean, "browse", BROWSE_SITES),
        _poisson(rngs[2], settings.ad_mean, "ad", AD_DOMAINS),
        _dga(rngs[3], settings),
        _snoop(settings),
    ]
    tie = count()
    merged = heapq.merge(*((((e.at, next(tie)), e) for e in stream) for stream in streams))
    for _key, event in merged:
        yield event


def take_until(events: Iterator[Event], horizon: float) -> list[Event]:
    """Materialise events up to ``horizon`` seconds (for previews and tests)."""
    out = []
    for event in events:
        if event.at > horizon:
            break
        out.append(event)
    return out
