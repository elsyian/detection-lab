import itertools
import random
import statistics
import unittest

from labkit.schedule import (
    AD_DOMAINS,
    BROWSE_SITES,
    ScheduleSettings,
    dga_name,
    jittered,
    plan,
    take_until,
)


class ScheduleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = ScheduleSettings()
        self.events = take_until(plan(self.settings, seed=42), 240.0)

    def test_time_ordered(self) -> None:
        times = [e.at for e in self.events]
        self.assertEqual(times, sorted(times))

    def test_reproducible(self) -> None:
        again = take_until(plan(self.settings, seed=42), 240.0)
        self.assertEqual(self.events, again)
        other = take_until(plan(self.settings, seed=7), 240.0)
        self.assertNotEqual(self.events, other)

    def test_beacon_interval_and_jitter(self) -> None:
        beacons = [e.at for e in self.events if e.kind == "beacon"]
        gaps = [b - a for a, b in itertools.pairwise(beacons)]
        self.assertGreaterEqual(len(beacons), 20)  # enough for beaconhunter's --min-conns
        lo = self.settings.beacon_interval * (1 - self.settings.beacon_jitter)
        hi = self.settings.beacon_interval * (1 + self.settings.beacon_jitter)
        self.assertTrue(all(lo - 1e-9 <= g <= hi + 1e-9 for g in gaps))
        self.assertAlmostEqual(statistics.mean(gaps), self.settings.beacon_interval, delta=1.0)
        self.assertGreater(statistics.pstdev(gaps), 0.1)  # really jittered, not a metronome

    def test_changing_beacon_does_not_reshuffle_others(self) -> None:
        faster = take_until(plan(ScheduleSettings(beacon_interval=5.0), seed=42), 240.0)
        self.assertEqual([e for e in self.events if e.kind != "beacon"],
                         [e for e in faster if e.kind != "beacon"])

    def test_noise_targets(self) -> None:
        kinds = {e.kind for e in self.events}
        self.assertTrue({"beacon", "browse", "ad", "dga", "snoop-url", "snoop-creds"} <= kinds)
        self.assertTrue(all(e.target in BROWSE_SITES for e in self.events if e.kind == "browse"))
        self.assertTrue(all(e.target in AD_DOMAINS for e in self.events if e.kind == "ad"))

    def test_dga_burst(self) -> None:
        burst = [e for e in self.events if e.kind == "dga" and e.at < 70]
        self.assertEqual(len(burst), self.settings.dga_burst_size)
        self.assertEqual(burst[0].at, self.settings.dga_burst_at)
        self.assertEqual(len({e.target for e in burst}), len(burst))

    def test_snoop_once(self) -> None:
        self.assertEqual([e.at for e in self.events if e.kind == "snoop-url"], [90.0])
        self.assertEqual([e.at for e in self.events if e.kind == "snoop-creds"], [110.0])

    def test_dga_name_shape(self) -> None:
        name = dga_name(random.Random(1))
        label, tld = name.split(".")
        self.assertEqual(len(label), 20)
        self.assertIn(tld, ("top", "xyz", "info", "biz"))

    def test_jitter_bounds_and_validation(self) -> None:
        rng = random.Random(3)
        values = [jittered(rng, 10.0, 0.2) for _ in range(500)]
        self.assertTrue(all(8.0 <= v <= 12.0 for v in values))
        with self.assertRaises(ValueError):
            ScheduleSettings(beacon_jitter=1.5).validate()
        with self.assertRaises(ValueError):
            ScheduleSettings(beacon_interval=0).validate()


if __name__ == "__main__":
    unittest.main()
