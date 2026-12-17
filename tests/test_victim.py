import tempfile
import time
import unittest
from pathlib import Path

from labkit.dnsclient import DnsAnswer
from labkit.schedule import Event
from labkit.victim import Config, Victim, find_aws_key, find_url_decoy, sigv4_header


class VictimTests(unittest.TestCase):
    def test_config_from_env(self) -> None:
        cfg = Config.from_env(
            {
                "BEACON_INTERVAL": "5",
                "BEACON_JITTER": "0.3",
                "LAB_SEED": "random",
                "RUN_SECONDS": "60",
                "LAB_DNS_PORT": "5354",
            }
        )
        self.assertEqual(cfg.schedule.beacon_interval, 5.0)
        self.assertEqual(cfg.schedule.beacon_jitter, 0.3)
        self.assertIsNone(cfg.seed)
        self.assertEqual(cfg.run_seconds, 60.0)
        self.assertEqual(cfg.dns_port, 5354)
        with self.assertRaises(ValueError):
            Config.from_env({"BEACON_JITTER": "2"})

    def test_decoy_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self.assertIsNone(find_url_decoy(d))
            (d / "shares").mkdir()
            (d / "shares" / "Q3 salaries.url").write_text(
                "[InternetShortcut]\r\nURL=http://tripwire.lab.internal:8088/t/abc123\r\n", encoding="utf-8"
            )
            (d / "aws").mkdir()
            (d / "aws" / "credentials").write_text(
                "[default]\naws_access_key_id = AKIAEXAMPLE0000000\n", encoding="utf-8"
            )
            self.assertEqual(find_url_decoy(d), "http://tripwire.lab.internal:8088/t/abc123")
            self.assertEqual(find_aws_key(d), "AKIAEXAMPLE0000000")

    def test_sigv4_header_carries_key(self) -> None:
        header = sigv4_header("AKIATEST", time.gmtime(0))
        self.assertTrue(header.startswith("AWS4-HMAC-SHA256 Credential=AKIATEST/19700101/"))

    def test_run_replays_schedule_without_network(self) -> None:
        seen: list[str] = []

        def fake_resolver(name: str) -> DnsAnswer:
            seen.append(name)
            return DnsAnswer(rcode=3)  # NXDOMAIN: nothing gets fetched

        clock = [0.0]

        def sleep(seconds: float) -> None:
            clock[0] += seconds

        cfg = Config(start_delay=0, run_seconds=30, decoy_dir=Path(tempfile.gettempdir()) / "no-such-dir")
        Victim(cfg, resolver=fake_resolver).run(sleep=sleep, clock=lambda: clock[0])
        self.assertIn("cdn-sync.lab.internal", seen)
        self.assertLessEqual(clock[0], 31)

    def test_unknown_event_is_harmless(self) -> None:
        Victim(Config(), resolver=lambda n: DnsAnswer(rcode=0)).handle(Event(0, "nope"))


if __name__ == "__main__":
    unittest.main()
