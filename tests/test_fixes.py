import contextlib
import datetime as dt
import io
import os
import tempfile
import unittest
from unittest import mock

from wirewatch import __main__ as cli
from wirewatch.features import window_rows
from wirewatch.rules import apply_rules
from wirewatch.simulate import Flow, write_csv

ME = "10.0.0.11"


def flow(ts, src=ME, dst="198.51.100.210", port=443):
    return Flow(ts, src, dst, port, "tcp", 300, 300, 8, 0.2)


def fired(flows):
    return any("T1071.001" in apply_rules(r) for r in window_rows(flows) if r["src_ip"] == ME)


class Beacon(unittest.TestCase):
    def test_small_network(self):
        for quiet in (0, 4, 9):
            others = [flow(1000 + i, src=f"10.0.0.{50 + i}", dst="203.0.113.1") for i in range(quiet)]
            self.assertTrue(fired([flow(1000 + 60 * i) for i in range(30)] + others), quiet)

    def test_steady_harmless_service_does_not_hide_it(self):
        others = [flow(1000 + i, src=f"10.0.0.{50 + h}", dst="192.0.2.50") for h in range(20) for i in range(0, 1800, 600)]
        updater = [flow(1000 + 60 * i, dst="192.0.2.50") for i in range(30)]           # perfectly regular, shared
        beacon = [flow(1005 + 60 * i + (i % 3) * 5) for i in range(30)]                # a little jitter
        self.assertTrue(fired(updater + beacon + others))

    def test_internal_timer_is_not_an_outside_beacon(self):
        timer = [flow(1000 + 60 * i, dst="10.0.1.5") for i in range(30)]
        browsing = [flow(1000 + t, dst="203.0.113.9") for t in (3, 8, 400, 401, 1500)]
        self.assertFalse(fired(timer + browsing))


class Times(unittest.TestCase):
    def test_printed_times_are_utc_and_say_so(self):
        start = dt.datetime(2027, 1, 5, 3, 0, tzinfo=dt.timezone.utc).timestamp()
        scan = [Flow(start + i * 0.1, ME, "10.0.1.20", i + 1, "tcp", 60, 0, 1, 0.0) for i in range(100)]
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(out), \
                mock.patch.object(cli, "TRAIN_DAYS", [1]):
            path = os.path.join(d, "f.csv")
            write_csv(scan, path)
            cli.main(["detect", path, "--min-votes", "1"])
        self.assertIn("Times are UTC", out.getvalue())
        self.assertIn("[05 Jan 03:00] " + ME, out.getvalue())


if __name__ == "__main__":
    unittest.main()
