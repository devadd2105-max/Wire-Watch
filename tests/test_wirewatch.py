import os
import tempfile
import unittest

from wirewatch.features import FEATURES, _cv, _is_external, shannon_entropy, window_rows
from wirewatch.rules import apply_rules
from wirewatch.simulate import Flow, read_csv, simulate, write_csv


def flow(ts, src="10.0.0.11", dst="198.51.100.210", port=443, out=300, inn=300, query="", **kw):
    return Flow(ts, src, dst, port, "tcp", out, inn, 8, 0.2, query, **kw)


class Helpers(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)

    def test_cv_clockwork_vs_bursty(self):
        self.assertAlmostEqual(_cv([0, 60, 120, 180, 240]), 0.0)
        self.assertGreater(_cv([0, 1, 2, 300, 301, 900]), 1.0)
        self.assertEqual(_cv([0, 60]), 1.0)  # too few to judge

    def test_documentation_ranges_count_as_external(self):
        self.assertTrue(_is_external("192.0.2.50"))
        self.assertTrue(_is_external("203.0.113.7"))
        self.assertFalse(_is_external("10.0.1.5"))
        self.assertFalse(_is_external("192.168.1.1"))


class Simulator(unittest.TestCase):
    def test_same_seed_same_day(self):
        a, b = simulate(seed=4, hours=1), simulate(seed=4, hours=1)
        self.assertEqual(len(a), len(b))
        self.assertEqual(a[100], b[100])

    def test_labels_and_techniques_agree(self):
        for f in simulate(seed=5, hours=1):
            self.assertEqual(f.label == "attack", bool(f.technique))

    def test_attack_filter(self):
        techs = {f.technique for f in simulate(seed=6, hours=1, kinds=["T1046"]) if f.technique}
        self.assertEqual(techs, {"T1046"})

    def test_csv_round_trip(self):
        flows = simulate(seed=8, hours=0.5, attacks_per_kind=1)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f.csv")
            write_csv(flows, path)
            back = read_csv(path)
        self.assertEqual(len(back), len(flows))
        self.assertEqual(back[0].src_ip, flows[0].src_ip)
        self.assertEqual(back[-1].technique, flows[-1].technique)


class FeaturesAndRules(unittest.TestCase):
    def test_every_feature_present(self):
        rows = window_rows(simulate(seed=9, hours=0.5, attacks_per_kind=1))
        for k in FEATURES:
            self.assertIn(k, rows[0])

    def test_port_scan_rule(self):
        fs = [flow(1000 + i * 0.1, dst="10.0.1.20", port=i + 1, inn=0) for i in range(100)]
        row = window_rows(fs)[0]
        self.assertIn("T1046", apply_rules(row))

    def test_beacon_rule_needs_a_rare_destination(self):
        beacon = [flow(1000 + 60 * i) for i in range(30)]
        # 20 quiet hosts that never touch the beacon's address
        others = [flow(1000 + i, src=f"10.0.0.{50 + i}", dst="203.0.113.1") for i in range(20)]
        rows = [r for r in window_rows(beacon + others) if r["src_ip"] == "10.0.0.11"]
        self.assertTrue(any("T1071.001" in apply_rules(r) for r in rows))

    def test_shared_updater_is_not_a_beacon(self):
        fs = []
        for h in range(20):  # every host checks the same update server on a timer
            fs += [flow(1000 + 60 * i + h, src=f"10.0.0.{50 + h}", dst="192.0.2.50") for i in range(30)]
        self.assertFalse(any("T1071.001" in apply_rules(r) for r in window_rows(fs)))

    def test_dns_tunnel_rule(self):
        fs = [flow(1000 + i, dst="10.0.0.1", port=53, query="x" * 30 + "q9w8e7r6t5y4u3i2.evil.net")
              for i in range(40)]
        self.assertIn("T1071.004", apply_rules(window_rows(fs)[0]))


if __name__ == "__main__":
    unittest.main()
