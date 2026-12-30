"""Tests for gate.py with synthetic results. Run: python3 -m unittest -v (inside bench/)"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import gate


def write_results(d, sensor_mbps=950, slow=0, lost=0, rtt=30.0):
    for label, mbps in (("baseline", 955), ("sensor", sensor_mbps)):
        for p in range(8):
            (d / f"{label}-iperf-{p}.json").write_text(json.dumps(
                {"end": {"sum_received": {"bits_per_second": mbps * 1e6 / 8}}}))
    (d / "baseline-rtt.txt").write_text("sockperf: ---> percentile 99.000 =   20.000\n")
    (d / "sensor-rtt.txt").write_text(f"sockperf: ---> percentile 99.000 =   {rtt}\n")
    (d / "sensor-stats-mid.json").write_text('{"active_flows": 1008}')
    (d / "sensor-stats-churn.json").write_text(json.dumps({
        "tier1_latency_us": [[500, 200_000 - slow], [4000, slow]], "decisions": 200_000,
        "checkpoints": 200_000 + lost, "xdp_run_time_ns": 9e8, "xdp_run_cnt": 1e6}))


def run_gate(d, *extra):
    return subprocess.run([sys.executable, gate.__file__, str(d), *extra],
                          capture_output=True, text=True)


class GateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def check(self, code, **kw):
        write_results(self.dir, **kw)
        r = run_gate(self.dir)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)

    def test_good_run_passes(self): self.check(0)
    def test_slow_tail_fails(self): self.check(1, slow=2001)
    def test_one_percent_slow_still_passes(self): self.check(0, slow=2000)
    def test_lost_decisions_fail(self): self.check(1, lost=100)
    def test_throughput_loss_fails(self): self.check(1, sensor_mbps=900)
    def test_added_rtt_fails(self): self.check(1, rtt=80.0)

    def test_missing_results_are_invalid_not_passed(self):
        self.assertEqual(run_gate(self.dir).returncode, 2)

    def test_labels_join_in_both_directions(self):
        head = "protocol,src_ip,src_port,dst_ip,dst_port,"
        (self.dir / "l.csv").write_text(head + "label\n6,1.1.1.1,10,2.2.2.2,80,malicious\n"
                                        "6,1.1.1.1,11,2.2.2.2,80,benign\n")
        (self.dir / "v.csv").write_text(head + "verdict\n6,2.2.2.2,80,1.1.1.1,10,suspicious\n"
                                        "6,1.1.1.1,11,2.2.2.2,80,malicious\n")
        a = gate.accuracy(self.dir / "v.csv", self.dir / "l.csv")
        self.assertEqual((a["detect_tp"], a["block_fp"], a["unseen"]), (1, 1, 0))

    def test_zero_errors_need_about_27k_flows(self):
        self.assertGreater(gate.wilson_upper(0, 27_000), 1e-4)
        self.assertLess(gate.wilson_upper(0, 27_100), 1e-4)


if __name__ == "__main__":
    unittest.main()
