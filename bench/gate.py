#!/usr/bin/env python3
"""Pass/fail gate for the Phase 2 SLA. Standard library only, Python 3.9+.

usage: gate.py RESULTS_DIR [--labels labels.csv]

Exit status: 0 all gates pass, 1 a gate failed, 2 results are missing or unreadable.
"""
import argparse
import csv
import json
import math
import re
import sys
from pathlib import Path

MIN_GOODPUT_MBPS = 930      # 1 GbE carries about 941 Mbit/s of TCP payload at MTU 1500
MAX_THROUGHPUT_LOSS = 0.02
MIN_FLOWS = 1000
MAX_TIER1_P99_US = 2000
MIN_DECIDED_RATIO = 0.9999  # late or lost decisions must not vanish from the percentile
MIN_DECISIONS = 100_000
MAX_ADDED_RTT_P99_US = 100
MAX_XDP_MEAN_NS = 5000
MAX_BLOCK_FPR = 1e-4


def load(path):
    return json.loads(path.read_text())


def goodput_mbps(results, label):
    files = sorted(results.glob(f"{label}-iperf-*.json"))
    if len(files) != 8:
        raise FileNotFoundError(f"expected 8 {label}-iperf files, found {len(files)}")
    return sum(load(f)["end"]["sum_received"]["bits_per_second"] for f in files) / 1e6


def rtt_p99_us(results, label):
    """sockperf reports half the round trip; double it."""
    text = (results / f"{label}-rtt.txt").read_text()
    match = re.search(r"percentile 99\.0+\s*=\s*([\d.]+)", text)
    if not match:
        raise ValueError(f"no 99th percentile in {label}-rtt.txt")
    return 2 * float(match.group(1))


def percentile_us(buckets, q):
    """Upper bound of the bucket holding quantile q. buckets: [[upper_us, count], ...]"""
    total = sum(count for _, count in buckets)
    if total == 0:
        raise ValueError("latency histogram is empty")
    rank, seen = math.ceil(q * total), 0
    for upper, count in sorted(buckets, key=lambda b: b[0]):
        seen += count
        if seen >= rank:
            return upper
    raise AssertionError("unreachable")


def wilson_upper(errors, n, z=1.6449):
    """One-sided 95% upper confidence bound on a proportion."""
    if n == 0:
        return 1.0
    p = errors / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (centre + margin) / (1 + z * z / n)


def flow_key(row):
    """Same key for both directions of a flow."""
    ends = sorted([(row["src_ip"], row["src_port"]), (row["dst_ip"], row["dst_port"])])
    return (row["protocol"], *ends[0], *ends[1])


def accuracy(verdicts_path, labels_path):
    with open(labels_path, newline="") as f:
        truth = {flow_key(r): r["label"] == "malicious" for r in csv.DictReader(f)}
    with open(verdicts_path, newline="") as f:
        verdicts = {flow_key(r): r["verdict"] for r in csv.DictReader(f)}
    counts = dict(block_tp=0, block_fp=0, detect_tp=0, missed=0, benign=0, malicious=0, unseen=0)
    for key, bad in truth.items():
        verdict = verdicts.get(key)
        counts["malicious" if bad else "benign"] += 1
        if verdict is None:
            counts["unseen"] += 1
        if verdict == "malicious":
            counts["block_tp" if bad else "block_fp"] += 1
        if bad:
            counts["detect_tp" if verdict in ("malicious", "suspicious") else "missed"] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", type=Path)
    parser.add_argument("--labels", type=Path)
    args = parser.parse_args()
    r, checks = args.results, []

    def check(name, value, ok, limit):
        checks.append(ok)
        print(f"{'PASS' if ok else 'FAIL'}  {name:<34} {value:<18} limit {limit}")

    try:
        base, with_sensor = goodput_mbps(r, "baseline"), goodput_mbps(r, "sensor")
        if base < MIN_GOODPUT_MBPS:
            print(f"INVALID  baseline reaches only {base:.0f} Mbit/s; the host or lab is the "
                  "bottleneck, so the sensor cannot be judged", file=sys.stderr)
            return 2
        check("goodput", f"{with_sensor:.0f} Mbit/s", with_sensor >= MIN_GOODPUT_MBPS,
              f">= {MIN_GOODPUT_MBPS}")
        loss = 1 - with_sensor / base
        check("throughput loss vs baseline", f"{loss:.2%}", loss <= MAX_THROUGHPUT_LOSS,
              f"<= {MAX_THROUGHPUT_LOSS:.0%}")

        flows = load(r / "sensor-stats-mid.json")["active_flows"]
        check("concurrent flows tracked", str(flows), flows >= MIN_FLOWS, f">= {MIN_FLOWS}")

        s = load(r / "sensor-stats-churn.json")
        p99 = percentile_us(s["tier1_latency_us"], 0.99)
        p999 = percentile_us(s["tier1_latency_us"], 0.999)
        check("Tier 1 p99", f"{p99} us", p99 < MAX_TIER1_P99_US, f"< {MAX_TIER1_P99_US}")
        print(f"info  {'Tier 1 p99.9':<34} {p999} us")
        n = s["decisions"]
        check("decisions measured", str(n), n >= MIN_DECISIONS, f">= {MIN_DECISIONS}")
        ratio = n / s["checkpoints"]
        check("checkpoints that got a decision", f"{ratio:.4%}", ratio >= MIN_DECIDED_RATIO,
              f">= {MIN_DECIDED_RATIO:.2%}")
        xdp = s["xdp_run_time_ns"] / s["xdp_run_cnt"]
        check("XDP mean per packet", f"{xdp:.0f} ns", xdp <= MAX_XDP_MEAN_NS,
              f"<= {MAX_XDP_MEAN_NS}")

        added = rtt_p99_us(r, "sensor") - rtt_p99_us(r, "baseline")
        check("added RTT p99 under load", f"{added:.1f} us", added <= MAX_ADDED_RTT_P99_US,
              f"<= {MAX_ADDED_RTT_P99_US}")

        if args.labels:
            a = accuracy(r / "verdicts.csv", args.labels)
            bound = wilson_upper(a["block_fp"], a["benign"])
            check("block FPR, 95% upper bound", f"{bound:.2e}", bound <= MAX_BLOCK_FPR,
                  f"<= {MAX_BLOCK_FPR:.0e}")
            check("labelled flows never seen", str(a["unseen"]), a["unseen"] == 0, "0")
            recall = a["detect_tp"] / a["malicious"] if a["malicious"] else float("nan")
            print(f"info  {'recall (blocked or escalated)':<34} {recall:.2%}   {a}")
    except (OSError, KeyError, ValueError, ZeroDivisionError) as e:
        print(f"INVALID  {type(e).__name__}: {e}", file=sys.stderr)
        return 2

    print("\nRESULT:", "PASS" if all(checks) else "FAIL")
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
