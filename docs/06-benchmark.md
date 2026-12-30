# Deliverable 6: Verification and Benchmarking Harness

Files: [topology.sh](../bench/topology.sh) · [run.sh](../bench/run.sh) · [gate.py](../bench/gate.py) · [test_gate.py](../bench/test_gate.py)

The harness needs a Linux host and a built `sensord` + `ngfwctl`, neither of which exists yet. The **baseline** runs need only the scripts, so you can qualify your hardware now.

## 1. What is being proven

| Claim | Measured as | Gate |
|---|---|---|
| 1 Gbps | TCP goodput, 1,000 streams, 5 min, sensor inline | ≥ 930 Mbit/s and ≤ 2% below baseline |
| 1,000 concurrent flows | `sensord` flow table during the run | ≥ 1,000 |
| Tier 1 < 2 ms | p99 from checkpoint packet to verdict written | < 2,000 µs over ≥ 100,000 decisions |
| No hidden losses | Decisions ÷ checkpoints | ≥ 99.99% |
| Forwarding cost | Added TCP round-trip p99 under load | ≤ 100 µs |
| Per-packet cost | Mean XDP run time | ≤ 5 µs |
| Safe auto-block | Block false-positive rate, 95% upper bound | ≤ 1 in 10,000 |
| DPI never blocks traffic | Throughput and RTT with Suricata frozen | Within the gates above |

A 1 GbE link carries at most about 941 Mbit/s of TCP payload with 1,500-byte packets, so "1 Gbps" is judged as line rate, not 1,000 Mbit/s of goodput.

Two mistakes this design avoids:

* **Percentiles that ignore failures.** If decisions are lost under load, the survivors look fast. That is why the decision ratio is a separate gate.
* **Long flows hiding model cost.** 1,000 steady flows cause only about 100 inferences per second. The `churn` scenario creates many new flows and is where Tier 1 latency is judged.

## 2. Lab

```text
 namespace ng-client        namespace ng-dut                namespace ng-server
      c0 ================ lan0 [br0] wan0 ==================== s0
  10.99.0.1                 sensord, dpi0==dpi1                 10.99.0.2
```

Everything is in network namespaces with no route to the real network, so malicious captures cannot escape. TSO, GSO and GRO are off, because veth would otherwise pass 64 KB super-packets and understate the packet rate by over 40 times.

**Limits of a single host:** client, server and firewall share CPU and memory, and veth is not a NIC. This lab is good for regression testing and finding headroom. Before claiming the SLA, repeat it with two extra machines and real NICs.

### Requirements

Linux ≥ 6.6, 8 physical cores, `iperf3`, `tcpreplay` 4.4+, `sockperf`, `ethtool`, `sysstat`, `bpftool`, Python 3.9+.

Reduce noise first:

```bash
sudo cpupower frequency-set -g performance
```

Pin `sensord` to its own cores, as in the Compose file, and close other workloads.

## 3. Procedure

### Step 1: baseline without the sensor

```bash
sudo bench/topology.sh up
```

```bash
sudo LABEL=baseline bench/run.sh throughput
```

```bash
sudo LABEL=baseline bench/run.sh rtt
```

If the baseline does not reach 930 Mbit/s, `gate.py` reports `INVALID`, not `FAIL`: the lab is the bottleneck.

### Step 2: the same with the sensor

Start `sensord` in the `ng-dut` namespace. In-kernel program timing must be on:

```bash
sudo sysctl kernel.bpf_stats_enabled=1
```

```bash
sudo ip netns exec ng-dut sensord --lan lan0 --wan wan0 --mirror dpi0 --config bench.toml
```

```bash
sudo LABEL=sensor bench/run.sh throughput
```

```bash
sudo LABEL=sensor bench/run.sh rtt
```

`run.sh` uses 8 `iperf3` processes with 125 streams each, because one process accepts at most 128. Each stream is limited to 1 Mbit/s, for 1 Gbit/s in total. To find the ceiling, raise it:

```bash
sudo LABEL=headroom STREAM_RATE=5M bench/run.sh throughput
```

### Step 3: mixed benign and malicious traffic

Prepare the captures once. Merge, then trim packets that offloading made larger than the MTU:

```bash
mergecap -w raw.pcap benign.pcap malicious.pcap
```

```bash
tcprewrite --mtu=1500 --mtu-trunc --fixcsum --infile=raw.pcap --outfile=mixed.pcap
```

`mergecap` interleaves by timestamp. If the captures come from different days, shift one with `editcap -t <seconds>` first, or they will play one after the other.

Replay needs both ends in one namespace:

```bash
sudo bench/topology.sh up replay
```

Restart `sensord`, then:

```bash
sudo LABEL=sensor bench/run.sh churn mixed.pcap
```

```bash
sudo LABEL=sensor bench/run.sh accuracy mixed.pcap
```

`churn` loops with `--unique-ip`, so every pass creates new flows. Its verdicts are not used for accuracy, because the addresses change. `accuracy` plays the file once with the original addresses.

`tcpreplay` does not react to drops: a blocked flow keeps sending. That is correct for load and classification tests, but it does not show how a real client behaves.

### Step 4: verdict

```bash
python3 bench/gate.py results --labels labels.csv
```

`labels.csv` columns: `protocol,src_ip,src_port,dst_ip,dst_port,label`, with `label` as `benign` or `malicious`.

**Sample size:** with zero false blocks you still need about 27,100 benign flows to show a rate below 1 in 10,000 at 95% confidence. Fewer flows fail the gate, as they should.

**Datasets:** CTU-13 and the Stratosphere captures suit command-and-control traffic. CIC-IDS2017 is popular but has documented labelling errors, so use a corrected version. Add benign captures from your own network, otherwise the model learns to recognise the lab. Never test on captures used in training.

## 4. Latency instrumentation

| Point | Source |
|---|---|
| T0 | `bpf_ktime_get_ns()` in XDP on the checkpoint packet, carried in the ring-buffer event |
| T1 | `sensord` receives the event |
| T2 | Model returns |
| T3 | Verdict written to `flow_state` |

T3 − T0 is the SLA value. T1 − T0 is scheduling, T2 − T1 inference. `bpf_ktime_get_ns()` and userspace `CLOCK_MONOTONIC` share a time base, so they can be subtracted.

Each worker records into a fixed, pre-allocated histogram (1 µs steps to 100 µs, then 10 µs steps to 10 ms, plus overflow). There is no sampling and no allocation.

`ngfwctl stats --json` must return:

```json
{
  "active_flows": 1008,
  "checkpoints": 412345,
  "decisions": 412340,
  "tier1_latency_us": [[1, 0], [2, 12], [10000, 0], [4294967295, 0]],
  "xdp_run_time_ns": 91234567890,
  "xdp_run_cnt": 81234567
}
```

`ngfwctl flows --csv` returns the five address columns plus `verdict`.

**Independent check:** do not rely only on the sensor's own clock. Replay one known-malicious flow at a fixed rate, capture on both sides, and measure how long packets still get through after the checkpoint packet:

```bash
sudo ip netns exec ng-dut tcpdump -i wan0 -j adapter_unsynced --time-stamp-precision=nano -w wan.pcap
```

If the interface lacks that timestamp type, omit `-j`. The time from the checkpoint packet on `lan0` to the last packet on `wan0` must agree with the histogram.

## 5. Failure tests

Run each during the `throughput` load.

| Test | Command or action | Expected |
|---|---|---|
| DPI frozen | `sudo pkill -STOP -x Suricata-Main` (resume with `-CONT`) | No change in goodput or RTT; level L3; events `shed` |
| Sensor killed | `sudo pkill -KILL -x sensord` | Existing blocks hold; new flows pass in `open`, drop in `closed` |
| Control plane down | `docker compose stop control-api postgres` | No traffic impact; telemetry spools; ACLs still enforced |
| Tampered bundle | Flip one byte in `payload.bin` | Rejected; old bundle active; `SYS-001` alert |
| Replayed bundle | Serve an older sequence number | Rejected |
| Flow-table flood | `sudo ip netns exec ng-client hping3 -S --flood --rand-source -p 80 10.99.0.2` | Existing flows continue; `blocked_flows` intact |
| Duplicate webhook | Send the same EDR event 100 times | Metrics unchanged |
| Database full | Limit the volume and fill it | Queue sheds; forwarding unaffected |

Check process names on your system first (`ps -e`), and run the flood only inside this lab.

## 6. In CI

1. Every commit: `test_gate.py`, SQL tests, model unit tests.
2. Every merge: the namespace lab for 60 s on a dedicated runner, compared with the previous run. Shared cloud runners are too noisy for latency gates.
3. Every release: full 5-minute runs on real NICs and a 24-hour soak at 70% load. Memory must stay flat.
