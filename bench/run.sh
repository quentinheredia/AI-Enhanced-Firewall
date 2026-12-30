#!/usr/bin/env bash
# Runs one benchmark scenario and writes raw results to $OUT.
#   LABEL=baseline ./run.sh throughput     # no sensor running
#   LABEL=sensor   ./run.sh throughput
#   LABEL=baseline ./run.sh rtt            # also run with LABEL=sensor
#   LABEL=sensor   ./run.sh churn mixed.pcap
#   LABEL=sensor   ./run.sh accuracy mixed.pcap
set -euo pipefail
cd "$(dirname "$0")"
OUT="${OUT:-results}"; LABEL="${LABEL:?set LABEL to baseline or sensor}"
DURATION="${DURATION:-300}"
PROCS=8; STREAMS=125          # iperf3 allows at most 128 streams per process
STREAM_RATE="${STREAM_RATE:-1M}"   # 1,000 streams x 1 Mbit/s = 1 Gbit/s
mkdir -p "$OUT"

C=(ip netns exec ng-client); S=(ip netns exec ng-server); D=(ip netns exec ng-dut)
has_sensor() { [[ $LABEL == sensor ]]; }
stats() { has_sensor && "${D[@]}" ngfwctl stats --json "$@" || true; }
reset_stats() { has_sensor && "${D[@]}" ngfwctl stats --reset >/dev/null || true; }

pids=()
cleanup() { [[ ${#pids[@]} -eq 0 ]] || kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT

start_load() {   # start_load <seconds> <file prefix>
  for p in $(seq 1 $PROCS); do
    "${S[@]}" iperf3 -s -1 -p $((5200 + p)) >/dev/null & pids+=($!)
  done
  sleep 1
  for p in $(seq 1 $PROCS); do
    # -O 10: leave slow start and connection setup out of the result
    "${C[@]}" iperf3 -c 10.99.0.2 -p $((5200 + p)) -P $STREAMS -b "$STREAM_RATE" \
      -t "$1" -O 10 -J > "$OUT/$2-$p.json" & pids+=($!)
  done
}

case "${1:-}" in
  throughput)
    reset_stats; start_load "$DURATION" "$LABEL-iperf"
    sleep $((DURATION / 2)); stats > "$OUT/$LABEL-stats-mid.json"
    "${D[@]}" mpstat -P ALL 5 5 > "$OUT/$LABEL-cpu.txt" || true
    wait; pids=()
    stats > "$OUT/$LABEL-stats-throughput.json"
    ;;
  rtt)           # latency of forwarded traffic while the link carries 1,000 flows
    start_load $((DURATION + 20)) "$LABEL-rttload"; sleep 15
    "${S[@]}" sockperf server --tcp -i 10.99.0.2 -p 11111 >/dev/null & pids+=($!)
    sleep 1
    "${C[@]}" sockperf ping-pong --tcp -i 10.99.0.2 -p 11111 -t "$DURATION" \
      > "$OUT/$LABEL-rtt.txt"
    ;;
  churn)         # many new flows: this is what loads the Tier 1 model
    pcap="${2:?pcap file}"; reset_stats
    tcpprep --auto=first --pcap="$pcap" --cachefile="$OUT/prep.cache"
    "${C[@]}" tcpreplay --cachefile="$OUT/prep.cache" --intf1=c0 --intf2=s0 \
      --preload-pcap --unique-ip --loop=100000 --duration="$DURATION" --mbps=1000 \
      "$pcap" | tee "$OUT/$LABEL-churn.txt"
    stats > "$OUT/$LABEL-stats-churn.json"
    ;;
  accuracy)      # one pass at original addresses so verdicts can be joined to labels
    pcap="${2:?pcap file}"; reset_stats
    tcpprep --auto=first --pcap="$pcap" --cachefile="$OUT/prep.cache"
    "${C[@]}" tcpreplay --cachefile="$OUT/prep.cache" --intf1=c0 --intf2=s0 \
      --mbps=200 "$pcap"
    sleep 15
    "${D[@]}" ngfwctl flows --csv > "$OUT/verdicts.csv"
    ;;
  *) echo "usage: LABEL=... $0 throughput | rtt | churn <pcap> | accuracy <pcap>" >&2; exit 2 ;;
esac
echo "done: $OUT"
