#!/usr/bin/env bash
# Isolated single-host lab: client -- [ DUT bridge, sensor runs here ] -- server
#   ./topology.sh up          client and server in separate namespaces (iperf3, latency)
#   ./topology.sh up replay   both ends in one namespace (tcpreplay needs both NICs)
#   ./topology.sh down
# Nothing is connected to the real network, so malicious PCAPs stay inside.
set -euo pipefail
[[ $EUID -eq 0 && $(uname -s) == Linux ]] || { echo "run as root on Linux" >&2; exit 1; }

down() { for n in ng-client ng-server ng-dut; do ip netns del "$n" 2>/dev/null || true; done; }

up() {
  local server_ns=ng-server
  [[ ${1:-} == replay ]] && server_ns=ng-client
  down
  ip netns add ng-client; ip netns add ng-dut
  [[ $server_ns == ng-server ]] && ip netns add ng-server

  ip link add c0 netns ng-client type veth peer name lan0 netns ng-dut
  ip link add s0 netns "$server_ns" type veth peer name wan0 netns ng-dut

  ip netns exec ng-dut sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip -n ng-dut link add br0 type bridge
  ip -n ng-dut link set lan0 master br0
  ip -n ng-dut link set wan0 master br0
  # DPI mirror
  ip -n ng-dut link add dpi0 type veth peer name dpi1
  for i in lan0 wan0 br0 dpi0 dpi1; do ip -n ng-dut link set "$i" up; done

  ip -n ng-client link set lo up; ip -n ng-client link set c0 up
  ip -n "$server_ns" link set lo up; ip -n "$server_ns" link set s0 up
  if [[ $server_ns == ng-server ]]; then
    ip -n ng-client addr add 10.99.0.1/24 dev c0
    ip -n ng-server addr add 10.99.0.2/24 dev s0
  fi

  # veth passes 64 KB super-packets by default, which would hide the real packet rate.
  offload_off ng-client c0; offload_off "$server_ns" s0
  offload_off ng-dut lan0;  offload_off ng-dut wan0
  echo "up (${1:-normal}): sensor attaches to lan0/wan0 in namespace ng-dut"
}
offload_off() { ip netns exec "$1" ethtool -K "$2" tso off gso off gro off >/dev/null; }

case "${1:-}" in
  up) up "${2:-}" ;;
  down) down ;;
  *) echo "usage: $0 up [replay] | down" >&2; exit 2 ;;
esac
