#!/usr/bin/env bash
# Prepares a dedicated Linux host for the Phase 2 stack. Run as root BEFORE
# `docker compose up`. Safe to run again. Does not touch Docker's own configuration.
#   LAN_IF=lan0 WAN_IF=wan0 MODE=routed ./host-setup.sh
set -euo pipefail

LAN_IF="${LAN_IF:?set LAN_IF to the inside interface}"
WAN_IF="${WAN_IF:?set WAN_IF to the outside interface}"
MODE="${MODE:-routed}"   # routed | bridge

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ $(uname -s) == Linux ]] || { echo "the data plane needs a Linux host" >&2; exit 1; }
for i in "$LAN_IF" "$WAN_IF"; do
  ip link show "$i" >/dev/null || { echo "no such interface: $i" >&2; exit 1; }
done

# bpffs, so pinned programs and maps outlive the sensord container
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
mkdir -p /sys/fs/bpf/ngfw

# One-way DPI mirror: TC clones into dpi0, Suricata reads dpi1
ip link show dpi0 >/dev/null 2>&1 || ip link add dpi0 type veth peer name dpi1
for i in dpi0 dpi1; do
  sysctl -qw "net.ipv6.conf.$i.disable_ipv6=1"
  sysctl -qw "net.ipv4.conf.$i.forwarding=0"
  ip link set "$i" mtu 9000 arp off up
done
# The host stack must ignore mirrored copies, otherwise it could answer or forward them
tc qdisc replace dev dpi1 clsact
# (No "| grep -q" here: it can end tc early, which pipefail then takes for a failure.)
[[ $(tc filter show dev dpi1 ingress) == *matchall* ]] \
  || tc filter add dev dpi1 ingress prio 1 matchall action drop

# Real packet sizes for the mirror
ethtool -K "$LAN_IF" gro off lro off 2>/dev/null \
  || echo "warning: could not disable GRO/LRO on $LAN_IF" >&2

case "$MODE" in
  routed)
    sysctl -qw net.ipv4.ip_forward=1
    ;;
  bridge)
    ip link show br0 >/dev/null 2>&1 || ip link add br0 type bridge
    ip link set "$LAN_IF" master br0 up
    ip link set "$WAN_IF" master br0 up
    ip link set br0 up
    if [[ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]]; then
      sysctl -qw net.bridge.bridge-nf-call-iptables=0
      sysctl -qw net.bridge.bridge-nf-call-ip6tables=0
    fi
    ;;
  *) echo "MODE must be routed or bridge" >&2; exit 1 ;;
esac

if command -v iptables >/dev/null && [[ $(iptables -S FORWARD 2>/dev/null) == *"-P FORWARD DROP"* ]]; then
  echo "warning: FORWARD policy is DROP (usually Docker). Routed traffic will be lost." >&2
  echo "         Set \"ip-forward-no-drop\": true in /etc/docker/daemon.json and reboot." >&2
fi
echo "host ready: mode=$MODE lan=$LAN_IF wan=$WAN_IF"
