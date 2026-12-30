#!/bin/bash
# The main program in gVisor. After gVisor's images/basic/docker/start-dockerd.sh.
set -eu
args=(--iptables=false --ip6tables=false --registry-mirror http://127.0.0.1:5555)
if [ "$1" = host ]; then
  args+=(--bridge=none)
else
  dev=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
  addr=$(ip -4 -o addr show dev "$dev" | sed -n 's/.* inet \([^/ ]*\).*/\1/p' | head -n 1)
  mtu=$(ip -o link show dev "$dev" | sed -n 's/.* mtu \([0-9]*\).*/\1/p')
  echo 1 > /proc/sys/net/ipv4/ip_forward
  for p in tcp udp; do iptables-legacy -t nat -A POSTROUTING -o "$dev" -j SNAT --to-source "$addr" -p $p; done
  args+=("--mtu=${mtu:-1500}")
fi
exec dockerd "${args[@]}"
