#!/bin/sh
# Kernel-level half of SR-EGW-02, installed before the gateway starts.
#
# The requirement says private, loopback, link-local, multicast, reserved,
# CGNAT and metadata ranges must be blocked "at the gateway **and** at the
# network layer". `ilip.egress.policy` is the first; this is the second, and it
# exists for the case the first has a bug. A packet the application decided to
# send anyway does not leave.
#
# On the detonation side the network-layer control is stronger still and needs
# no rules: that network is `internal: true`, so it has no route to anywhere
# and nothing on it can address the internet, the host, or the metadata service
# at all. What is left to protect is the gateway's *own* outbound interface,
# which by definition can route — and that is this file.
#
# Three things must be permitted before the denials, or the gateway cannot
# function:
#   * the networks it is attached to, so it can answer its own clients;
#   * Docker's embedded resolver at 127.0.0.11, which is a loopback address, so
#     a blanket 127/8 denial silently removes all name resolution;
#   * nothing else.
set -eu

CHAIN=ILIP-EGRESS

log() { printf '{"event":"%s","component":"egress-firewall","detail":"%s"}\n' "$1" "$2"; }

if ! command -v iptables >/dev/null 2>&1; then
  log egress_firewall_unavailable "iptables is not installed in this image"
  exit 1
fi

iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
iptables -C OUTPUT -j "$CHAIN" 2>/dev/null || iptables -I OUTPUT 1 -j "$CHAIN"

# Loopback, which needs more care than a single REJECT.
#
# Inside a container's own network namespace, 127.0.0.0/8 does not reach the
# host — it reaches this container's own processes, which are the gateway and
# Docker's embedded resolver. So the rule that matters is the one blocking a
# *TCP* connection to loopback, because that is the shape an SSRF-to-loopback
# takes; and the traffic that must not be blocked is the resolver's, because
# without it the gateway cannot resolve any name at all.
#
# Two exemptions, in order, both learned from the running stack:
#   * 127.0.0.11 is Docker's embedded DNS, and it is a loopback address. A
#     blanket 127/8 denial placed first removes all name resolution, and the
#     gateway then fails every lookup for a reason that looks nothing like a
#     firewall rule.
#   * UDP anywhere in 127/8, because the embedded resolver forwards the queries
#     it cannot answer locally to an upstream through its own loopback, on a
#     port it chooses. Permitting only `--dport 53` is not enough — that was
#     tried, and the packets that were still rejected were UDP to another port.
#     A missing AAAA answer then becomes SERVFAIL, and a lookup whose A record
#     resolved perfectly well reports "Temporary failure in name resolution".
#
# TCP to loopback stays rejected, which is the half with security content.
iptables -A "$CHAIN" -d 127.0.0.11/32 -j ACCEPT
iptables -A "$CHAIN" -d 127.0.0.0/8 -p udp -j ACCEPT

# The bridges this container is attached to. Space-separated CIDRs.
#
# Deliberately NOT named ILIP_*: `Settings` uses extra='forbid', so an
# ILIP_-prefixed variable the application does not declare is a hard validation
# error at boot. ILIP_ means "read by the application", and this is read by a
# shell script.
for network in ${EGRESS_FIREWALL_ALLOW:-}; do
  iptables -A "$CHAIN" -d "$network" -j ACCEPT
done

for network in \
  0.0.0.0/8 \
  10.0.0.0/8 \
  100.64.0.0/10 \
  127.0.0.0/8 \
  169.254.0.0/16 \
  172.16.0.0/12 \
  192.0.0.0/24 \
  192.0.2.0/24 \
  192.88.99.0/24 \
  192.168.0.0/16 \
  198.18.0.0/15 \
  198.51.100.0/24 \
  203.0.113.0/24 \
  224.0.0.0/4 \
  240.0.0.0/4
do
  iptables -A "$CHAIN" -d "$network" -j REJECT --reject-with icmp-net-prohibited
done

if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -N "$CHAIN" 2>/dev/null || ip6tables -F "$CHAIN" || true
  ip6tables -C OUTPUT -j "$CHAIN" 2>/dev/null || ip6tables -I OUTPUT 1 -j "$CHAIN" || true
  for network in ::1/128 fc00::/7 fe80::/10 ff00::/8 64:ff9b::/96 2001:db8::/32; do
    ip6tables -A "$CHAIN" -d "$network" -j REJECT || true
  done
fi

log egress_firewall_installed "$(iptables -S "$CHAIN" | wc -l) rules in $CHAIN"
