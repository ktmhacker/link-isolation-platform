#!/bin/sh
# Install the network-layer rules as root, then drop to an unprivileged user
# and never regain the capability.
#
# The gateway needs NET_ADMIN for exactly one moment — long enough to write the
# rules — and must not hold it while it is speaking to attacker-controlled
# servers. `setpriv` switches to uid 10001 with no supplementary groups; the
# capabilities in root's permitted set do not survive that switch, because no
# file in the image carries file capabilities to re-acquire them from.
#
# EGRESS_FIREWALL_MODE:
#   enforce  (default) the gateway does not start if the rules cannot be
#            installed. A gateway whose kernel-level denial is missing is a
#            gateway running on one control instead of two, and it should say so
#            by refusing rather than by logging.
#   warn     install if possible, start either way. For hosts whose kernel has
#            no iptables — the application-layer policy is unchanged, and this
#            is an explicit decision by the operator rather than a silent
#            downgrade.
#   off      do not attempt it.
set -eu

MODE="${EGRESS_FIREWALL_MODE:-enforce}"

if [ "$MODE" != "off" ]; then
  if /usr/local/bin/egress-firewall.sh; then
    :
  elif [ "$MODE" = "enforce" ]; then
    echo '{"event":"egress_firewall_required","component":"egress-entrypoint",' \
         '"detail":"the network-layer rules could not be installed and' \
         ' EGRESS_FIREWALL_MODE=enforce. Set EGRESS_FIREWALL_MODE=warn to start' \
         ' with the application-layer policy alone, having decided to."}' >&2
    exit 1
  else
    echo '{"event":"egress_firewall_skipped","component":"egress-entrypoint",' \
         '"detail":"rules not installed; application-layer policy only"}' >&2
  fi
fi

exec setpriv --reuid=10001 --regid=10001 --clear-groups "$@"
