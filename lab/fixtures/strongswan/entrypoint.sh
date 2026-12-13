#!/bin/sh
set -eu
# charon needs /dev/net/tun in some builds; ignore if absent for IKE-only respond.
mkdir -p /dev/net 2>/dev/null || true
exec ipsec start --nofork
