#!/bin/sh
set -eu
AUTH="${LAB_SNMP_AUTH:-lab-snmp-auth-change-me}"
PRIV="${LAB_SNMP_PRIV:-lab-snmp-priv-change-me}"

# Persist net-snmp v3 user DB across restarts of this container filesystem layer.
rm -f /var/lib/snmp/snmpd.conf /usr/share/snmp/snmpd.conf 2>/dev/null || true
net-snmp-create-v3-user -ro -a SHA -A "$AUTH" -x AES -X "$PRIV" pqdisco-ro

# -Le: log to stderr; -f: foreground.
exec /usr/sbin/snmpd -f -Le -C -c /etc/snmp/snmpd.conf
