FROM debian:bookworm-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends snmpd snmp \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/snmp /etc/snmp

COPY snmpd.conf /etc/snmp/snmpd.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 161/udp
ENTRYPOINT ["/entrypoint.sh"]
