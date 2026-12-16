FROM alpine:3.20

RUN apk add --no-cache strongswan

COPY ipsec.conf /etc/ipsec.conf
COPY ipsec.secrets /etc/ipsec.secrets
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 500/udp 4500/udp
ENTRYPOINT ["/entrypoint.sh"]
