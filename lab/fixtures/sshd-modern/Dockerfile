# Newer OpenSSH for PQ/hybrid KEX visibility when the image ships it.
# Debian trixie tracks OpenSSH 9.9+; rebuild if a 10.x base becomes available.
FROM debian:trixie-slim

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/sshd /etc/ssh/sshd_config.d \
    && useradd -m -s /bin/bash labprobe \
    && echo 'labprobe:labprobe-not-for-prod' | chpasswd

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
