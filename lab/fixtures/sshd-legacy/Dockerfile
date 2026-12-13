# OpenSSH 8.x-class classical-only KEX contrast target (Ubuntu 22.04 / OpenSSH 8.9).
FROM ubuntu:22.04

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
