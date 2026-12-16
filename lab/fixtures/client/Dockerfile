# Optional in-network probe client (Linux tools + editable pqdisco from repo root).
FROM python:3.14-slim-bookworm

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        openssl openssh-client ike-scan ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir -e ".[remote,snmp]" \
    && (pip install --no-cache-dir sslyze || true)

WORKDIR /lab
ENV PQDISCO_HOME=/lab
ENTRYPOINT ["pqdisco"]
CMD ["--help"]
