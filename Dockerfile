# Base image is a build argument so release builds can pin an exact digest, e.g.
#   docker build --build-arg PYTHON_IMAGE=python:3.12-slim@sha256:<digest> .
# build_installer.sh --offline records the digest it used in the bundle MANIFEST.
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

ARG VERSION=dev
LABEL org.opencontainers.image.title="ot-fortiquarantine" \
      org.opencontainers.image.description="Quarantine OT assets via Tenable OT Security → FortiManager / FortiGate" \
      org.opencontainers.image.source="https://github.com/dkunzli-cyber/ot-fortiquarantine" \
      org.opencontainers.image.version="${VERSION}"

# Security hardening at build time:
#  - install Debian security fixes published after the base image was built
#  - remove pip: the tool is pure standard library, so pip is unused attack surface
#    (and a frequent source of scanner findings)
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && (python3 -m pip uninstall -y pip setuptools wheel >/dev/null 2>&1 || true)

WORKDIR /app

# Non-root runtime user — UID 1001 is used by the host to set log dir ownership
RUN groupadd -r -g 1001 otq && useradd -r -u 1001 -g otq -s /sbin/nologin -d /app otq

# Copy project (no external deps — pure stdlib)
COPY quarantine.py ./
COPY lib/ ./lib/

RUN chmod +x quarantine.py && chown -R otq:otq /app

# Config and logs live in mounted volumes
VOLUME ["/app/config", "/app/logs"]

ENV OT_URL="" \
    OT_API_KEY="" \
    FMG_URL="" \
    FMG_API_KEY="" \
    FMG_USERNAME="admin" \
    FMG_PASSWORD="" \
    FMG_ADOM="root" \
    FMG_QUARANTINE_GROUP="OT-Quarantine" \
    FMG_AUTO_INSTALL="true" \
    FMG_DEVICE_NAME="" \
    FGT_URL="" \
    FGT_API_KEY="" \
    FGT_USERNAME="admin" \
    FGT_PASSWORD="" \
    TLS_VERIFY="false" \
    WATCH_ENABLED="false" \
    LOG_FILE="/app/logs/quarantine-audit.log" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER otq

ENTRYPOINT ["python3", "quarantine.py"]
CMD ["--service"]
