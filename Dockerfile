FROM python:3.11-slim

LABEL org.opencontainers.image.title="ot-fortiquarantine" \
      org.opencontainers.image.description="Quarantine OT assets via Tenable OT Security → FortiManager" \
      org.opencontainers.image.source="https://github.com/dkunzli-cyber/ot-fortiquarantine"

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
    FMG_USERNAME="admin" \
    FMG_PASSWORD="" \
    FMG_ADOM="root" \
    FMG_QUARANTINE_GROUP="OT-Quarantine" \
    FMG_AUTO_INSTALL="true" \
    FMG_DEVICE_NAME="" \
    FGT_URL="" \
    FGT_USERNAME="admin" \
    FGT_PASSWORD="" \
    TLS_VERIFY="false" \
    LOG_FILE="/app/logs/quarantine-audit.log"

USER otq

ENTRYPOINT ["python3", "quarantine.py"]
CMD []
