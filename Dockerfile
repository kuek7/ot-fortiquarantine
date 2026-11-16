FROM python:3.11-slim

LABEL org.opencontainers.image.title="ot-fortiquarantine" \
      org.opencontainers.image.description="Quarantine OT assets via Tenable OT Security → FortiManager" \
      org.opencontainers.image.source="https://github.com/dkunzli-cyber/ot-fortiquarantine"

WORKDIR /app

# Copy project (no external deps — pure stdlib)
COPY quarantine.py ./
COPY lib/ ./lib/

RUN chmod +x quarantine.py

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

ENTRYPOINT ["python3", "quarantine.py"]
CMD []
