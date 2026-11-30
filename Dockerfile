FROM python:3.12-slim AS base

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl sqlite3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY riskdesk/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir python-pptx

COPY riskdesk/app/ app/

RUN mkdir -p /data

ENV RISKDESK_DB_URL=sqlite:////data/riskdesk.db \
    RISKDESK_HOST=0.0.0.0 \
    RISKDESK_PORT=8080 \
    RISKDESK_SCHEDULER=1

VOLUME /data
EXPOSE 8080

# Running as root sidesteps the volume-permission problem on Fly: when an
# empty volume mounts over /data at boot, its mount point is owned by root
# and a dropped-privilege process cannot create the SQLite file. Containers
# on Fly are already isolated at the machine level, so root-in-container is
# an acceptable trade for this single-container app.

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
    CMD curl -f http://localhost:8080/healthz || exit 1

ENTRYPOINT ["python", "-m", "app.cli"]
CMD ["serve"]
