# syntax=docker/dockerfile:1

# ---------- Frontend build ----------
FROM node:22-alpine AS frontend-build
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/tsconfig.json frontend/tsconfig.node.json frontend/vite.config.ts frontend/index.html ./
COPY frontend/public ./public
COPY frontend/src ./src
RUN npm run build

# ---------- Runtime ----------
FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend \
    ANUBIS_DATA_DIR=/data \
    ANUBIS_EXISTING_DATA_DIR=/data/nessus_existing \
    ANUBIS_RAW_ARCHIVE_DIR=/data/raw \
    ANUBIS_STATIC_DIR=/app/frontend/dist \
    ANUBIS_AUTO_CREATE_SCHEMA=false

WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 anubis \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin anubis

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend /app/backend
COPY --from=frontend-build /build/frontend/dist /app/frontend/dist
# Commit-eligible PoC fixtures/snapshots (never credentials or runtime raw files).
COPY data /data
RUN mkdir -p /data/raw \
    && chown -R anubis:anubis /data /app \
    && chmod 0755 /app/backend/docker-entrypoint.sh

USER anubis
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=5 \
  CMD python -c "import json,sys,urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4); d=json.load(r); sys.exit(0 if d.get('status')=='ok' else 1)"

ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]
