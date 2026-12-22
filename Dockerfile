# syntax=docker/dockerfile:1

FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md server.py write_auth.py storage.py admin.py db.py postgres_store.py migrate.py vault_io.py api_keys.py oidc_auth.py telemetry.py ./
COPY admin_static ./admin_static
COPY migrations ./migrations
RUN pip install --upgrade pip && pip install .

FROM python:3.12-slim AS runtime

ARG APP_UID=1000
ARG APP_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    RAG_MEMORY_VAULT_DIR=/vault \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=8090 \
    MCP_TRANSPORT=http

WORKDIR /app

RUN groupadd --system --gid "${APP_GID}" appgroup \
    && useradd --system --uid "${APP_UID}" --gid appgroup --create-home appuser \
    && mkdir -p /vault /data/write /data/metrics /public-tokens /public-state \
    && chown -R appuser:appgroup /app /vault /data /public-tokens /public-state

COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appgroup server.py write_auth.py storage.py admin.py db.py postgres_store.py migrate.py vault_io.py api_keys.py oidc_auth.py telemetry.py ./
COPY --chown=appuser:appgroup admin_static ./admin_static
COPY --chown=appuser:appgroup migrations ./migrations
# Skeleton vault only. Do not copy the whole vault tree.
COPY --chown=appuser:appgroup ["vault/00 - Index.md", "/vault/00 - Index.md"]
COPY --chown=appuser:appgroup ["vault/AGENT_REA_MODE.md", "/vault/AGENT_REA_MODE.md"]
COPY --chown=appuser:appgroup vault/Templates /vault/Templates
COPY --chown=appuser:appgroup vault/Dominios/_template /vault/Dominios/_template

USER appuser

EXPOSE 8090 8091

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=3)"]

CMD ["uvicorn", "server:create_app", "--factory", "--host", "0.0.0.0", "--port", "8090", "--timeout-graceful-shutdown", "20"]
