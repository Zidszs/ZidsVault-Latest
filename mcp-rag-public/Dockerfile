# syntax=docker/dockerfile:1
# Public read-only instance: same runtime as the main server, with MCP_READ_ONLY.

FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md server.py write_auth.py storage.py admin.py db.py postgres_store.py migrate.py vault_io.py api_keys.py oidc_auth.py ./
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
    MCP_TRANSPORT=http \
    MCP_READ_ONLY=true

WORKDIR /app

RUN groupadd --system --gid "${APP_GID}" appgroup \
    && useradd --system --uid "${APP_UID}" --gid appgroup --create-home appuser \
    && mkdir -p /vault \
    && chown -R appuser:appgroup /app /vault

COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appgroup server.py write_auth.py storage.py db.py postgres_store.py migrate.py vault_io.py api_keys.py oidc_auth.py ./
COPY --chown=appuser:appgroup migrations ./migrations

USER appuser

EXPOSE 8090

CMD ["uvicorn", "server:create_app", "--factory", "--host", "127.0.0.1", "--port", "8090", "--timeout-graceful-shutdown", "20"]
