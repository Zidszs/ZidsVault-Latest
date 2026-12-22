from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from api_keys import PostgresKeyStore
from migrate import apply_migrations
from server import ServerConfig, create_app
from telemetry import PostgresTelemetryStore, reset_telemetry_store

DATABASE_URL = (os.getenv("DATABASE_URL") or "").strip()
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL is required for Postgres tests")


def _reset_schema() -> None:
    import psycopg

    with psycopg.connect(DATABASE_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP SCHEMA public CASCADE")
            cur.execute("CREATE SCHEMA public")
        conn.commit()


def _mcp(client: TestClient, domain: str, bearer: str | None):
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return client.post(
        f"/d/{domain}/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        },
    )


@pytest.fixture
def pg_ready() -> PostgresKeyStore:
    _reset_schema()
    apply_migrations(DATABASE_URL)
    return PostgresKeyStore(DATABASE_URL)


def test_postgres_last_used_and_telemetry(
    vault_dir: Path, pg_ready: PostgresKeyStore, monkeypatch
) -> None:
    from postgres_store import PostgresDocumentStore

    store = PostgresDocumentStore(DATABASE_URL)
    for name in ("alpha", "beta"):
        store.create_scope(name)
        store.put_document(name, "DOMAIN.md", f"# {name}\n")
    rec, bearer = pg_ready.issue(["alpha"], name="pg-metrics")
    monkeypatch.setenv("STORAGE_BACKEND", "postgres")
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    monkeypatch.delenv("MCP_API_KEYS_FILE", raising=False)
    reset_telemetry_store()
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        allowed = _mcp(client, "alpha", bearer)
        denied = _mcp(client, "beta", bearer)
        missing = _mcp(client, "alpha", None)
    assert allowed.status_code in {200, 406}
    assert denied.status_code == 403
    assert missing.status_code == 401
    telemetry = PostgresTelemetryStore(DATABASE_URL)
    deadline_snap = None
    for _ in range(20):
        listed = {item["id"]: item for item in pg_ready.list_keys()}
        deadline_snap = telemetry.snapshot(active_keys=1)
        if listed[rec["id"]].get("last_used_at") and deadline_snap["overview"]["total_requests"] >= 2:
            break
        import time

        time.sleep(0.1)
    listed = {item["id"]: item for item in pg_ready.list_keys()}
    assert listed[rec["id"]].get("last_used_at")
    assert deadline_snap is not None
    assert deadline_snap["overview"]["total_requests"] >= 2
    assert deadline_snap["overview"]["blocked_403"] >= 1
    dumped = json.dumps(deadline_snap)
    assert bearer not in dumped
    telemetry.close()


def test_postgres_preauth_401_is_not_inserted(
    vault_dir: Path, pg_ready: PostgresKeyStore, monkeypatch
) -> None:
    import psycopg

    from postgres_store import PostgresDocumentStore

    store = PostgresDocumentStore(DATABASE_URL)
    store.create_scope("alpha")
    store.put_document("alpha", "DOMAIN.md", "# alpha\n")
    rec, bearer = pg_ready.issue(["alpha"], name="pg-preauth")
    monkeypatch.setenv("STORAGE_BACKEND", "postgres")
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    monkeypatch.delenv("MCP_API_KEYS_FILE", raising=False)
    reset_telemetry_store()
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        allowed = _mcp(client, "alpha", bearer)
        missing = _mcp(client, "alpha", None)
    assert allowed.status_code in {200, 406}
    assert missing.status_code == 401
    telemetry = PostgresTelemetryStore(DATABASE_URL)
    count = 0
    statuses: list[int] = []
    for _ in range(20):
        with psycopg.connect(DATABASE_URL) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT status FROM mcp_call_events ORDER BY id")
                statuses = [int(row[0]) for row in cur.fetchall()]
                count = len(statuses)
        if count >= 1:
            break
        import time

        time.sleep(0.1)
    assert count >= 1
    assert 401 not in statuses
    telemetry.close()
    _ = rec
