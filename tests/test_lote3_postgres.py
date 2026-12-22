from __future__ import annotations

import os
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from api_keys import PostgresKeyStore, sha256_hex
from migrate import apply_migrations
from server import ServerConfig, create_app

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
def pg_keys() -> PostgresKeyStore:
    _reset_schema()
    apply_migrations(DATABASE_URL)
    return PostgresKeyStore(DATABASE_URL)


def test_postgres_key_group_isolation_rotate_revoke_delete(
    vault_dir: Path, pg_keys: PostgresKeyStore, monkeypatch
) -> None:
    from postgres_store import PostgresDocumentStore

    store = PostgresDocumentStore(DATABASE_URL)
    for name in ("alpha", "beta", "setor.projeto"):
        store.create_scope(name)
        store.put_document(name, "DOMAIN.md", f"# {name}\n")
    rec, bearer = pg_keys.issue(["alpha", "setor.projeto"], name="pg-group")
    listed = pg_keys.list_keys()
    assert bearer not in str(listed)
    assert listed[0]["id"] == rec["id"]

    monkeypatch.setenv("STORAGE_BACKEND", "postgres")
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    monkeypatch.delenv("MCP_API_KEYS_FILE", raising=False)
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        allowed = _mcp(client, "alpha", bearer)
        child = _mcp(client, "setor.projeto", bearer)
        denied = _mcp(client, "beta", bearer)
        _rotated, new_bearer = pg_keys.rotate(rec["id"])
        old = _mcp(client, "alpha", bearer)
        fresh = _mcp(client, "alpha", new_bearer)
        pg_keys.revoke(rec["id"])
        revoked = _mcp(client, "alpha", new_bearer)
        pg_keys.delete(rec["id"])
        gone = _mcp(client, "alpha", new_bearer)
        remaining = pg_keys.list_keys()
    assert allowed.status_code in {200, 406}
    assert child.status_code in {200, 406}
    assert denied.status_code == 403
    assert old.status_code == 401
    assert fresh.status_code in {200, 406}
    assert revoked.status_code == 401
    assert gone.status_code == 401
    assert remaining == []
    import psycopg

    with psycopg.connect(DATABASE_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT key_hash FROM api_keys")
            hashes = [row[0] for row in cur.fetchall()]
    assert sha256_hex(bearer) not in hashes
