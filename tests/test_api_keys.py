from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from api_keys import FileKeyStore, KeyLimiter, sha256_hex
from server import ServerConfig, create_app
from tests.conftest import ALPHA_TOKEN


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


def _keys_env(monkeypatch, tmp_path: Path) -> Path:
    path = tmp_path / "api-keys.json"
    path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(path))
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    monkeypatch.delenv("OIDC_ISSUER", raising=False)
    monkeypatch.delenv("OIDC_ENABLED", raising=False)
    return path


def test_filesystem_key_store_hides_raw_token(tmp_path: Path) -> None:
    store = FileKeyStore(tmp_path / "api-keys.json")
    store.ensure_file()
    rec, bearer = store.issue(["alpha", "setor.projeto"], name="grupo")
    raw = (tmp_path / "api-keys.json").read_text(encoding="utf-8")
    assert bearer not in raw
    assert sha256_hex(bearer) in raw
    assert rec["scopes"] == ["alpha", "setor.projeto"]
    found = store.authenticate(bearer)
    assert found is not None
    assert found.scopes == ("alpha", "setor.projeto")


def test_scope_group_isolation_rotate_revoke_delete(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    path = _keys_env(monkeypatch, tmp_path)
    store = FileKeyStore(path)
    rec, bearer = store.issue(["alpha", "setor.projeto"], name="grupo-a")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        allowed_alpha = _mcp(client, "alpha", bearer)
        allowed_child = _mcp(client, "setor.projeto", bearer)
        denied_beta = _mcp(client, "beta", bearer)
        denied_missing = _mcp(client, "alpha", None)
        parent_only, parent_bearer = store.issue(["alpha"], name="so-alpha")
        denied_child = _mcp(client, "setor.projeto", parent_bearer)
        rotated, new_bearer = store.rotate(rec["id"])
        old_after_rotate = _mcp(client, "alpha", bearer)
        new_after_rotate = _mcp(client, "alpha", new_bearer)
        store.revoke(rec["id"])
        after_revoke = _mcp(client, "alpha", new_bearer)
        store.delete(rec["id"])
        listed = store.list_keys()
    assert allowed_alpha.status_code in {200, 406}
    assert allowed_child.status_code in {200, 406}
    assert denied_beta.status_code == 403
    assert denied_missing.status_code == 401
    assert denied_child.status_code == 403
    assert rotated["id"] == rec["id"]
    assert old_after_rotate.status_code == 401
    assert new_after_rotate.status_code in {200, 406}
    assert after_revoke.status_code == 401
    assert rec["id"] not in {item["id"] for item in listed}
    assert parent_only["id"] in {item["id"] for item in listed}


def test_domain_token_still_works_alongside_keys(
    vault_dir: Path, tmp_path: Path, monkeypatch, server_config: ServerConfig
) -> None:
    _keys_env(monkeypatch, tmp_path)
    with TestClient(create_app(server_config)) as client:
        ok = _mcp(client, "alpha", ALPHA_TOKEN)
        denied = _mcp(client, "beta", ALPHA_TOKEN)
    assert ok.status_code in {200, 406}
    assert denied.status_code == 401


def test_rate_limit_and_concurrency_per_key(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    path = _keys_env(monkeypatch, tmp_path)
    store = FileKeyStore(path)
    rec, bearer = store.issue(["alpha"], name="limitada")
    monkeypatch.setenv("MCP_KEY_RATE_PER_MIN", "2")
    monkeypatch.setenv("MCP_KEY_MAX_CONCURRENCY", "1")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        import server as server_mod

        server_mod._KEY_LIMITER._inflight[rec["id"]] = 1
        concurrent = _mcp(client, "alpha", bearer)
        server_mod._KEY_LIMITER._inflight.pop(rec["id"], None)
        first = _mcp(client, "alpha", bearer)
        second = _mcp(client, "alpha", bearer)
        third = _mcp(client, "alpha", bearer)
    assert concurrent.status_code == 429
    assert concurrent.headers.get("retry-after")
    assert "Too many requests." in concurrent.text
    assert rec["id"] not in concurrent.text
    assert first.status_code in {200, 406}
    assert second.status_code in {200, 406}
    assert third.status_code == 429
    assert third.headers.get("retry-after")
    assert "Too many requests." in third.text
    assert rec["id"] not in third.text


def test_limiter_unit_defaults() -> None:
    limiter = KeyLimiter(rate_per_min=2, max_concurrency=1)
    ok, _ = limiter.try_acquire("abcd1234")
    assert ok is True
    blocked, retry = limiter.try_acquire("abcd1234")
    assert blocked is False
    assert retry >= 1
    limiter.release("abcd1234")
    ok2, _ = limiter.try_acquire("abcd1234")
    assert ok2 is True
    limiter.release("abcd1234")
    denied, retry_rate = limiter.try_acquire("abcd1234")
    assert denied is False
    assert retry_rate >= 1


def test_audit_log_never_contains_bearer(tmp_path: Path, capsys) -> None:
    store = FileKeyStore(tmp_path / "api-keys.json")
    store.ensure_file()
    _rec, bearer = store.issue(["alpha"], name="audit")
    captured = capsys.readouterr().out
    assert bearer not in captured
    assert "api-key" in captured
    assert sha256_hex(bearer) not in captured
