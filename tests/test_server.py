from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from server import ServerConfig, create_app, hash_token
from tests.conftest import ALPHA_TOKEN, BETA_TOKEN, WRITE_BEARER


def _client(config: ServerConfig, monkeypatch, write_files=None) -> TestClient:
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    if write_files is not None:
        monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(write_files["tokens"]))
        monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(write_files["kill"]))
        monkeypatch.setenv("MCP_WRITE_VERSIONS_DIR", str(write_files["versions"]))
    return TestClient(create_app(config))


def test_healthz_and_readyz(server_config: ServerConfig, monkeypatch) -> None:
    with _client(server_config, monkeypatch) as client:
        live = client.get("/healthz")
        ready = client.get("/readyz")
        compat = client.get("/health")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"
    assert ready.status_code == 200
    assert ready.json()["vault"] is True
    assert ready.json()["auth"] is True
    assert "domains" not in ready.json()
    assert ready.json()["domains_count"] == 3
    assert compat.status_code == 200
    assert compat.json()["domains_count"] == 3


def _mcp_initialize(client: TestClient, domain: str, bearer: str | None = None):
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


def test_readyz_matches_mcp_auth_when_write_tokens_configured(
    vault_dir: Path, write_files, monkeypatch
) -> None:
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=True)
    with _client(cfg, monkeypatch, write_files) as client:
        ready = client.get("/readyz")
        denied = _mcp_initialize(client, "alpha")
        invalid = _mcp_initialize(client, "alpha", "not-a-valid-write-token")
        allowed = _mcp_initialize(client, "alpha", WRITE_BEARER)
    body = ready.json()
    assert ready.status_code == 200
    assert body["auth_mode"] == "write-token"
    assert body["token_required"] is True
    assert denied.status_code == 401
    assert invalid.status_code == 401
    assert allowed.status_code in {200, 406}
    assert (denied.status_code == 401) is body["token_required"]


def test_readyz_matches_mcp_auth_when_unauthenticated_without_write_store(
    vault_dir: Path, monkeypatch
) -> None:
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=True)
    with _client(cfg, monkeypatch) as client:
        ready = client.get("/readyz")
        opened = _mcp_initialize(client, "alpha")
    body = ready.json()
    assert ready.status_code == 200
    assert body["auth_mode"] == "unauthenticated-dev"
    assert body["token_required"] is False
    assert opened.status_code != 401
    assert (opened.status_code == 401) is body["token_required"]


def test_readyz_fails_without_auth(vault_dir: Path, monkeypatch) -> None:
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False)
    with _client(cfg, monkeypatch) as client:
        ready = client.get("/readyz")
        denied = client.post("/d/alpha/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert ready.status_code == 503
    assert denied.status_code == 401


def test_auth_fail_closed_and_scope_isolation(server_config: ServerConfig, monkeypatch) -> None:
    with _client(server_config, monkeypatch) as client:
        missing = client.post("/d/alpha/mcp")
        wrong = client.post("/d/alpha/mcp", headers={"Authorization": f"Bearer {BETA_TOKEN}"})
        other = client.post("/d/beta/mcp", headers={"Authorization": f"Bearer {ALPHA_TOKEN}"})
        reserved = client.post("/d/_template/mcp", headers={"Authorization": f"Bearer {ALPHA_TOKEN}"})
        traversal = client.post(
            "/d/alpha/%2e%2e/beta/mcp",
            headers={"Authorization": f"Bearer {ALPHA_TOKEN}"},
        )
    assert missing.status_code == 401
    assert wrong.status_code == 401
    assert other.status_code == 401
    assert reserved.status_code == 403
    assert traversal.status_code in {400, 404}


def test_from_env_fails_fast(tmp_path: Path, monkeypatch, vault_dir: Path) -> None:
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(tmp_path / "missing"))
    try:
        ServerConfig.from_env()
        raise AssertionError("expected missing vault to fail")
    except ValueError as exc:
        assert "Vault directory does not exist" in str(exc)

    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("MCP_DOMAIN_TOKENS_JSON", "{not-json")
    try:
        ServerConfig.from_env()
        raise AssertionError("expected invalid JSON to fail")
    except ValueError as exc:
        assert "Invalid MCP_DOMAIN_TOKENS_JSON" in str(exc)

    monkeypatch.setenv("MCP_DOMAIN_TOKENS_JSON", json.dumps({"alpha": ALPHA_TOKEN}))
    monkeypatch.setenv("MCP_AUTH_TOKEN", "global-token-value1")
    try:
        ServerConfig.from_env()
        raise AssertionError("expected inconsistent auth to fail")
    except ValueError as exc:
        assert "Set only one" in str(exc)


def test_domain_tokens_accept_sha256_and_file(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    digest = hash_token(ALPHA_TOKEN)
    token_file = tmp_path / "tokens.json"
    token_file.write_text(json.dumps({"alpha": digest}), encoding="utf-8")
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.delenv("MCP_DOMAIN_TOKENS_JSON", raising=False)
    monkeypatch.setenv("MCP_DOMAIN_TOKENS_FILE", str(token_file))
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("MCP_AUTH_TOKEN_FILE", raising=False)
    monkeypatch.setenv("MCP_ALLOW_UNAUTHENTICATED", "false")
    cfg = ServerConfig.from_env()
    assert cfg.domain_token_hashes["alpha"] == digest


def test_write_kill_switch_and_token_validity(
    server_config: ServerConfig, write_files, monkeypatch
) -> None:
    with _client(server_config, monkeypatch, write_files) as client:
        ok = client.post(
            "/d/alpha/mcp",
            headers={
                "Authorization": f"Bearer {WRITE_BEARER}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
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
        write_files["kill"].write_text(json.dumps({"version": 1, "kill_switch": True}), encoding="utf-8")
        expired = json.loads(write_files["tokens"].read_text(encoding="utf-8"))
        expired["tokens"][0]["expires_at"] = "2000-01-01T00:00:00+00:00"
        write_files["tokens"].write_text(json.dumps(expired), encoding="utf-8")
        denied = client.post(
            "/d/alpha/mcp",
            headers={"Authorization": f"Bearer {WRITE_BEARER}"},
        )
    assert ok.status_code in {200, 406}
    assert denied.status_code == 401
