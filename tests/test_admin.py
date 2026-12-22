from __future__ import annotations

from pathlib import Path

import pytest
from starlette.testclient import TestClient

from admin import AdminConfig, create_app


def _admin_env(monkeypatch, vault_dir: Path, tmp_path: Path, host: str) -> None:
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("ADMIN_HOST", host)
    monkeypatch.setenv("ADMIN_PORT", "18090")
    monkeypatch.setenv("ADMIN_INIT_RUNTIME", "false")
    monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(tmp_path / "write-tokens.json"))
    monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(tmp_path / "write-kill.json"))
    monkeypatch.setenv("GATE_TOKENS_FILE", str(tmp_path / "public-tokens.json"))
    monkeypatch.setenv("GATE_ALLOWED_FILE", str(tmp_path / "allowed.json"))
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("ADMIN_TOKEN_FILE", raising=False)
    monkeypatch.delenv("OIDC_ENABLED", raising=False)
    monkeypatch.delenv("OIDC_ISSUER", raising=False)


def test_localhost_admin_stays_open(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path, "127.0.0.1")
    cfg = AdminConfig()
    with TestClient(create_app(cfg), client=("127.0.0.1", 50000)) as client:
        headers = {"Host": "127.0.0.1:18090"}
        status = client.get("/api/status", headers=headers)
        health = client.get("/healthz", headers=headers)
    assert health.status_code == 200
    assert status.status_code == 200
    assert status.json()["ok"] is True


def test_admin_lists_dotted_scope_id(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path, "127.0.0.1")
    cfg = AdminConfig()
    headers = {"Host": "127.0.0.1:18090"}
    with TestClient(create_app(cfg), client=("127.0.0.1", 50000)) as client:
        listed = client.get("/api/domains", headers=headers)
        detail = client.get("/api/domains/setor.projeto", headers=headers)
        created = client.post("/api/domains", headers=headers, json={"name": "eng.api"})
        listed_after = client.get("/api/domains", headers=headers)
    names = [item["name"] for item in listed.json()["domains"]]
    assert "setor.projeto" in names
    assert "setorprojeto" not in names
    assert detail.status_code == 200
    assert detail.json()["domain"]["name"] == "setor.projeto"
    assert created.status_code == 201
    assert created.json()["domain"]["name"] == "eng.api"
    after = [item["name"] for item in listed_after.json()["domains"]]
    assert "eng.api" in after
    assert (vault_dir / "Dominios" / "setor.projeto").is_dir()
    assert (vault_dir / "Dominios" / "eng.api").is_dir()


def test_admin_refuses_non_loopback_without_oidc(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path, "0.0.0.0")
    with pytest.raises(ValueError, match="loopback"):
        AdminConfig()


def test_filesystem_admin_keeps_local_write_controls(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path, "127.0.0.1")
    monkeypatch.setenv("STORAGE_BACKEND", "filesystem")
    cfg = AdminConfig()
    headers = {"Host": "127.0.0.1:18090"}
    with TestClient(create_app(cfg), client=("127.0.0.1", 50000)) as client:
        status = client.get("/api/status", headers=headers)
        write = client.get("/api/write", headers=headers)
    assert status.status_code == 200
    assert status.json()["write"]["enabled"] is True
    assert write.status_code == 200
    assert write.json()["write"]["enabled"] is True
