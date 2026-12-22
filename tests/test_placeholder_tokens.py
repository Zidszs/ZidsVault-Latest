from __future__ import annotations

import json
from pathlib import Path

import pytest

from server import ServerConfig, hash_token, is_placeholder_token, normalize_stored_token
from tests.conftest import ALPHA_TOKEN

PLACEHOLDER_DOMAIN = "REPLACE_WITH_STRONG_NOTAS_TOKEN"
PLACEHOLDER_GLOBAL = "REPLACE_WITH_STRONG_DEV_TOKEN"


def _prepare_from_env(monkeypatch, vault_dir: Path) -> None:
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("MCP_ALLOW_UNAUTHENTICATED", "false")
    monkeypatch.delenv("MCP_DOMAIN_TOKENS_JSON", raising=False)
    monkeypatch.delenv("MCP_DOMAIN_TOKENS_FILE", raising=False)
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("MCP_AUTH_TOKEN_FILE", raising=False)


def test_placeholder_prefix_is_detected() -> None:
    assert is_placeholder_token(PLACEHOLDER_DOMAIN)
    assert is_placeholder_token(f"sha256:{PLACEHOLDER_DOMAIN}")
    assert not is_placeholder_token(ALPHA_TOKEN)
    with pytest.raises(ValueError, match="REPLACE_WITH_"):
        normalize_stored_token(PLACEHOLDER_DOMAIN, label="MCP_AUTH_TOKEN")
    assert normalize_stored_token(ALPHA_TOKEN, label="scope") == hash_token(ALPHA_TOKEN)


def test_from_env_refuses_placeholder_domain_token(vault_dir: Path, monkeypatch) -> None:
    _prepare_from_env(monkeypatch, vault_dir)
    monkeypatch.setenv("MCP_DOMAIN_TOKENS_JSON", json.dumps({"alpha": PLACEHOLDER_DOMAIN}))
    with pytest.raises(ValueError, match="REPLACE_WITH_"):
        ServerConfig.from_env()


def test_from_env_refuses_placeholder_domain_token_file(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    token_file = tmp_path / "tokens.json"
    token_file.write_text(json.dumps({"alpha": PLACEHOLDER_DOMAIN}), encoding="utf-8")
    _prepare_from_env(monkeypatch, vault_dir)
    monkeypatch.setenv("MCP_DOMAIN_TOKENS_FILE", str(token_file))
    with pytest.raises(ValueError, match="REPLACE_WITH_"):
        ServerConfig.from_env()


def test_from_env_refuses_placeholder_auth_token(vault_dir: Path, monkeypatch) -> None:
    _prepare_from_env(monkeypatch, vault_dir)
    monkeypatch.setenv("MCP_AUTH_TOKEN", PLACEHOLDER_GLOBAL)
    with pytest.raises(ValueError, match="REPLACE_WITH_"):
        ServerConfig.from_env()


def test_from_env_refuses_placeholder_auth_token_file(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    token_file = tmp_path / "mcp_auth_token"
    token_file.write_text(PLACEHOLDER_GLOBAL + "\n", encoding="utf-8")
    _prepare_from_env(monkeypatch, vault_dir)
    monkeypatch.setenv("MCP_AUTH_TOKEN_FILE", str(token_file))
    with pytest.raises(ValueError, match="REPLACE_WITH_"):
        ServerConfig.from_env()


def test_from_env_accepts_generated_domain_token(vault_dir: Path, monkeypatch) -> None:
    _prepare_from_env(monkeypatch, vault_dir)
    monkeypatch.setenv("MCP_DOMAIN_TOKENS_JSON", json.dumps({"alpha": ALPHA_TOKEN}))
    cfg = ServerConfig.from_env()
    assert cfg.domain_token_hashes["alpha"] == hash_token(ALPHA_TOKEN)
