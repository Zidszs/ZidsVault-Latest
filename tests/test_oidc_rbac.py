from __future__ import annotations

from pathlib import Path

import pytest
from starlette.testclient import TestClient

from admin import AdminConfig, create_app
from oidc_auth import OidcConfig, OidcConfigError
from tests.oidc_helpers import AUDIENCE, ISSUER, generate_rsa, mint_token


def _admin_env(monkeypatch, vault_dir: Path, tmp_path: Path) -> None:
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("ADMIN_HOST", "127.0.0.1")
    monkeypatch.setenv("ADMIN_PORT", "18090")
    monkeypatch.setenv("ADMIN_INIT_RUNTIME", "true")
    monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(tmp_path / "write-tokens.json"))
    monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(tmp_path / "write-kill.json"))
    monkeypatch.setenv("GATE_TOKENS_FILE", str(tmp_path / "public-tokens.json"))
    monkeypatch.setenv("GATE_ALLOWED_FILE", str(tmp_path / "allowed.json"))
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(tmp_path / "api-keys.json"))
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("ADMIN_TOKEN_FILE", raising=False)
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("OIDC_JWKS_URL", "https://idp.example.local/jwks")
    monkeypatch.setenv("OIDC_CLIENT_ID", AUDIENCE)
    monkeypatch.setenv("ADMIN_PUBLIC_URL", "https://vault.example.local")


def _client(monkeypatch, vault_dir: Path, tmp_path: Path, jwks: dict):
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    return TestClient(create_app(AdminConfig()))


def _auth(token: str) -> dict[str, str]:
    return {"Host": "127.0.0.1:18090", "Authorization": f"Bearer {token}"}


def test_oidc_misconfig_fails_closed(monkeypatch, vault_dir: Path, tmp_path: Path) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.delenv("OIDC_AUDIENCE", raising=False)
    monkeypatch.delenv("OIDC_CLIENT_ID", raising=False)
    with pytest.raises((ValueError, OidcConfigError)):
        AdminConfig()


def test_rbac_four_roles_with_simulated_jwks(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    private_key, jwks = generate_rsa()
    tokens = {
        "viewer": mint_token(private_key, role="viewer", scopes=["alpha"]),
        "editor": mint_token(private_key, role="editor", scopes=["alpha"]),
        "scope_admin": mint_token(private_key, role="scope_admin", scopes=["alpha"]),
        "admin": mint_token(private_key, role="admin", scopes=[]),
        "unknown": mint_token(private_key, role="owner", scopes=["alpha"]),
        "expired": mint_token(private_key, role="admin", expires_in=-30),
    }
    headers_host = {"Host": "127.0.0.1:18090"}
    with _client(monkeypatch, vault_dir, tmp_path, jwks) as client:
        missing = client.get("/api/status", headers=headers_host)
        invalid = client.get("/api/status", headers=_auth("not-a-jwt"))
        unknown = client.get("/api/status", headers=_auth(tokens["unknown"]))
        expired = client.get("/api/status", headers=_auth(tokens["expired"]))

        viewer_status = client.get("/api/status", headers=_auth(tokens["viewer"]))
        viewer_domains = client.get("/api/domains", headers=_auth(tokens["viewer"]))
        viewer_create = client.post("/api/domains", headers=_auth(tokens["viewer"]), json={"name": "gamma"})
        viewer_key = client.post(
            "/api/keys", headers=_auth(tokens["viewer"]), json={"scopes": ["alpha"]}
        )
        viewer_write = client.post(
            "/api/write/tokens",
            headers=_auth(tokens["viewer"]),
            json={"domain": "alpha", "days": 1},
        )

        editor_write_ok = client.post(
            "/api/write/tokens",
            headers=_auth(tokens["editor"]),
            json={"domain": "alpha", "days": 1},
        )
        editor_write_other = client.post(
            "/api/write/tokens",
            headers=_auth(tokens["editor"]),
            json={"domain": "beta", "days": 1},
        )
        editor_key = client.post(
            "/api/keys", headers=_auth(tokens["editor"]), json={"scopes": ["alpha"]}
        )

        scope_create = client.post(
            "/api/domains", headers=_auth(tokens["scope_admin"]), json={"name": "alpha.novo"}
        )
        scope_create_other = client.post(
            "/api/domains", headers=_auth(tokens["scope_admin"]), json={"name": "beta"}
        )
        scope_key = client.post(
            "/api/keys",
            headers=_auth(tokens["scope_admin"]),
            json={"name": "alpha-group", "scopes": ["alpha"]},
        )
        scope_key_other = client.post(
            "/api/keys",
            headers=_auth(tokens["scope_admin"]),
            json={"scopes": ["beta"]},
        )
        key_id = scope_key.json()["key"]["id"]
        bearer_once = scope_key.json()["bearer"]
        listed = client.get("/api/keys", headers=_auth(tokens["scope_admin"]))
        rotated = client.post(
            f"/api/keys/{key_id}/rotate", headers=_auth(tokens["scope_admin"]), json={}
        )
        revoked = client.post(
            f"/api/keys/{key_id}/revoke", headers=_auth(tokens["scope_admin"]), json={}
        )
        delete_headers = _auth(tokens["scope_admin"])
        delete_headers["Content-Type"] = "application/json"
        deleted = client.delete(f"/api/keys/{key_id}", headers=delete_headers)

        admin_kill = client.post(
            "/api/write/kill", headers=_auth(tokens["admin"]), json={"kill_switch": True}
        )
        viewer_kill = client.post(
            "/api/write/kill", headers=_auth(tokens["viewer"]), json={"kill_switch": False}
        )

    names = [item["name"] for item in viewer_domains.json()["domains"]]
    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert unknown.status_code == 403
    assert expired.status_code == 401
    assert viewer_status.status_code == 200
    assert names == ["alpha"]
    assert viewer_create.status_code == 403
    assert viewer_key.status_code == 403
    assert viewer_write.status_code == 403
    assert editor_write_ok.status_code == 201
    assert editor_write_other.status_code == 403
    assert editor_key.status_code == 403
    assert scope_create.status_code == 201
    assert scope_create_other.status_code == 403
    assert scope_key.status_code == 201
    assert bearer_once
    assert bearer_once not in str(listed.json())
    assert scope_key_other.status_code == 403
    assert rotated.status_code == 200
    assert rotated.json()["bearer"]
    assert revoked.status_code == 200
    assert deleted.status_code == 200
    assert admin_kill.status_code == 200
    assert viewer_kill.status_code == 403


def test_localhost_admin_token_when_oidc_off(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("ADMIN_HOST", "127.0.0.1")
    monkeypatch.setenv("ADMIN_INIT_RUNTIME", "false")
    monkeypatch.delenv("OIDC_ENABLED", raising=False)
    monkeypatch.delenv("OIDC_ISSUER", raising=False)
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    cfg = AdminConfig()
    with TestClient(create_app(cfg), client=("127.0.0.1", 50000)) as client:
        status = client.get("/api/status", headers={"Host": "127.0.0.1:18090"})
        keys = client.get("/api/keys", headers={"Host": "127.0.0.1:18090"})
    assert status.status_code == 200
    assert keys.status_code == 200
    assert cfg.oidc.enabled is False
    assert cfg.https is False
