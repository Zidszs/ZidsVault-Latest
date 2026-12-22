from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

import oidc_auth
from admin import AdminConfig
from admin import create_app as create_admin_app
from oidc_auth import OidcAuthError, OidcConfig
from server import ServerConfig
from server import create_app as create_mcp_app
from tests.oidc_helpers import AUDIENCE, ISSUER, generate_rsa, mint_token
from write_auth import oidc_frontmatter_id

MCP_AUDIENCE = "zidsvault-mcp"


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


def _mcp_oidc_env(monkeypatch, jwks: dict) -> None:
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("OIDC_JWKS_URL", "https://idp.example.local/jwks")
    monkeypatch.setenv("OIDC_CLIENT_ID", AUDIENCE)
    monkeypatch.setenv("OIDC_MCP_AUDIENCE", MCP_AUDIENCE)
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    monkeypatch.delenv("MCP_API_KEYS_FILE", raising=False)
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)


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


def test_pr4_01_oidc_rejects_admin_token_at_boot_and_request(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setenv("ADMIN_TOKEN", "admin-token-value1")
    with pytest.raises(ValueError, match="ADMIN_TOKEN"):
        AdminConfig()

    token_file = tmp_path / "admin-token"
    token_file.write_text("admin-token-value1\n", encoding="utf-8")
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.setenv("ADMIN_TOKEN_FILE", str(token_file))
    with pytest.raises(ValueError, match="ADMIN_TOKEN"):
        AdminConfig()

    monkeypatch.delenv("ADMIN_TOKEN_FILE", raising=False)
    private_key, jwks = generate_rsa()
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    cfg = AdminConfig()
    with TestClient(create_admin_app(cfg)) as client:
        denied = client.get(
            "/api/status",
            headers={"Host": "127.0.0.1:18090", "Authorization": "Bearer admin-token-value1"},
        )
        allowed = client.get(
            "/api/status",
            headers={
                "Host": "127.0.0.1:18090",
                "Authorization": "Bearer " + mint_token(private_key, role="admin", scopes=[]),
            },
        )
    assert denied.status_code == 401
    assert allowed.status_code == 200


def test_pr4_02_oidc_mcp_logs_sub_limits_and_audience(
    vault_dir: Path, monkeypatch, capsys
) -> None:
    private_key, jwks = generate_rsa()
    _mcp_oidc_env(monkeypatch, jwks)
    monkeypatch.setenv("MCP_KEY_RATE_PER_MIN", "2")
    monkeypatch.setenv("MCP_KEY_MAX_CONCURRENCY", "8")
    editor = mint_token(
        private_key,
        role="editor",
        scopes=["alpha"],
        audience=MCP_AUDIENCE,
        extra={"sub": "editor-sub-9"},
    )
    viewer = mint_token(
        private_key,
        role="viewer",
        scopes=["alpha"],
        audience=MCP_AUDIENCE,
        extra={"sub": "viewer-sub-1"},
    )
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False)
    with TestClient(create_mcp_app(cfg)) as client:
        ok = _mcp(client, "alpha", editor)
        denied_scope = _mcp(client, "beta", editor)
        first = _mcp(client, "alpha", editor)
        limited = _mcp(client, "alpha", editor)
        viewer_ok = _mcp(client, "alpha", viewer)
    captured = capsys.readouterr().out
    assert ok.status_code in {200, 406}
    assert denied_scope.status_code == 403
    assert first.status_code in {200, 406}
    assert limited.status_code == 429
    assert limited.headers.get("retry-after")
    assert viewer_ok.status_code in {200, 406}
    assert "editor-sub-9" in captured
    assert '"role": "editor"' in captured or '"role":"editor"' in captured
    assert "scope-denied" in captured
    assert editor not in captured

    mcp_token = mint_token(
        private_key,
        role="editor",
        scopes=["alpha"],
        audience=MCP_AUDIENCE,
        extra={"sub": "mcp-sub-1"},
    )
    management_token = mint_token(private_key, role="editor", scopes=["alpha"], extra={"sub": "mgmt-sub"})
    with TestClient(create_mcp_app(cfg)) as client:
        accepted = _mcp(client, "alpha", mcp_token)
        rejected = _mcp(client, "alpha", management_token)
    assert accepted.status_code in {200, 406}
    assert rejected.status_code == 401


def test_pr4_02_mcp_requires_distinct_audience(vault_dir: Path, monkeypatch) -> None:
    private_key, jwks = generate_rsa()
    _mcp_oidc_env(monkeypatch, jwks)
    monkeypatch.delenv("OIDC_MCP_AUDIENCE", raising=False)
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False)
    with pytest.raises(ValueError, match="OIDC_MCP_AUDIENCE"):
        create_mcp_app(cfg)

    monkeypatch.setenv("OIDC_MCP_AUDIENCE", AUDIENCE)
    with pytest.raises(ValueError, match="OIDC_MCP_AUDIENCE"):
        create_mcp_app(cfg)

    monkeypatch.setenv("OIDC_MCP_AUDIENCE", MCP_AUDIENCE)
    token = mint_token(
        private_key, role="editor", scopes=["alpha"], audience=MCP_AUDIENCE, extra={"sub": "mcp-ok"}
    )
    with TestClient(create_mcp_app(cfg)) as client:
        allowed = _mcp(client, "alpha", token)
    assert allowed.status_code in {200, 406}


def test_pr4_03_jwks_stale_while_error_and_failure_cache(monkeypatch) -> None:
    private_key, jwks = generate_rsa()
    token = mint_token(private_key, role="admin", scopes=[])
    calls = {"n": 0}

    def fetch(_url: str):
        calls["n"] += 1
        if calls["n"] == 1:
            return jwks
        raise OidcAuthError("oidc endpoint unreachable")

    monkeypatch.setattr(oidc_auth, "_http_json", fetch)
    cfg = OidcConfig(
        enabled=True,
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://idp.example.local/jwks",
    )
    principal = cfg.verify(token)
    assert principal.subject == "user-admin"
    cfg._jwks_loaded_at = time.monotonic() - 301
    stale = cfg.verify(token)
    assert stale.role == "admin"
    assert calls["n"] == 2
    again = cfg.verify(token)
    assert again.role == "admin"
    assert calls["n"] == 2

    empty = OidcConfig(
        enabled=True,
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://idp.example.local/jwks",
    )
    calls["n"] = 0

    def always_fail(_url: str):
        calls["n"] += 1
        raise OidcAuthError("oidc endpoint unreachable")

    monkeypatch.setattr(oidc_auth, "_http_json", always_fail)
    with pytest.raises(OidcAuthError):
        empty.jwks()
    with pytest.raises(OidcAuthError):
        empty.jwks()
    assert calls["n"] == 1


def test_pr4_03_ensure_jwks_does_not_block_event_loop(monkeypatch) -> None:
    started = threading.Event()
    release = threading.Event()

    def slow(_url: str):
        started.set()
        release.wait(2)
        return {"keys": []}

    monkeypatch.setattr(oidc_auth, "_http_json", slow)
    cfg = OidcConfig(
        enabled=True,
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://idp.example.local/jwks",
    )

    async def run() -> bool:
        task = asyncio.create_task(cfg.ensure_jwks())
        saw_start = await asyncio.to_thread(started.wait, 1)
        progressed = bool(saw_start) and not task.done()
        release.set()
        await task
        return progressed

    assert asyncio.run(run()) is True


def test_pr4_05_readyz_hides_domain_names_and_status_filters_scopes(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=True)
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    with TestClient(create_mcp_app(cfg)) as client:
        ready = client.get("/readyz")
    body = ready.json()
    assert ready.status_code == 200
    assert "domains" not in body
    assert body["domains_count"] == 3
    dumped = json.dumps(body)
    assert "alpha" not in dumped
    assert "beta" not in dumped
    assert "setor.projeto" not in dumped

    private_key, jwks = generate_rsa()
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    allowed = tmp_path / "allowed.json"
    allowed.write_text(
        json.dumps({"version": 1, "kill_switch": True, "domains": ["alpha", "beta"]}),
        encoding="utf-8",
    )
    viewer = mint_token(private_key, role="viewer", scopes=["alpha"])
    admin = mint_token(private_key, role="admin", scopes=[])
    with TestClient(create_admin_app(AdminConfig())) as client:
        viewer_status = client.get(
            "/api/status",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {viewer}"},
        )
        viewer_config = client.get(
            "/api/config",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {viewer}"},
        )
        admin_status = client.get(
            "/api/status",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {admin}"},
        )
        admin_config = client.get(
            "/api/config",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {admin}"},
        )
    viewer_body = viewer_status.json()
    admin_body = admin_status.json()
    assert viewer_status.status_code == 200
    assert "path" not in viewer_body["vault"]
    assert viewer_body["vault"]["domains_count"] == 1
    assert viewer_body["public"]["allowed_domains"] == ["alpha"]
    assert "path" not in viewer_body["write"]["tokens_file"]
    assert "url" not in viewer_body["mcp"]
    assert "host" not in viewer_body["bind"]
    assert "port" not in viewer_body["bind"]
    assert "host" not in viewer_config.json()["bind"]
    assert "port" not in viewer_config.json()["bind"]
    assert "mcp_health_url" not in viewer_config.json()["bind"]
    assert "public_health_url" not in viewer_config.json()["bind"]
    assert admin_status.status_code == 200
    assert "path" in admin_body["vault"]
    assert "host" in admin_body["bind"]
    assert "port" in admin_body["bind"]
    assert "alpha" in admin_body["public"]["allowed_domains"]
    assert "beta" in admin_body["public"]["allowed_domains"]
    assert "mcp_health_url" in admin_config.json()["bind"]


def test_pr4_05_write_endpoint_strips_paths_for_viewer(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    private_key, jwks = generate_rsa()
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    viewer = mint_token(private_key, role="viewer", scopes=["alpha"])
    admin = mint_token(private_key, role="admin", scopes=[])
    with TestClient(create_admin_app(AdminConfig())) as client:
        viewer_write = client.get(
            "/api/write",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {viewer}"},
        )
        admin_write = client.get(
            "/api/write",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {admin}"},
        )
    assert viewer_write.status_code == 200
    viewer_body = viewer_write.json()["write"]
    assert "path" not in viewer_body["tokens_file"]
    assert "path" not in viewer_body["kill_file"]
    assert str(tmp_path) not in json.dumps(viewer_write.json())
    assert admin_write.status_code == 200
    admin_body = admin_write.json()["write"]
    assert "path" in admin_body["tokens_file"]
    assert "path" in admin_body["kill_file"]


def test_pr4_06_ui_escapes_mcp_fields_and_sets_csp(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    script = Path(__file__).resolve().parents[1] / "admin_static" / "app.js"
    source = script.read_text(encoding="utf-8")
    assert "escapeHtml(mcpBody.auth_mode" in source
    assert "escapeHtml(mcpBody.storage_backend" in source
    assert "escapeHtml(mcpDomains)" in source

    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("ADMIN_HOST", "127.0.0.1")
    monkeypatch.setenv("ADMIN_INIT_RUNTIME", "false")
    monkeypatch.delenv("OIDC_ENABLED", raising=False)
    monkeypatch.delenv("OIDC_ISSUER", raising=False)
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    with TestClient(create_admin_app(AdminConfig()), client=("127.0.0.1", 50000)) as client:
        page = client.get("/", headers={"Host": "127.0.0.1:18090"})
    csp = page.headers.get("content-security-policy", "")
    assert page.status_code == 200
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp


def _mcp_headers(bearer: str, session_id: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {bearer}",
    }
    if session_id:
        headers["mcp-session-id"] = session_id
    return headers


def _mcp_json(resp) -> dict:
    text = resp.text or ""
    if "data:" in text:
        for line in text.splitlines():
            if line.startswith("data:"):
                payload = json.loads(line[5:].strip())
                if isinstance(payload, dict):
                    return payload
    data = resp.json()
    return data if isinstance(data, dict) else {}


def test_pr4_10_oidc_frontmatter_hashes_sub(
    vault_dir: Path, write_files, monkeypatch, capsys
) -> None:
    private_key, jwks = generate_rsa()
    _mcp_oidc_env(monkeypatch, jwks)
    monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(write_files["tokens"]))
    monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(write_files["kill"]))
    monkeypatch.setenv("MCP_WRITE_VERSIONS_DIR", str(write_files["versions"]))
    subject = "editor-raw-sub"
    token = mint_token(
        private_key,
        role="editor",
        scopes=["alpha"],
        audience=MCP_AUDIENCE,
        extra={"sub": subject},
    )
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False)
    with TestClient(create_mcp_app(cfg)) as client:
        started = client.post(
            "/d/alpha/mcp",
            headers=_mcp_headers(token),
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
        session_id = started.headers.get("mcp-session-id")
        client.post(
            "/d/alpha/mcp",
            headers=_mcp_headers(token, session_id),
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        written = client.post(
            "/d/alpha/mcp",
            headers=_mcp_headers(token, session_id),
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "add_memory",
                    "arguments": {"context_id": "oidc-note", "content": "nota oidc de teste\n"},
                },
            },
        )
    captured = capsys.readouterr().out
    note = vault_dir / "Dominios" / "alpha" / "Contextos" / "oidc-note.md"
    assert started.status_code in {200, 406}
    assert written.status_code in {200, 406}
    body = _mcp_json(written)
    assert note.is_file(), body
    text = note.read_text(encoding="utf-8")
    expected = oidc_frontmatter_id(subject)
    assert f"zids_write_id: {expected}" in text
    assert subject not in text
    assert expected.startswith("oidc:")
    assert subject in captured
    assert '"evt": "oidc-write"' in captured or '"evt":"oidc-write"' in captured
