from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from api_keys import FileKeyStore
from oidc_auth import OidcConfig
from server import ServerConfig, create_app
from storage import make_snippet_with_meta, tokenize
from telemetry import FileTelemetryStore, reset_telemetry_store
from tests.conftest import ALPHA_TOKEN, WRITE_BEARER
from tests.oidc_helpers import AUDIENCE, ISSUER, generate_rsa, mint_token

MCP_AUDIENCE = "zidsvault-mcp"


def _headers(bearer: str | None, session_id: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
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


def _tool_result(payload: dict) -> dict:
    result = payload.get("result")
    return result if isinstance(result, dict) else {}


def _tool_text(payload: dict) -> str:
    content = _tool_result(payload).get("content") or []
    parts = []
    for item in content:
        if isinstance(item, dict) and isinstance(item.get("text"), str):
            parts.append(item["text"])
    return "\n".join(parts)


def _initialize(client: TestClient, path: str, bearer: str | None):
    return client.post(
        path,
        headers=_headers(bearer),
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


def _session(client: TestClient, path: str, bearer: str) -> str | None:
    started = _initialize(client, path, bearer)
    session_id = started.headers.get("mcp-session-id")
    client.post(
        path,
        headers=_headers(bearer, session_id),
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    return session_id


def _rpc(
    client: TestClient,
    path: str,
    bearer: str,
    session_id: str | None,
    method: str,
    params: dict,
    rpc_id: int = 2,
):
    return client.post(
        path,
        headers=_headers(bearer, session_id),
        json={"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params},
    )


def _call(client: TestClient, path: str, bearer: str, session_id: str | None, name: str, arguments: dict):
    return _rpc(client, path, bearer, session_id, "tools/call", {"name": name, "arguments": arguments})


def _keys_env(monkeypatch, tmp_path: Path) -> Path:
    path = tmp_path / "api-keys.json"
    path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(tmp_path / "mcp-calls.json"))
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    monkeypatch.delenv("OIDC_ENABLED", raising=False)
    monkeypatch.delenv("OIDC_ISSUER", raising=False)
    reset_telemetry_store()
    return path


def _assert_jsonrpc_error(resp, status: int) -> dict:
    assert resp.status_code == status
    body = resp.json()
    assert body["jsonrpc"] == "2.0"
    assert "id" in body
    assert isinstance(body.get("error"), dict)
    assert "code" in body["error"]
    assert isinstance(body["error"].get("message"), str) and body["error"]["message"]
    dumped = json.dumps(body)
    assert "alpha-token" not in dumped
    return body


def test_make_snippet_marks_truncation() -> None:
    short, truncated_short = make_snippet_with_meta("texto curto", tokenize("texto"))
    assert truncated_short is False
    assert short == "texto curto"
    long = ("palavra " * 80) + "alvo " + ("resto " * 80)
    snippet, truncated = make_snippet_with_meta(long, tokenize("alvo"))
    assert truncated is True
    assert "alvo" in snippet
    assert len(snippet) < len(long)


def test_app_errors_set_is_error(server_config: ServerConfig, monkeypatch) -> None:
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    with TestClient(create_app(server_config)) as client:
        session_id = _session(client, "/d/alpha/mcp", ALPHA_TOKEN)
        slash = _call(client, "/d/alpha/mcp", ALPHA_TOKEN, session_id, "read_memory_path", {"path": "/"})
        missing = _call(
            client,
            "/d/alpha/mcp",
            ALPHA_TOKEN,
            session_id,
            "read_memory_path",
            {"path": "Conhecimento/nao-existe.md"},
        )
        outside = _call(
            client,
            "/d/alpha/mcp",
            ALPHA_TOKEN,
            session_id,
            "read_memory_path",
            {"path": "../beta/Contextos/nota.md"},
        )
        empty = _call(client, "/d/alpha/mcp", ALPHA_TOKEN, session_id, "search_memories", {"query": "   "})
        ok = _call(
            client,
            "/d/alpha/mcp",
            ALPHA_TOKEN,
            session_id,
            "read_memory_path",
            {"path": "Contextos/nota.md"},
        )
    for resp in (slash, missing, outside, empty):
        assert resp.status_code in {200, 406}
        payload = _mcp_json(resp)
        assert _tool_result(payload).get("isError") is True
        assert "Error:" in _tool_text(payload)
    ok_payload = _mcp_json(ok)
    assert _tool_result(ok_payload).get("isError") is False
    assert "memoria alpha unica" in _tool_text(ok_payload)


def test_search_tools_name_folders_and_cross_hint(
    vault_dir: Path, server_config: ServerConfig, monkeypatch
) -> None:
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    contextos = vault_dir / "Dominios" / "alpha" / "Contextos" / "nota.md"
    contextos.unlink()
    with TestClient(create_app(server_config)) as client:
        session_id = _session(client, "/d/alpha/mcp", ALPHA_TOKEN)
        listed = _rpc(client, "/d/alpha/mcp", ALPHA_TOKEN, session_id, "tools/list", {})
        memories = _call(
            client, "/d/alpha/mcp", ALPHA_TOKEN, session_id, "search_memories", {"query": "isolamento"}
        )
        listed_mem = _call(client, "/d/alpha/mcp", ALPHA_TOKEN, session_id, "list_memories", {})
        knowledge = _call(
            client,
            "/d/alpha/mcp",
            ALPHA_TOKEN,
            session_id,
            "search_vault_knowledge",
            {"query": "memoria-inexistente-xyz"},
        )
    tools = {item["name"]: item for item in (_mcp_json(listed).get("result") or {}).get("tools") or []}
    assert "Contextos/" in (tools["search_memories"].get("description") or "")
    assert "Conhecimento/" in (tools["search_vault_knowledge"].get("description") or "")
    mem_text = _tool_text(_mcp_json(memories))
    list_text = _tool_text(_mcp_json(listed_mem))
    know_text = _tool_text(_mcp_json(knowledge))
    assert "Contextos/" in mem_text
    assert "search_vault_knowledge" in mem_text
    assert "Conhecimento/" in mem_text
    assert "search_vault_knowledge" in list_text
    assert "Conhecimento/" in know_text
    assert "search_memories" not in know_text or "Contextos/" in know_text


def test_knowledge_search_marks_truncated_path(
    vault_dir: Path, server_config: ServerConfig, monkeypatch
) -> None:
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    long_body = "# Longo\n\n" + ("bloco de conhecimento isolamento " * 80)
    (vault_dir / "Dominios" / "alpha" / "Conhecimento" / "00 - Base.md").write_text(long_body, encoding="utf-8")
    with TestClient(create_app(server_config)) as client:
        session_id = _session(client, "/d/alpha/mcp", ALPHA_TOKEN)
        found = _call(
            client,
            "/d/alpha/mcp",
            ALPHA_TOKEN,
            session_id,
            "search_vault_knowledge",
            {"query": "isolamento", "limit": 3},
        )
    text = _tool_text(_mcp_json(found))
    assert "path: Conhecimento/00 - Base.md" in text
    assert "truncated: true" in text
    assert 'read_memory_path path="Conhecimento/00 - Base.md"' in text


def test_tools_list_hides_writes_for_readonly_api_key(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    keys_path = _keys_env(monkeypatch, tmp_path)
    store = FileKeyStore(keys_path)
    _rec, bearer = store.issue(["alpha"], name="leitura")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        session_id = _session(client, "/d/alpha/mcp", bearer)
        listed = _rpc(client, "/d/alpha/mcp", bearer, session_id, "tools/list", {})
        denied = _call(
            client,
            "/d/alpha/mcp",
            bearer,
            session_id,
            "add_memory",
            {"context_id": "nova", "content": "nao deve gravar\n"},
        )
    names = [item["name"] for item in (_mcp_json(listed).get("result") or {}).get("tools") or []]
    assert "search_memories" in names
    assert "search_vault_knowledge" in names
    assert "add_memory" not in names
    assert "update_memory" not in names
    assert "replace_memory_content" not in names
    assert "delete_memory" not in names
    payload = _mcp_json(denied)
    assert _tool_result(payload).get("isError") is True
    assert not (vault_dir / "Dominios" / "alpha" / "Contextos" / "nova.md").exists()


def test_tools_list_shows_writes_for_write_token(
    server_config: ServerConfig, write_files, monkeypatch
) -> None:
    monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(write_files["tokens"]))
    monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(write_files["kill"]))
    monkeypatch.setenv("MCP_WRITE_VERSIONS_DIR", str(write_files["versions"]))
    with TestClient(create_app(server_config)) as client:
        session_id = _session(client, "/d/alpha/mcp", WRITE_BEARER)
        listed = _rpc(client, "/d/alpha/mcp", WRITE_BEARER, session_id, "tools/list", {})
    names = [item["name"] for item in (_mcp_json(listed).get("result") or {}).get("tools") or []]
    assert "add_memory" in names
    assert "update_memory" in names


def test_tools_list_viewer_hides_writes_editor_shows(
    vault_dir: Path, write_files, monkeypatch
) -> None:
    private_key, jwks = generate_rsa()
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("OIDC_JWKS_URL", "https://idp.example.local/jwks")
    monkeypatch.setenv("OIDC_CLIENT_ID", AUDIENCE)
    monkeypatch.setenv("OIDC_MCP_AUDIENCE", MCP_AUDIENCE)
    monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(write_files["tokens"]))
    monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(write_files["kill"]))
    monkeypatch.setenv("MCP_WRITE_VERSIONS_DIR", str(write_files["versions"]))
    monkeypatch.delenv("MCP_API_KEYS_FILE", raising=False)
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    viewer = mint_token(private_key, role="viewer", scopes=["alpha"], audience=MCP_AUDIENCE)
    editor = mint_token(private_key, role="editor", scopes=["alpha"], audience=MCP_AUDIENCE)
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False)
    with TestClient(create_app(cfg)) as client:
        viewer_session = _session(client, "/d/alpha/mcp", viewer)
        editor_session = _session(client, "/d/alpha/mcp", editor)
        viewer_list = _rpc(client, "/d/alpha/mcp", viewer, viewer_session, "tools/list", {})
        editor_list = _rpc(client, "/d/alpha/mcp", editor, editor_session, "tools/list", {})
        viewer_write = _call(
            client,
            "/d/alpha/mcp",
            viewer,
            viewer_session,
            "add_memory",
            {"context_id": "viewer-note", "content": "nao deve gravar\n"},
        )
    viewer_names = [item["name"] for item in (_mcp_json(viewer_list).get("result") or {}).get("tools") or []]
    editor_names = [item["name"] for item in (_mcp_json(editor_list).get("result") or {}).get("tools") or []]
    assert "add_memory" not in viewer_names
    assert "update_memory" not in viewer_names
    assert "add_memory" in editor_names
    assert _tool_result(_mcp_json(viewer_write)).get("isError") is True
    assert not (vault_dir / "Dominios" / "alpha" / "Contextos" / "viewer-note.md").exists()


def test_mcp_http_errors_use_jsonrpc_envelope(
    vault_dir: Path, tmp_path: Path, monkeypatch, server_config: ServerConfig
) -> None:
    keys_path = _keys_env(monkeypatch, tmp_path)
    store = FileKeyStore(keys_path)
    rec, bearer = store.issue(["alpha"], name="envelope")
    monkeypatch.setenv("MCP_KEY_RATE_PER_MIN", "2")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        missing = client.post(
            "/d/alpha/mcp",
            headers=_headers(None),
            json={"jsonrpc": "2.0", "id": 9, "method": "ping"},
        )
        forbidden = _initialize(client, "/d/beta/mcp", bearer)
        first = _initialize(client, "/d/alpha/mcp", bearer)
        second = _initialize(client, "/d/alpha/mcp", bearer)
        limited = _initialize(client, "/d/alpha/mcp", bearer)
    missing_body = _assert_jsonrpc_error(missing, 401)
    forbidden_body = _assert_jsonrpc_error(forbidden, 403)
    limited_body = _assert_jsonrpc_error(limited, 429)
    assert first.status_code in {200, 406}
    assert second.status_code in {200, 406}
    assert missing.headers.get("www-authenticate")
    assert limited.headers.get("retry-after")
    assert rec["id"] not in json.dumps(limited_body)
    assert bearer not in json.dumps(forbidden_body)
    assert bearer not in json.dumps(missing_body)
    assert "not authorized" in forbidden_body["error"]["message"]
    assert ALPHA_TOKEN not in json.dumps(missing_body)
    with TestClient(create_app(server_config)) as domain_client:
        wrong = domain_client.post(
            "/d/alpha/mcp",
            headers=_headers("beta-token-value-0002"),
            json={"jsonrpc": "2.0", "id": 3, "method": "ping"},
        )
    _assert_jsonrpc_error(wrong, 401)


def test_pr6_11_jsonrpc_403_keeps_preauth_telemetry(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    keys_path = _keys_env(monkeypatch, tmp_path)
    metrics_path = tmp_path / "mcp-calls.json"
    store = FileKeyStore(keys_path)
    rec, bearer = store.issue(["alpha"], name="alpha-only")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        anonymous = client.post(
            "/d/_template/mcp",
            headers=_headers(None),
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        allowed = _initialize(client, "/d/alpha/mcp", bearer)
        scoped = _initialize(client, "/d/beta/mcp", bearer)
    _assert_jsonrpc_error(anonymous, 403)
    assert allowed.status_code in {200, 406}
    _assert_jsonrpc_error(scoped, 403)
    raw = json.loads(metrics_path.read_text(encoding="utf-8"))
    events = raw.get("events") or []
    persisted_403 = [item for item in events if int(item.get("status") or 0) == 403]
    assert persisted_403
    assert all(item.get("key_id") == rec["id"] for item in persisted_403)
    leaked = [
        item
        for item in events
        if int(item.get("status") or 0) == 403 and item.get("domain") in {None, "invalid", "_template"}
    ]
    assert leaked == []
    snap = FileTelemetryStore(metrics_path).snapshot()
    assert snap["overview"]["blocked_403"] >= 1


def test_multi_domain_mcp_endpoint(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    keys_path = _keys_env(monkeypatch, tmp_path)
    metrics_path = tmp_path / "mcp-calls.json"
    store = FileKeyStore(keys_path)
    rec, bearer = store.issue(["alpha", "setor.projeto"], name="multi")
    _other, other_bearer = store.issue(["beta"], name="beta")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        missing = client.post("/mcp", headers=_headers(None), json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        huge = client.post(
            "/mcp",
            headers={**_headers(None), "Content-Length": str((1 << 20) + 10)},
            content=b"{}",
        )
        session_id = _session(client, "/mcp", bearer)
        listed = _rpc(client, "/mcp", bearer, session_id, "tools/list", {})
        domains = _call(client, "/mcp", bearer, session_id, "list_authorized_domains", {})
        search = _call(
            client,
            "/mcp",
            bearer,
            session_id,
            "search_vault_knowledge",
            {"domain": "alpha", "query": "isolamento", "limit": 3},
        )
        denied = _call(
            client,
            "/mcp",
            bearer,
            session_id,
            "read_memory_path",
            {"domain": "beta", "path": "Contextos/nota.md"},
        )
        ghost = _call(
            client,
            "/mcp",
            bearer,
            session_id,
            "read_memory_path",
            {"domain": "naoexiste", "path": "Contextos/nota.md"},
        )
        scoped_ok = _initialize(client, "/d/alpha/mcp", bearer)
        too_big = client.post(
            "/mcp",
            headers={**_headers(bearer), "Content-Length": str((1 << 20) + 8)},
            content=b"{}",
        )
        other_session = _session(client, "/mcp", other_bearer)
        other_domains = _call(client, "/mcp", other_bearer, other_session, "list_authorized_domains", {})
    _assert_jsonrpc_error(missing, 401)
    assert huge.status_code == 401
    names = [item["name"] for item in (_mcp_json(listed).get("result") or {}).get("tools") or []]
    assert "list_authorized_domains" in names
    listed_tools = (_mcp_json(listed).get("result") or {}).get("tools") or []
    search_schema = next(item for item in listed_tools if item["name"] == "search_vault_knowledge")
    assert "domain" in ((search_schema.get("inputSchema") or {}).get("properties") or {})
    domain_text = _tool_text(_mcp_json(domains))
    assert "alpha" in domain_text
    assert "setor.projeto" in domain_text
    assert "beta" not in domain_text
    assert _tool_result(_mcp_json(search)).get("isError") is False
    denied_body = _assert_jsonrpc_error(denied, 403)
    ghost_body = _assert_jsonrpc_error(ghost, 403)
    assert denied_body["error"]["message"] == ghost_body["error"]["message"]
    assert "beta" not in denied_body["error"]["message"]
    assert "naoexiste" not in ghost_body["error"]["message"]
    assert scoped_ok.status_code in {200, 406}
    assert too_big.status_code == 413
    other_text = _tool_text(_mcp_json(other_domains))
    assert "beta" in other_text
    assert "alpha" not in other_text
    listed_keys = {item["id"]: item for item in FileKeyStore(keys_path).list_keys()}
    snap = FileTelemetryStore(metrics_path).snapshot()
    assert snap["keys"][rec["id"]]["total_requests"] >= 1
    assert "alpha" in snap["keys"][rec["id"]]["domains"]
    raw = metrics_path.read_text(encoding="utf-8")
    assert bearer not in raw
    assert listed_keys[rec["id"]]["id"] == rec["id"]


def test_domain_route_tools_have_no_domain_argument(server_config: ServerConfig, monkeypatch) -> None:
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    with TestClient(create_app(server_config)) as client:
        session_id = _session(client, "/d/alpha/mcp", ALPHA_TOKEN)
        listed = _rpc(client, "/d/alpha/mcp", ALPHA_TOKEN, session_id, "tools/list", {})
        scoped = _call(
            client,
            "/d/alpha/mcp",
            ALPHA_TOKEN,
            session_id,
            "search_vault_knowledge",
            {"query": "isolamento", "limit": 2},
        )
    tools = (_mcp_json(listed).get("result") or {}).get("tools") or []
    names = [item["name"] for item in tools]
    assert "list_authorized_domains" not in names
    search = next(item for item in tools if item["name"] == "search_vault_knowledge")
    props = (search.get("inputSchema") or {}).get("properties") or {}
    assert "domain" not in props
    assert _tool_result(_mcp_json(scoped)).get("isError") is False


def _too_large_headers(bearer: str) -> dict[str, str]:
    headers = _headers(bearer)
    headers["Content-Length"] = str((1 << 20) + 32)
    return headers


def test_consecutive_413_does_not_lock_concurrency_slot(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    keys_path = _keys_env(monkeypatch, tmp_path)
    store = FileKeyStore(keys_path)
    _rec, bearer = store.issue(["alpha"], name="slot")
    monkeypatch.setenv("MCP_KEY_MAX_CONCURRENCY", "1")
    monkeypatch.setenv("MCP_KEY_RATE_PER_MIN", "60")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        for _ in range(10):
            declared = client.post("/d/alpha/mcp", headers=_too_large_headers(bearer), content=b"{}")
            streamed = client.post(
                "/d/alpha/mcp",
                headers=_headers(bearer),
                content=b"x" * ((1 << 20) + 8),
            )
            multi = client.post("/mcp", headers=_too_large_headers(bearer), content=b"{}")
            assert declared.status_code == 413
            assert streamed.status_code == 413
            assert multi.status_code == 413
        after_domain = _initialize(client, "/d/alpha/mcp", bearer)
        after_multi = _initialize(client, "/mcp", bearer)
    assert after_domain.status_code in {200, 406}
    assert after_multi.status_code in {200, 406}


def test_mcp_audit_records_domain_key_and_oidc_sub(
    vault_dir: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    keys_path = _keys_env(monkeypatch, tmp_path)
    store = FileKeyStore(keys_path)
    rec, bearer = store.issue(["alpha"], name="audit-key")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_app(cfg)) as client:
        session_id = _session(client, "/mcp", bearer)
        allowed = _call(
            client,
            "/mcp",
            bearer,
            session_id,
            "search_vault_knowledge",
            {"domain": "alpha", "query": "isolamento", "limit": 2},
        )
        denied = _call(
            client,
            "/mcp",
            bearer,
            session_id,
            "read_memory_path",
            {"domain": "beta", "path": "Contextos/nota.md"},
        )
    key_logs = capsys.readouterr().out
    assert allowed.status_code in {200, 406}
    assert denied.status_code == 403
    assert '"evt": "mcp-call"' in key_logs or '"evt":"mcp-call"' in key_logs
    assert rec["id"] in key_logs
    assert '"scope": "alpha"' in key_logs or '"scope":"alpha"' in key_logs
    assert '"scope": "beta"' in key_logs or '"scope":"beta"' in key_logs
    assert bearer not in key_logs
    assert '"route": "/mcp"' in key_logs or '"route":"/mcp"' in key_logs

    private_key, jwks = generate_rsa()
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("OIDC_JWKS_URL", "https://idp.example.local/jwks")
    monkeypatch.setenv("OIDC_CLIENT_ID", AUDIENCE)
    monkeypatch.setenv("OIDC_MCP_AUDIENCE", MCP_AUDIENCE)
    monkeypatch.delenv("MCP_API_KEYS_FILE", raising=False)
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    subject = "user-viewer"
    token = mint_token(
        private_key,
        role="viewer",
        scopes=["alpha"],
        audience=MCP_AUDIENCE,
        extra={"sub": subject},
    )
    oidc_cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False)
    with TestClient(create_app(oidc_cfg)) as client:
        session_id = _session(client, "/mcp", token)
        ok = _call(
            client,
            "/mcp",
            token,
            session_id,
            "list_memories",
            {"domain": "alpha"},
        )
        blocked = _call(
            client,
            "/mcp",
            token,
            session_id,
            "list_memories",
            {"domain": "beta"},
        )
    oidc_logs = capsys.readouterr().out
    assert ok.status_code in {200, 406}
    assert blocked.status_code == 403
    assert '"evt": "oidc-auth"' in oidc_logs or '"evt":"oidc-auth"' in oidc_logs
    assert subject in oidc_logs
    assert '"scope": "alpha"' in oidc_logs or '"scope":"alpha"' in oidc_logs
    assert '"scope": "beta"' in oidc_logs or '"scope":"beta"' in oidc_logs
    assert token not in oidc_logs
