from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from admin import AdminConfig
from admin import create_app as create_admin_app
from api_keys import FileKeyStore
from oidc_auth import OidcConfig
from server import ServerConfig
from server import create_app as create_mcp_app
from telemetry import FileTelemetryStore, reset_telemetry_store
from tests.oidc_helpers import AUDIENCE, ISSUER, generate_rsa, mint_token

LOOPBACK = ("127.0.0.1", 50000)
HOST = {"Host": "127.0.0.1:18090"}


def _admin_env(monkeypatch, vault_dir: Path, tmp_path: Path) -> None:
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("ADMIN_HOST", "127.0.0.1")
    monkeypatch.setenv("ADMIN_PORT", "18090")
    monkeypatch.setenv("ADMIN_INIT_RUNTIME", "false")
    monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(tmp_path / "write-tokens.json"))
    monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(tmp_path / "write-kill.json"))
    monkeypatch.setenv("GATE_TOKENS_FILE", str(tmp_path / "public-tokens.json"))
    monkeypatch.setenv("GATE_ALLOWED_FILE", str(tmp_path / "allowed.json"))
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(tmp_path / "api-keys.json"))
    monkeypatch.setenv("MCP_METRICS_FILE", str(tmp_path / "mcp-calls.json"))
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("ADMIN_TOKEN_FILE", raising=False)
    monkeypatch.delenv("OIDC_ENABLED", raising=False)
    monkeypatch.delenv("OIDC_ISSUER", raising=False)
    monkeypatch.delenv("ADMIN_PUBLIC_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("ADMIN_PUBLIC_URL", raising=False)
    reset_telemetry_store()


def _mcp_headers(bearer: str | None) -> dict[str, str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return headers


def _mcp_payload() -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"},
        },
    }


def test_pr6_01_preauth_401_is_not_persisted(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    keys_path = tmp_path / "api-keys.json"
    metrics_path = tmp_path / "mcp-calls.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(metrics_path))
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    reset_telemetry_store()
    store = FileKeyStore(keys_path)
    _rec, bearer = store.issue(["alpha"], name="ok")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_mcp_app(cfg)) as client:
        allowed = client.post("/d/alpha/mcp", headers=_mcp_headers(bearer), json=_mcp_payload())
        missing = client.post("/d/alpha/mcp", headers=_mcp_headers(None), json=_mcp_payload())
    assert allowed.status_code in {200, 406}
    assert missing.status_code == 401
    raw = json.loads(metrics_path.read_text(encoding="utf-8"))
    events = raw.get("events") or []
    assert events
    assert all(int(item.get("status") or 0) != 401 for item in events)
    snap = FileTelemetryStore(metrics_path).snapshot()
    assert snap["overview"]["total_requests"] == len(events)


def test_pr6_11_anonymous_403_is_not_persisted_authenticated_403_is(
    vault_dir: Path, tmp_path: Path, monkeypatch
) -> None:
    keys_path = tmp_path / "api-keys.json"
    metrics_path = tmp_path / "mcp-calls.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(metrics_path))
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    reset_telemetry_store()
    store = FileKeyStore(keys_path)
    rec, bearer = store.issue(["alpha"], name="alpha-only")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_mcp_app(cfg)) as client:
        anonymous = client.post("/d/_template/mcp", headers=_mcp_headers(None), json=_mcp_payload())
        allowed = client.post("/d/alpha/mcp", headers=_mcp_headers(bearer), json=_mcp_payload())
        scoped = client.post("/d/beta/mcp", headers=_mcp_headers(bearer), json=_mcp_payload())
    assert anonymous.status_code == 403
    assert allowed.status_code in {200, 406}
    assert scoped.status_code == 403
    raw = json.loads(metrics_path.read_text(encoding="utf-8"))
    events = raw.get("events") or []
    persisted_403 = [item for item in events if int(item.get("status") or 0) == 403]
    assert persisted_403
    assert all(item.get("key_id") == rec["id"] for item in persisted_403)
    assert all(item.get("domain") == "beta" for item in persisted_403)
    leaked = [
        item
        for item in events
        if int(item.get("status") or 0) == 403 and item.get("domain") in {None, "invalid", "_template"}
    ]
    assert leaked == []
    snap = FileTelemetryStore(metrics_path).snapshot()
    assert snap["overview"]["blocked_403"] >= 1
    assert snap["keys"][rec["id"]]["blocked_403"] >= 1


def test_pr6_01_snapshot_reloads_when_file_changes(tmp_path: Path) -> None:
    path = tmp_path / "mcp-calls.json"
    writer = FileTelemetryStore(path)
    reader = FileTelemetryStore(path)
    writer.record(
        {
            "tool": "search_vault_knowledge",
            "key_id": "abcd1234",
            "domain": "alpha",
            "status": 200,
            "latency_ms": 12,
        }
    )
    writer.flush()
    first = reader.snapshot()
    assert first["overview"]["total_requests"] >= 1
    writer.record(
        {
            "tool": "list_memories",
            "key_id": "abcd1234",
            "domain": "alpha",
            "status": 200,
            "latency_ms": 8,
        }
    )
    writer.flush()
    second = reader.snapshot()
    assert second["overview"]["total_requests"] >= 2
    assert second["top_domains"][0]["domain"] == "alpha"


def test_pr6_01_normalizes_unknown_tool_and_invalid_domain(tmp_path: Path) -> None:
    store = FileTelemetryStore(tmp_path / "mcp-calls.json")
    store.record(
        {
            "tool": "drop_all_tables",
            "key_id": "abcd1234",
            "domain": "../etc",
            "status": 200,
            "latency_ms": 3,
        }
    )
    store.flush()
    snap = store.snapshot()
    assert snap["recent_activity"][0]["tool"] == "other"
    assert snap["recent_activity"][0]["domain"] == "invalid"


def test_pr6_02_unauth_large_post_does_not_read_body(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    keys_path = tmp_path / "api-keys.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(tmp_path / "mcp-calls.json"))
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    reset_telemetry_store()
    FileKeyStore(keys_path).issue(["alpha"], name="seed")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    inner = create_mcp_app(cfg)
    reads = {"calls": 0, "bytes": 0}

    async def wrapped(scope, receive, send):
        async def tracking_receive():
            reads["calls"] += 1
            message = await receive()
            reads["bytes"] += len(message.get("body") or b"")
            return message

        await inner(scope, tracking_receive, send)

    huge = b"x" * 200_000
    status_holder = {"status": 0}

    async def run() -> None:
        async def receive():
            return {"type": "http.request", "body": huge, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                status_holder["status"] = int(message["status"])

        await wrapped(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/d/alpha/mcp",
                "raw_path": b"/d/alpha/mcp",
                "query_string": b"",
                "headers": [
                    (b"host", b"127.0.0.1"),
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(huge)).encode("ascii")),
                    (b"accept", b"application/json"),
                ],
                "client": ("127.0.0.1", 50000),
                "server": ("127.0.0.1", 18091),
            },
            receive,
            send,
        )

    asyncio.run(run())
    assert status_holder["status"] == 401
    assert reads["calls"] == 0
    assert reads["bytes"] == 0


def test_pr6_03_mcp_does_not_write_api_keys_file(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    keys_path = tmp_path / "api-keys.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(tmp_path / "mcp-calls.json"))
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    reset_telemetry_store()
    store = FileKeyStore(keys_path)
    rec, bearer = store.issue(["alpha"], name="grupo")
    before = keys_path.read_bytes()
    before_mtime = keys_path.stat().st_mtime_ns
    writes = {"count": 0}
    original_open = os.open

    def tracking_open(path, flags, *args, **kwargs):
        target = os.fspath(path)
        if target == str(keys_path) or str(target).endswith("api-keys.json"):
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT):
                writes["count"] += 1
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", tracking_open)
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_mcp_app(cfg)) as client:
        allowed = client.post("/d/alpha/mcp", headers=_mcp_headers(bearer), json=_mcp_payload())
    assert allowed.status_code in {200, 406}
    assert writes["count"] == 0
    assert keys_path.read_bytes() == before
    assert keys_path.stat().st_mtime_ns == before_mtime
    listed = {item["id"]: item for item in FileKeyStore(keys_path).list_keys()}
    assert not listed[rec["id"]].get("last_used_at")


def test_pr6_04_csrf_origin_and_content_type(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path)
    cfg = AdminConfig()
    with TestClient(create_admin_app(cfg), client=LOOPBACK) as client:
        evil = client.post(
            "/api/domains",
            headers={**HOST, "Origin": "http://evil.example", "Content-Type": "application/json"},
            json={"name": "gamma"},
        )
        plain = client.post(
            "/api/domains",
            headers={**HOST, "Content-Type": "text/plain"},
            content=b'{"name":"gamma"}',
        )
        ok = client.post(
            "/api/domains",
            headers={
                **HOST,
                "Origin": "http://127.0.0.1:18090",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            },
            json={"name": "gamma"},
        )
        cross = client.post(
            "/api/domains",
            headers={**HOST, "Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"},
            json={"name": "delta"},
        )
    assert evil.status_code == 403
    assert plain.status_code == 415
    assert ok.status_code == 201
    assert cross.status_code == 403


def test_pr6_05_viewer_metrics_hide_other_sector(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    keys_path = tmp_path / "api-keys.json"
    metrics_path = tmp_path / "mcp-calls.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(metrics_path))
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    reset_telemetry_store()
    store = FileKeyStore(keys_path)
    rec_a, bearer_a = store.issue(["alpha"], name="setor-a")
    rec_b, bearer_b = store.issue(["beta"], name="setor-b")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_mcp_app(cfg)) as client:
        assert client.post("/d/alpha/mcp", headers=_mcp_headers(bearer_a), json=_mcp_payload()).status_code in {
            200,
            406,
        }
        assert client.post("/d/beta/mcp", headers=_mcp_headers(bearer_b), json=_mcp_payload()).status_code in {
            200,
            406,
        }
    FileTelemetryStore(metrics_path).flush()
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(metrics_path))
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("OIDC_JWKS_URL", "https://idp.example.local/jwks")
    monkeypatch.setenv("OIDC_CLIENT_ID", AUDIENCE)
    monkeypatch.setenv("ADMIN_PUBLIC_URL", "https://vault.example.local")
    private_key, jwks = generate_rsa()
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    viewer = mint_token(private_key, role="viewer", scopes=["alpha"])
    reset_telemetry_store()
    with TestClient(create_admin_app(AdminConfig())) as admin:
        metrics = admin.get(
            "/api/metrics",
            headers={**HOST, "Authorization": f"Bearer {viewer}"},
        )
        keys = admin.get(
            "/api/keys",
            headers={**HOST, "Authorization": f"Bearer {viewer}"},
        )
    assert metrics.status_code == 200
    body = metrics.json()
    dumped = json.dumps(body) + json.dumps(keys.json())
    assert rec_b["id"] not in dumped
    assert "beta" not in dumped
    assert body["overview"]["total_requests"] >= 1
    assert all(item.get("domain") != "beta" for item in body.get("top_domains") or [])
    assert all(item.get("key_id") != rec_b["id"] for item in body.get("recent_activity") or [])
    listed_ids = [item["id"] for item in keys.json()["keys"]]
    assert rec_a["id"] in listed_ids
    assert rec_b["id"] not in listed_ids
    viewer_key = next(item for item in keys.json()["keys"] if item["id"] == rec_a["id"])
    assert "beta" not in (viewer_key.get("domains_accessed") or [])


def test_pr6_06_nologin_boot_and_request_guards(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setenv("ADMIN_PUBLIC_DOMAIN", "vault.example.local")
    with pytest.raises(ValueError, match="ADMIN_PUBLIC_DOMAIN"):
        AdminConfig()
    monkeypatch.delenv("ADMIN_PUBLIC_DOMAIN", raising=False)
    monkeypatch.setenv("ADMIN_ALLOWED_HOSTS", "vault.example.local")
    with pytest.raises(ValueError, match="ADMIN_ALLOWED_HOSTS"):
        AdminConfig()
    monkeypatch.delenv("ADMIN_ALLOWED_HOSTS", raising=False)
    monkeypatch.setenv("ADMIN_PUBLIC_URL", "https://127.0.0.1:18090")
    with pytest.raises(ValueError, match="ADMIN_PUBLIC_URL"):
        AdminConfig()
    monkeypatch.delenv("ADMIN_PUBLIC_URL", raising=False)
    cfg = AdminConfig()
    with TestClient(create_admin_app(cfg), client=LOOPBACK) as client:
        forwarded = client.get("/api/status", headers={**HOST, "X-Forwarded-For": "127.0.0.1"})
        real_ip = client.get("/api/status", headers={**HOST, "X-Real-IP": "127.0.0.1"})
        ok = client.get("/api/status", headers=HOST)
    with TestClient(create_admin_app(cfg), client=("testclient", 50000)) as remote:
        denied = remote.get("/api/status", headers=HOST)
    assert forwarded.status_code == 403
    assert real_ip.status_code == 403
    assert ok.status_code == 200
    assert denied.status_code == 403


def test_pr6_07_harness_rejects_cli_tokens_and_bad_domain() -> None:
    from scripts.usability_bench import build_parser, validate_domains

    parser = build_parser()
    help_text = parser.format_help()
    assert "--key-single" not in help_text
    assert "--keys-file" in help_text
    with pytest.raises(SystemExit):
        parser.parse_args(["--key-single", "zv_should_not_be_accepted_on_cli"])
    with pytest.raises(SystemExit, match="Domínio inválido"):
        validate_domains("../etc", "beta")
    left, right = validate_domains("alpha", "setor.projeto")
    assert left == "alpha"
    assert right == "setor.projeto"
