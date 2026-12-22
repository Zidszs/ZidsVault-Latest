from __future__ import annotations

import json
import threading
import time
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


def _admin_env(monkeypatch, vault_dir: Path, tmp_path: Path, host: str = "127.0.0.1") -> None:
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("ADMIN_HOST", host)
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
    reset_telemetry_store()


def _mcp(client: TestClient, domain: str, bearer: str | None, payload: dict | None = None):
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return client.post(
        f"/d/{domain}/mcp",
        headers=headers,
        json=payload
        or {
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


def test_refuse_oidc_off_on_all_interfaces(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path, host="0.0.0.0")
    with pytest.raises(ValueError, match="loopback"):
        AdminConfig()


def test_accept_oidc_off_on_loopback(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path, host="127.0.0.1")
    cfg = AdminConfig()
    with TestClient(create_admin_app(cfg), client=("127.0.0.1", 50000)) as client:
        status = client.get("/api/status", headers={"Host": "127.0.0.1:18090"})
        metrics = client.get("/api/metrics", headers={"Host": "127.0.0.1:18090"})
    assert cfg.bind_is_loopback() is True
    assert status.status_code == 200
    assert metrics.status_code == 200
    assert metrics.json()["ok"] is True


def test_oidc_on_any_bind(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path, host="0.0.0.0")
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("OIDC_JWKS_URL", "https://idp.example.local/jwks")
    monkeypatch.setenv("OIDC_CLIENT_ID", AUDIENCE)
    private_key, jwks = generate_rsa()
    monkeypatch.setattr(OidcConfig, "jwks", lambda self: jwks)
    cfg = AdminConfig()
    token = mint_token(private_key, role="admin", scopes=[])
    with TestClient(create_admin_app(cfg)) as client:
        denied = client.get("/api/metrics", headers={"Host": "127.0.0.1:18090"})
        allowed = client.get(
            "/api/metrics",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {token}"},
        )
        viewer = mint_token(private_key, role="viewer", scopes=["alpha"])
        viewer_metrics = client.get(
            "/api/metrics",
            headers={"Host": "127.0.0.1:18090", "Authorization": f"Bearer {viewer}"},
        )
    assert cfg.oidc.enabled is True
    assert denied.status_code == 401
    assert allowed.status_code == 200
    assert viewer_metrics.status_code == 200
    dumped = json.dumps(allowed.json())
    assert "Bearer" not in dumped
    assert "/data/" not in dumped
    assert "ADMIN_TOKEN" not in dumped


def test_leftover_admin_token_refuses_boot(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setenv("ADMIN_TOKEN", "admin-token-value1")
    with pytest.raises(ValueError, match="ADMIN_TOKEN"):
        AdminConfig()


def test_telemetry_and_last_used_filesystem(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    keys_path = tmp_path / "api-keys.json"
    metrics_path = tmp_path / "mcp-calls.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(metrics_path))
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    monkeypatch.delenv("OIDC_ENABLED", raising=False)
    monkeypatch.delenv("OIDC_ISSUER", raising=False)
    reset_telemetry_store()
    store = FileKeyStore(keys_path)
    rec, bearer = store.issue(["alpha", "setor.projeto"], name="grupo")
    other, other_bearer = store.issue(["beta"], name="beta")
    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    with TestClient(create_mcp_app(cfg)) as client:
        allowed = _mcp(client, "alpha", bearer)
        denied = _mcp(client, "beta", bearer)
        missing = _mcp(client, "alpha", None)
        revoked_rec, revoked_bearer = store.issue(["alpha"], name="revogar")
        store.revoke(revoked_rec["id"])
        revoked = _mcp(client, "alpha", revoked_bearer)
        _ = other_bearer
    store_after = FileKeyStore(keys_path)
    listed = {item["id"]: item for item in store_after.list_keys()}
    assert allowed.status_code in {200, 406}
    assert denied.status_code == 403
    assert missing.status_code == 401
    assert revoked.status_code == 401
    assert not listed[rec["id"]].get("last_used_at")
    telemetry = FileTelemetryStore(metrics_path)
    telemetry.flush()
    snap = telemetry.snapshot(active_keys=2)
    assert snap["overview"]["total_requests"] >= 2
    assert snap["overview"]["blocked_403"] >= 1
    assert all(item.get("status") != 401 for item in snap["recent_activity"])
    key_stats = snap["keys"][rec["id"]]
    assert key_stats["total_requests"] >= 2
    assert "alpha" in key_stats["domains"]
    assert other["id"] in listed

    _admin_env(monkeypatch, vault_dir, tmp_path)
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(metrics_path))
    reset_telemetry_store()
    with TestClient(create_admin_app(AdminConfig()), client=("127.0.0.1", 50000)) as admin:
        metrics = admin.get("/api/metrics", headers={"Host": "127.0.0.1:18090"})
        keys = admin.get("/api/keys", headers={"Host": "127.0.0.1:18090"})
    body = metrics.json()
    assert metrics.status_code == 200
    assert body["overview"]["total_requests"] >= 1
    dumped = json.dumps(body) + json.dumps(keys.json())
    assert bearer not in dumped
    found = next(item for item in keys.json()["keys"] if item["id"] == rec["id"])
    assert found["last_used_at"]
    assert found["allowed_domains"] == ["alpha", "setor.projeto"]
    assert found["total_requests"] >= 1


def test_file_telemetry_rotation(tmp_path: Path) -> None:
    store = FileTelemetryStore(tmp_path / "mcp-calls.json")
    for index in range(5):
        store.record(
            {
                "tool": "search_vault_knowledge",
                "key_id": "abcd1234",
                "domain": "alpha",
                "status": 200,
                "latency_ms": 10 + index,
            }
        )
    store.flush()
    raw = (tmp_path / "mcp-calls.json").read_text(encoding="utf-8")
    assert "search_vault_knowledge" in raw
    assert "Bearer" not in raw
    snap = store.snapshot()
    assert snap["overview"]["p50_latency_ms"] is not None
    assert snap["top_domains"][0]["domain"] == "alpha"


def test_harness_smoke(vault_dir: Path, tmp_path: Path, monkeypatch) -> None:
    import uvicorn

    from scripts.usability_bench import build_parser, print_summary, run_harness

    keys_path = tmp_path / "api-keys.json"
    metrics_path = tmp_path / "mcp-calls.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": []}), encoding="utf-8")
    monkeypatch.setenv("MCP_API_KEYS_FILE", str(keys_path))
    monkeypatch.setenv("MCP_METRICS_FILE", str(metrics_path))
    monkeypatch.setenv("MCP_KEY_RATE_PER_MIN", "4")
    monkeypatch.setenv("MCP_KEY_MAX_CONCURRENCY", "8")
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    reset_telemetry_store()
    store = FileKeyStore(keys_path)
    _single, single_bearer = store.issue(["alpha"], name="single")
    _multi, multi_bearer = store.issue(["alpha", "beta"], name="multi")
    revoked_rec, revoked_bearer = store.issue(["alpha"], name="revoked")
    store.revoke(revoked_rec["id"])
    _burst, burst_bearer = store.issue(["alpha"], name="burst")

    cfg = ServerConfig(vault_dir=vault_dir, allow_unauthenticated=False, api_keys_enabled=True)
    app = create_mcp_app(cfg)
    port = 18765
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 8
    while time.time() < deadline and not server.started:
        time.sleep(0.05)
    assert server.started
    try:
        monkeypatch.setenv("ZV_BENCH_KEY_SINGLE", single_bearer)
        monkeypatch.setenv("ZV_BENCH_KEY_MULTI", multi_bearer)
        monkeypatch.setenv("ZV_BENCH_KEY_REVOKED", revoked_bearer)
        monkeypatch.setenv("ZV_BENCH_KEY_BURST", burst_bearer)
        args = build_parser().parse_args(
            [
                "--mcp-url",
                f"http://127.0.0.1:{port}",
                "--domain-a",
                "alpha",
                "--domain-b",
                "beta",
                "--concurrency",
                "4",
                "--repeats",
                "2",
                "--burst",
                "10",
            ]
        )
        summary = run_harness(args)
        print_summary(summary)
    finally:
        server.should_exit = True
        thread.join(timeout=5)
    roles = {item.role for item in summary.samples}
    assert "single-domain" in roles
    assert "multi-domain-a" in roles
    assert "revoked-key" in roles
    assert any(item.role == "single-oos" and item.status == 403 for item in summary.samples)
    assert any(item.role == "invalid-key" and item.status == 401 for item in summary.samples)
    assert any(item.status == 429 for item in summary.samples)
    telemetry = FileTelemetryStore(metrics_path)
    snap = telemetry.snapshot()
    assert snap["overview"]["total_requests"] >= 1
    dumped = json.dumps(snap)
    assert single_bearer not in dumped
    assert multi_bearer not in dumped
