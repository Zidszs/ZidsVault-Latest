from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from migrate import apply_migrations
from postgres_store import PostgresDocumentStore
from server import ServerConfig, create_app
from storage import InvalidScopeError
from tests.conftest import ALPHA_TOKEN, _write_scope
from vault_io import export_vault, import_vault

DATABASE_URL = (os.getenv("DATABASE_URL") or "").strip()
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="DATABASE_URL is required for Postgres tests")


def _reset_schema() -> None:
    import psycopg

    with psycopg.connect(DATABASE_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP SCHEMA public CASCADE")
            cur.execute("CREATE SCHEMA public")
        conn.commit()


@pytest.fixture
def pg_store() -> PostgresDocumentStore:
    _reset_schema()
    apply_migrations(DATABASE_URL)
    return PostgresDocumentStore(DATABASE_URL)


def _seed_scope(store: PostgresDocumentStore, name: str, knowledge: str, memory: str) -> None:
    store.create_scope(name)
    store.put_document(name, "DOMAIN.md", f"# {name}\n")
    store.put_document(name, "Conhecimento/00 - Base.md", knowledge)
    store.put_document(name, "Contextos/nota.md", memory)


def test_ltree_scope_isolation(pg_store: PostgresDocumentStore) -> None:
    _seed_scope(
        pg_store,
        "setor",
        "# Setor\n\ndocumentos internos do setor pai.\n",
        "memoria do setor pai\n",
    )
    _seed_scope(
        pg_store,
        "setor.projeto",
        "# Projeto\n\ndocumentos internos do projeto filho.\n",
        "memoria do projeto filho\n",
    )
    parent_notes = pg_store.list_notes("setor")
    child_notes = pg_store.list_notes("setor.projeto")
    assert parent_notes
    assert child_notes
    _, parent_text = pg_store.read_note("setor", "Contextos/nota.md")
    _, child_text = pg_store.read_note("setor.projeto", "Contextos/nota.md")
    assert "setor pai" in parent_text
    assert "projeto filho" in child_text
    assert "projeto filho" not in parent_text
    assert "setor pai" not in child_text
    parent_hits = pg_store.search_knowledge("setor", "documentos", 5)
    child_hits = pg_store.search_knowledge("setor.projeto", "documentos", 5)
    assert parent_hits
    assert child_hits
    assert all("filho" not in hit.body for hit in parent_hits)
    assert all("pai" not in hit.body for hit in child_hits)
    names = [item.name for item in pg_store.list_scopes()]
    assert names == ["setor", "setor.projeto"]


def test_scope_max_depth_is_enforced(pg_store: PostgresDocumentStore, monkeypatch) -> None:
    monkeypatch.setenv("MCP_SCOPE_MAX_DEPTH", "2")
    store = PostgresDocumentStore(DATABASE_URL)
    store.create_scope("setor.projeto")
    with pytest.raises(InvalidScopeError, match="maximum depth"):
        store.create_scope("setor.projeto.extra")


def test_portuguese_and_simple_search_including_acronyms(pg_store: PostgresDocumentStore) -> None:
    _seed_scope(
        pg_store,
        "alpha",
        "# Base\n\nOs documentos internos citam o codigo ZXQ-17 e o sistema MCP.\n",
        "memoria alpha\n",
    )
    stemmed = pg_store.search_knowledge("alpha", "documento", 5)
    acronym = pg_store.search_knowledge("alpha", "ZXQ-17", 5)
    system_name = pg_store.search_knowledge("alpha", "MCP", 5)
    assert stemmed
    assert stemmed[0].score > 0
    assert stemmed[0].body
    assert acronym
    _, knowledge = pg_store.read_note("alpha", "Conhecimento/00 - Base.md")
    assert "ZXQ-17" in knowledge
    assert "ZXQ-17" in acronym[0].body or "ZXQ" in acronym[0].body
    assert system_name
    memory_hits = pg_store.search_memories("alpha", "alpha")
    assert memory_hits


def test_write_versioning_and_concurrency(pg_store: PostgresDocumentStore) -> None:
    _seed_scope(pg_store, "alpha", "# Alpha\n", "conteudo-inicial\n")
    pg_store.update_memory("alpha", "nota.md", "conteudo-v2\n", version=True)
    versions = pg_store.list_versions("alpha", "Contextos/nota.md")
    assert versions
    assert versions[0][1] == "conteudo-inicial\n"

    errors: list[BaseException] = []

    def writer(label: str) -> None:
        try:
            for _ in range(20):
                pg_store.update_memory("alpha", "nota.md", f"conteudo-{label}-completo\n", version=True)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(name,)) for name in ("um", "dois")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    _, text = pg_store.read_note("alpha", "Contextos/nota.md")
    assert text in {"conteudo-um-completo\n", "conteudo-dois-completo\n"}
    later = pg_store.list_versions("alpha", "Contextos/nota.md")
    assert len(later) > len(versions)


def test_markdown_import_and_export(pg_store: PostgresDocumentStore, tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    template = vault / "Dominios" / "_template"
    (template / "Contextos").mkdir(parents=True)
    (template / "Conhecimento").mkdir(parents=True)
    (template / "DOMAIN.md").write_text("# {{domain}}\n", encoding="utf-8")
    _write_scope(
        vault,
        "setor.projeto",
        "# Projeto\n\nnota importada do vault.\n",
        "memoria importada\n",
    )
    stats = import_vault(vault, pg_store)
    assert stats["scopes"] == 1
    assert stats["notes"] >= 3
    _, knowledge = pg_store.read_note("setor.projeto", "Conhecimento/00 - Base.md")
    _, memory = pg_store.read_note("setor.projeto", "Contextos/nota.md")
    assert "nota importada" in knowledge
    assert "memoria importada" in memory

    exported = tmp_path / "export"
    export_stats = export_vault(exported, pg_store)
    assert export_stats["scopes"] == 1
    exported_scope = exported / "Dominios" / "setor.projeto"
    assert (exported_scope / "DOMAIN.md").is_file()
    assert "nota importada" in (exported_scope / "Conhecimento" / "00 - Base.md").read_text(encoding="utf-8")
    assert "memoria importada" in (exported_scope / "Contextos" / "nota.md").read_text(encoding="utf-8")


def test_readyz_postgres_requires_database_and_migrations(
    vault_dir: Path, monkeypatch, pg_store: PostgresDocumentStore
) -> None:
    monkeypatch.setenv("STORAGE_BACKEND", "postgres")
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.delenv("DATABASE_URL_FILE", raising=False)
    monkeypatch.delenv("MCP_WRITE_TOKENS_FILE", raising=False)
    cfg = ServerConfig(
        vault_dir=vault_dir,
        domain_token_hashes={"alpha": __import__("server").hash_token(ALPHA_TOKEN)},
        allow_unauthenticated=False,
    )
    with TestClient(create_app(cfg)) as client:
        ready = client.get("/readyz")
    assert ready.status_code == 200
    body = ready.json()
    assert body["storage_backend"] == "postgres"
    assert body["database"] is True
    assert body["migrations"] is True
    assert "domains" not in body
    assert "domains_count" in body

    _reset_schema()
    with TestClient(create_app(cfg)) as client:
        missing = client.get("/readyz")
    assert missing.status_code == 503
    missing_body = missing.json()
    assert missing_body["database"] is True
    assert missing_body["migrations"] is False

    monkeypatch.setenv("DATABASE_URL", "postgresql://zidsvault:bad@127.0.0.1:1/zidsvault")
    with TestClient(create_app(cfg)) as client:
        down = client.get("/readyz")
    assert down.status_code == 503
    assert down.json()["database"] is False


def test_admin_postgres_write_stays_disabled(
    vault_dir: Path, tmp_path: Path, monkeypatch, pg_store: PostgresDocumentStore
) -> None:
    from admin import AdminConfig
    from admin import create_app as create_admin_app

    monkeypatch.setenv("STORAGE_BACKEND", "postgres")
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.delenv("DATABASE_URL_FILE", raising=False)
    monkeypatch.setenv("RAG_MEMORY_VAULT_DIR", str(vault_dir))
    monkeypatch.setenv("ADMIN_HOST", "127.0.0.1")
    monkeypatch.setenv("ADMIN_PORT", "18090")
    monkeypatch.setenv("ADMIN_INIT_RUNTIME", "true")
    monkeypatch.setenv("MCP_WRITE_TOKENS_FILE", str(tmp_path / "write-tokens.json"))
    monkeypatch.setenv("MCP_WRITE_KILL_FILE", str(tmp_path / "write-kill.json"))
    monkeypatch.setenv("GATE_TOKENS_FILE", str(tmp_path / "public-tokens.json"))
    monkeypatch.setenv("GATE_ALLOWED_FILE", str(tmp_path / "allowed.json"))
    monkeypatch.delenv("ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("ADMIN_TOKEN_FILE", raising=False)
    cfg = AdminConfig()
    headers = {"Host": "127.0.0.1:18090"}
    with TestClient(create_admin_app(cfg), client=("127.0.0.1", 50000)) as client:
        status = client.get("/api/status", headers=headers)
        write = client.get("/api/write", headers=headers)
        kill = client.post("/api/write/kill", headers=headers, json={"kill_switch": False})
        create = client.post(
            "/api/write/tokens",
            headers=headers,
            json={"domain": "alpha", "days": 7},
        )
    body = status.json()["write"]
    assert status.status_code == 200
    assert body["enabled"] is False
    assert body["fail_closed"] is True
    assert "shared write store" in (body.get("reason") or "")
    assert write.status_code == 200
    assert write.json()["write"]["enabled"] is False
    assert kill.status_code == 409
    assert create.status_code == 409
    assert not (tmp_path / "write-tokens.json").exists()

