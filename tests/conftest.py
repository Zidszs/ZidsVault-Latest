from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from server import ServerConfig, hash_token
from storage import FileSystemDocumentStore

ALPHA_TOKEN = "alpha-token-value-01"
BETA_TOKEN = "beta-token-value-0002"
WRITE_BEARER = "write-token-value-0003"


def _write_scope(root: Path, name: str, knowledge: str, memory: str) -> None:
    scope = root / "Dominios" / name
    (scope / "Contextos").mkdir(parents=True)
    (scope / "Conhecimento").mkdir(parents=True)
    (scope / "DOMAIN.md").write_text(f"# {name}\n", encoding="utf-8")
    (scope / "Conhecimento" / "00 - Base.md").write_text(knowledge, encoding="utf-8")
    (scope / "Contextos" / "nota.md").write_text(memory, encoding="utf-8")


@pytest.fixture
def vault_dir(tmp_path: Path) -> Path:
    vault = tmp_path / "vault"
    template = vault / "Dominios" / "_template"
    (template / "Contextos").mkdir(parents=True)
    (template / "Conhecimento").mkdir(parents=True)
    (template / "DOMAIN.md").write_text("# {{domain}}\n", encoding="utf-8")
    _write_scope(
        vault,
        "alpha",
        "# Alpha\n\nconhecimento exclusivo alpha sobre isolamento.\n",
        "memoria alpha unica\n",
    )
    _write_scope(
        vault,
        "beta",
        "# Beta\n\nconhecimento exclusivo beta sobre isolamento.\n",
        "memoria beta unica\n",
    )
    _write_scope(
        vault,
        "setor.projeto",
        "# Projeto\n\nnota do escopo hierarquico.\n",
        "memoria do projeto\n",
    )
    return vault


@pytest.fixture
def store(vault_dir: Path, tmp_path: Path) -> FileSystemDocumentStore:
    versions = tmp_path / "versions"
    versions.mkdir()
    return FileSystemDocumentStore(vault_dir, versions_dir=versions, lock_dir=tmp_path / "locks")


@pytest.fixture
def write_files(tmp_path: Path) -> dict[str, Path]:
    write_dir = tmp_path / "write"
    write_dir.mkdir()
    tokens = write_dir / "write-tokens.json"
    kill = write_dir / "write-kill.json"
    versions = tmp_path / "versions-http"
    versions.mkdir()
    now = datetime.now().astimezone().replace(microsecond=0)
    tokens.write_text(
        json.dumps(
            {
                "version": 1,
                "tokens": [
                    {
                        "id": "wrt1deadbeef",
                        "domain": "alpha",
                        "hash": hash_token(WRITE_BEARER),
                        "created_at": now.isoformat(),
                        "expires_at": (now + timedelta(days=7)).isoformat(),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    kill.write_text(json.dumps({"version": 1, "kill_switch": False}), encoding="utf-8")
    return {"tokens": tokens, "kill": kill, "versions": versions}


@pytest.fixture
def server_config(vault_dir: Path) -> ServerConfig:
    return ServerConfig(
        vault_dir=vault_dir,
        domain_token_hashes={
            "alpha": hash_token(ALPHA_TOKEN),
            "beta": hash_token(BETA_TOKEN),
            "setor.projeto": hash_token(ALPHA_TOKEN),
        },
        allow_unauthenticated=False,
    )


@pytest.fixture
def template_copy(vault_dir: Path, tmp_path: Path) -> Path:
    dest = tmp_path / "template-src"
    shutil.copytree(vault_dir / "Dominios" / "_template", dest)
    return dest
