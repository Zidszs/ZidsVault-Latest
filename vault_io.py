"""Import a Markdown vault into Postgres and export Postgres back to .md files."""

from __future__ import annotations

import argparse
import os
import stat
import sys
from pathlib import Path

from db import default_env_file, load_env_file, require_database_url
from postgres_store import PostgresDocumentStore
from storage import (
    RESERVED_SCOPES,
    PathSecurityError,
    ScopeError,
    read_regular_file,
    validate_scope_id,
)


def _iter_scope_markdown(scope_dir: Path) -> list[Path]:
    files: list[Path] = []
    for md_file in sorted(scope_dir.rglob("*.md")):
        try:
            st = os.lstat(md_file)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        files.append(md_file)
    return files


def import_vault(vault_dir: Path, store: PostgresDocumentStore) -> dict[str, int]:
    dominios = vault_dir / "Dominios"
    if not dominios.is_dir() or dominios.is_symlink():
        raise ValueError(f"Vault is missing Dominios/: {dominios}")
    scopes = 0
    notes = 0
    for child in sorted(dominios.iterdir(), key=lambda item: item.name.lower()):
        if child.is_symlink() or not child.is_dir():
            continue
        if child.name in RESERVED_SCOPES or child.name.startswith("."):
            continue
        try:
            scope = validate_scope_id(child.name, max_depth=store.max_depth)
        except ScopeError:
            continue
        if not store.scope_exists(scope):
            store.create_scope(scope)
        scopes += 1
        for md_file in _iter_scope_markdown(child):
            rel = md_file.resolve().relative_to(child.resolve()).as_posix()
            store.put_document(scope, rel, read_regular_file(md_file))
            notes += 1
    return {"scopes": scopes, "notes": notes}


def export_vault(vault_dir: Path, store: PostgresDocumentStore) -> dict[str, int]:
    dominios = vault_dir / "Dominios"
    dominios.mkdir(parents=True, exist_ok=True)
    scopes = 0
    notes = 0
    for info in store.list_scopes():
        scope_dir = dominios / info.name
        if scope_dir.exists() and scope_dir.is_symlink():
            raise PathSecurityError(f"Refusing to export through symlink: {info.name}")
        scope_dir.mkdir(parents=True, exist_ok=True)
        scopes += 1
        for rel, content in store.list_documents(info.name):
            target = scope_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() and target.is_symlink():
                raise PathSecurityError(f"Refusing to write through symlink: {rel}")
            target.write_text(content, encoding="utf-8")
            notes += 1
    return {"scopes": scopes, "notes": notes}


def _parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--vault", required=True, help="Vault directory with Dominios/.")
    parser.add_argument(
        "--database-url",
        default="",
        help="Postgres URL. Defaults to DATABASE_URL or DATABASE_URL_FILE.",
    )
    return parser


def _store_from_args(args: argparse.Namespace) -> PostgresDocumentStore:
    url = (args.database_url or "").strip() or require_database_url()
    return PostgresDocumentStore(url, vault_dir=Path(args.vault))


def import_main(argv: list[str] | None = None) -> int:
    load_env_file(default_env_file())
    args = _parser("Import vault Markdown files into Postgres.").parse_args(argv)
    try:
        stats = import_vault(Path(args.vault), _store_from_args(args))
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"import failed: {exc}\n")
        return 1
    sys.stdout.write(f"imported scopes={stats['scopes']} notes={stats['notes']}\n")
    return 0


def export_main(argv: list[str] | None = None) -> int:
    load_env_file(default_env_file())
    args = _parser("Export Postgres documents to a Markdown vault.").parse_args(argv)
    try:
        stats = export_vault(Path(args.vault), _store_from_args(args))
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"export failed: {exc}\n")
        return 1
    sys.stdout.write(f"exported scopes={stats['scopes']} notes={stats['notes']}\n")
    return 0
