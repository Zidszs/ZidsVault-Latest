from __future__ import annotations

import threading
from pathlib import Path

import pytest

from storage import FileSystemDocumentStore, PathSecurityError, validate_scope_id


def test_scope_id_accepts_simple_and_dotted_names() -> None:
    assert validate_scope_id("notas") == "notas"
    assert validate_scope_id("setor.projeto") == "setor.projeto"


def test_scopes_are_isolated(store: FileSystemDocumentStore) -> None:
    alpha_notes = store.list_notes("alpha")
    beta_notes = store.list_notes("beta")
    assert alpha_notes
    assert beta_notes
    assert any("alpha" in path or path.endswith("nota.md") for path in alpha_notes)
    _, alpha_text = store.read_note("alpha", "Contextos/nota.md")
    _, beta_text = store.read_note("beta", "Contextos/nota.md")
    assert "alpha" in alpha_text
    assert "beta" in beta_text
    assert "alpha" not in beta_text
    hits = store.search_knowledge("alpha", "exclusivo alpha", 5)
    assert hits
    assert all("beta" not in hit.body for hit in hits)
    with pytest.raises(PathSecurityError):
        store.read_note("alpha", "../beta/Contextos/nota.md")


def test_dotted_scope_route_id_maps_to_folder(store: FileSystemDocumentStore) -> None:
    root = store.resolve_scope_root("setor.projeto")
    assert root.name == "setor.projeto"
    _, text = store.read_note("setor.projeto", "DOMAIN.md")
    assert "setor.projeto" in text


def test_path_traversal_and_symlink_are_rejected(store: FileSystemDocumentStore, vault_dir: Path) -> None:
    with pytest.raises(PathSecurityError):
        store.read_note("alpha", "../../etc/passwd")
    outside = vault_dir / "outside.md"
    outside.write_text("secret-from-outside\n", encoding="utf-8")
    link = vault_dir / "Dominios" / "alpha" / "Contextos" / "leak.md"
    link.symlink_to(outside)
    with pytest.raises((PathSecurityError, FileNotFoundError)):
        store.read_note("alpha", "Contextos/leak.md")
    notes = store.list_notes("alpha")
    assert "Contextos/leak.md" not in notes


def test_concurrent_atomic_writes_keep_a_complete_file(store: FileSystemDocumentStore) -> None:
    errors: list[BaseException] = []

    def writer(label: str) -> None:
        try:
            for _ in range(20):
                store.update_memory("alpha", "nota.md", f"conteudo-{label}-completo\n", version=True)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(name,)) for name in ("um", "dois")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    _, text = store.read_note("alpha", "Contextos/nota.md")
    assert text in {"conteudo-um-completo\n", "conteudo-dois-completo\n"}
    versions = list((store.versions_dir / "alpha").glob("*"))
    assert versions
