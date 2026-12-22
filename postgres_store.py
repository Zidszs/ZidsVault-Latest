"""PostgreSQL DocumentStore with ltree scopes and native full-text search."""

from __future__ import annotations

from pathlib import Path

from db import connect
from storage import (
    KnowledgeHit,
    MemoryEntry,
    PathSecurityError,
    ScopeInfo,
    ScopeNotFoundError,
    candidate_read_paths,
    extract_summary_line,
    first_heading,
    fold_text,
    folder_of,
    make_snippet,
    normalize_context_rel,
    scope_max_depth,
    snippet_is_truncated,
    tokenize,
    validate_relative_input,
    validate_scope_id,
)


class PostgresDocumentStore:
    """DocumentStore backed by PostgreSQL. resolve_scope_root returns a logical path."""

    def __init__(self, database_url: str, *, vault_dir: Path | None = None) -> None:
        self.database_url = database_url
        self.vault_dir = Path(vault_dir) if vault_dir else None
        self.max_depth = scope_max_depth()

    def _connect(self):
        return connect(self.database_url)

    def _validate_scope(self, scope: str) -> str:
        return validate_scope_id(scope, max_depth=self.max_depth)

    def resolve_scope_root(self, scope: str) -> Path:
        scope = self._validate_scope(scope)
        if not self.scope_exists(scope):
            raise ScopeNotFoundError(f"Scope '{scope}' does not exist.")
        return Path(scope)

    def scope_exists(self, scope: str) -> bool:
        try:
            scope = self._validate_scope(scope)
        except Exception:
            return False
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM scopes WHERE id = %s", (scope,))
                return cur.fetchone() is not None

    def list_scopes(self) -> list[ScopeInfo]:
        items: list[ScopeInfo] = []
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM scopes ORDER BY lower(id), id")
                names = [row[0] for row in cur.fetchall()]
                for name in names:
                    try:
                        self._validate_scope(name)
                    except Exception:
                        continue
                    cur.execute(
                        "SELECT EXISTS(SELECT 1 FROM documents WHERE scope_id = %s AND rel_path = 'DOMAIN.md')",
                        (name,),
                    )
                    has_domain = bool(cur.fetchone()[0])
                    items.append(
                        ScopeInfo(
                            name=name,
                            has_domain_md=has_domain,
                            has_contextos=True,
                            has_conhecimento=True,
                        )
                    )
        return items

    def create_scope(self, scope: str) -> None:
        scope = self._validate_scope(scope)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO scopes (id, path) VALUES (%s, %s::ltree)",
                    (scope, scope),
                )
            conn.commit()

    def put_document(self, scope: str, rel_path: str, content: str) -> None:
        scope = self._validate_scope(scope)
        rel_path = validate_relative_input(rel_path)
        if not rel_path.lower().endswith(".md"):
            raise PathSecurityError("Only '.md' files are permitted.")
        folder = folder_of(rel_path)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM scopes WHERE id = %s", (scope,))
                if cur.fetchone() is None:
                    raise ScopeNotFoundError(f"Scope '{scope}' does not exist.")
                cur.execute(
                    """
                    INSERT INTO documents (scope_id, rel_path, folder, content, version)
                    VALUES (%s, %s, %s, %s, 1)
                    ON CONFLICT (scope_id, rel_path)
                    DO UPDATE SET
                        content = EXCLUDED.content,
                        folder = EXCLUDED.folder,
                        version = documents.version + 1,
                        updated_at = now()
                    """,
                    (scope, rel_path, folder, content),
                )
            conn.commit()

    def list_documents(self, scope: str) -> list[tuple[str, str]]:
        self.resolve_scope_root(scope)
        scope = self._validate_scope(scope)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT rel_path, content FROM documents WHERE scope_id = %s ORDER BY rel_path",
                    (scope,),
                )
                return [(row[0], row[1]) for row in cur.fetchall()]

    def list_notes(self, scope: str) -> list[str]:
        self.resolve_scope_root(scope)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT rel_path FROM documents
                    WHERE scope_id = %s AND folder IN ('Contextos', 'Conhecimento')
                    ORDER BY rel_path
                    """,
                    (scope,),
                )
                return [row[0] for row in cur.fetchall()]

    def list_memories(self, scope: str) -> list[MemoryEntry]:
        self.resolve_scope_root(scope)
        entries: list[MemoryEntry] = []
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT rel_path, content FROM documents
                    WHERE scope_id = %s AND folder = 'Contextos'
                    ORDER BY rel_path
                    """,
                    (scope,),
                )
                for rel_path, content in cur.fetchall():
                    stem = Path(rel_path).stem
                    status = "NAO-CONFIRMADOS" if "NAO-CONFIRMADOS" in stem else "PRINCIPAL"
                    entries.append(
                        MemoryEntry(
                            rel_path=rel_path,
                            status=status,
                            line_count=len(content.splitlines()),
                            summary=extract_summary_line(content),
                        )
                    )
        return entries

    def _fetch_document(self, scope: str, rel_path: str) -> str | None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT content FROM documents WHERE scope_id = %s AND rel_path = %s",
                    (scope, rel_path),
                )
                row = cur.fetchone()
                return None if row is None else row[0]

    def read_note(self, scope: str, path: str) -> tuple[str, str]:
        self.resolve_scope_root(scope)
        for candidate in candidate_read_paths(path):
            content = self._fetch_document(scope, candidate)
            if content is not None:
                return candidate, content
        raise FileNotFoundError(f"Memory/note not found for '{path}' in active scope.")

    def memory_rel_path(
        self, scope: str, path: str, *, must_exist: bool, is_context_id: bool = False
    ) -> str:
        self.resolve_scope_root(scope)
        rel = normalize_context_rel(path, is_context_id=is_context_id)
        exists = self._fetch_document(scope, rel) is not None
        if must_exist and not exists:
            raise FileNotFoundError(f"Memory entry not found in Contextos/: {rel[len('Contextos/'):]}")
        if not must_exist and exists:
            raise FileExistsError(
                f"Memory entry already exists: {rel}. "
                "Use replace_memory_content or update_memory instead."
            )
        return rel

    def read_memory(self, scope: str, path: str) -> tuple[str, str]:
        rel = self.memory_rel_path(scope, path, must_exist=True, is_context_id=False)
        content = self._fetch_document(scope, rel)
        if content is None:
            raise FileNotFoundError(f"Memory entry not found in Contextos/: {rel}")
        return rel, content

    def search_memories(self, scope: str, query: str) -> list[str]:
        self.resolve_scope_root(scope)
        q_folded = fold_text(query.strip())
        q_terms = tokenize(query)
        matches: list[str] = []
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT rel_path, content FROM documents
                    WHERE scope_id = %s AND folder = 'Contextos'
                    ORDER BY rel_path
                    """,
                    (scope,),
                )
                rows = cur.fetchall()
        for rel_path, content in rows:
            for lineno, line in enumerate(content.splitlines(), start=1):
                line_folded = fold_text(line)
                if q_folded in line_folded or (q_terms and all(term in line_folded for term in q_terms)):
                    matches.append(f"- {rel_path}:{lineno}: {line.strip()[:220]}")
                    if len(matches) >= 50:
                        return matches
        return matches

    def search_knowledge(self, scope: str, query: str, limit: int) -> list[KnowledgeHit]:
        self.resolve_scope_root(scope)
        clamped = max(1, min(int(limit), 20))
        query = query.strip()
        if not query:
            return []
        hits: list[KnowledgeHit] = []
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        rel_path,
                        content,
                        GREATEST(
                            ts_rank(search_vector, plainto_tsquery('portuguese', %(query)s)),
                            ts_rank(search_vector, plainto_tsquery('simple', %(query)s))
                        ) AS score,
                        ts_headline(
                            'simple',
                            content,
                            plainto_tsquery('simple', %(query)s),
                            %(headline)s
                        ) AS snippet
                    FROM documents
                    WHERE scope_id = %(scope)s
                      AND folder = 'Conhecimento'
                      AND (
                        search_vector @@ plainto_tsquery('portuguese', %(query)s)
                        OR search_vector @@ plainto_tsquery('simple', %(query)s)
                        OR content ILIKE %(like)s
                      )
                    ORDER BY score DESC, rel_path
                    LIMIT %(limit)s
                    """,
                    {
                        "scope": scope,
                        "query": query,
                        "like": f"%{query}%",
                        "limit": clamped,
                        "headline": "MaxFragments=2,MaxWords=35,MinWords=12",
                    },
                )
                for rel_path, content, score, snippet in cur.fetchall():
                    body = (snippet or "").strip() or make_snippet(content, tokenize(query))
                    hits.append(
                        KnowledgeHit(
                            rel_path=rel_path,
                            heading=first_heading(content),
                            body=body,
                            score=float(score or 0.0),
                            truncated=snippet_is_truncated(content, body),
                        )
                    )
        return hits

    def _lock_scope(self, cur, scope: str) -> None:
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (scope,))

    def create_memory(self, scope: str, context_id: str, content: str) -> str:
        rel = self.memory_rel_path(scope, context_id, must_exist=False, is_context_id=True)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._lock_scope(cur, scope)
                cur.execute(
                    "SELECT 1 FROM documents WHERE scope_id = %s AND rel_path = %s FOR UPDATE",
                    (scope, rel),
                )
                if cur.fetchone() is not None:
                    raise FileExistsError(
                        f"Memory entry already exists: {rel}. "
                        "Use replace_memory_content or update_memory instead."
                    )
                cur.execute(
                    """
                    INSERT INTO documents (scope_id, rel_path, folder, content, version)
                    VALUES (%s, %s, 'Contextos', %s, 1)
                    """,
                    (scope, rel, content),
                )
            conn.commit()
        return rel

    def update_memory(self, scope: str, path: str, content: str, *, version: bool = True) -> str:
        rel = normalize_context_rel(path, is_context_id=False)
        self.resolve_scope_root(scope)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._lock_scope(cur, scope)
                cur.execute(
                    """
                    SELECT content, version FROM documents
                    WHERE scope_id = %s AND rel_path = %s
                    FOR UPDATE
                    """,
                    (scope, rel),
                )
                row = cur.fetchone()
                if row is None:
                    raise FileNotFoundError(f"Memory entry not found in Contextos/: {rel[len('Contextos/'):]}")
                current, current_version = row
                if version:
                    cur.execute(
                        """
                        INSERT INTO document_versions (scope_id, rel_path, version, content)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (scope_id, rel_path, version) DO NOTHING
                        """,
                        (scope, rel, current_version, current),
                    )
                cur.execute(
                    """
                    UPDATE documents
                    SET content = %s, version = version + 1, updated_at = now()
                    WHERE scope_id = %s AND rel_path = %s
                    """,
                    (content, scope, rel),
                )
            conn.commit()
        return rel

    def replace_memory_text(
        self, scope: str, path: str, old_text: str, new_text: str, *, version: bool = True
    ) -> str:
        if not old_text:
            raise ValueError("old_text must not be empty.")
        rel = normalize_context_rel(path, is_context_id=False)
        self.resolve_scope_root(scope)
        with self._connect() as conn:
            with conn.cursor() as cur:
                self._lock_scope(cur, scope)
                cur.execute(
                    """
                    SELECT content, version FROM documents
                    WHERE scope_id = %s AND rel_path = %s
                    FOR UPDATE
                    """,
                    (scope, rel),
                )
                row = cur.fetchone()
                if row is None:
                    raise FileNotFoundError(f"Memory entry not found in Contextos/: {rel[len('Contextos/'):]}")
                existing, current_version = row
                occurrences = existing.count(old_text)
                if occurrences == 0:
                    raise ValueError(f"old_text was not found in {rel}.")
                if occurrences > 1:
                    raise ValueError(
                        f"old_text matched {occurrences} times in {rel}; "
                        "provide more surrounding context so the replacement is unique."
                    )
                updated = existing.replace(old_text, new_text, 1)
                if version:
                    cur.execute(
                        """
                        INSERT INTO document_versions (scope_id, rel_path, version, content)
                        VALUES (%s, %s, %s, %s)
                        ON CONFLICT (scope_id, rel_path, version) DO NOTHING
                        """,
                        (scope, rel, current_version, existing),
                    )
                cur.execute(
                    """
                    UPDATE documents
                    SET content = %s, version = version + 1, updated_at = now()
                    WHERE scope_id = %s AND rel_path = %s
                    """,
                    (updated, scope, rel),
                )
            conn.commit()
        return rel

    def list_versions(self, scope: str, rel_path: str) -> list[tuple[int, str]]:
        self.resolve_scope_root(scope)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT version, content FROM document_versions
                    WHERE scope_id = %s AND rel_path = %s
                    ORDER BY version
                    """,
                    (scope, rel_path),
                )
                return [(int(row[0]), row[1]) for row in cur.fetchall()]
