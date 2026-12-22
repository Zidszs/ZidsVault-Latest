"""Pluggable document storage for scoped Markdown vaults.

DocumentStore is the backend interface used by the MCP server and the
management screen. FileSystemDocumentStore keeps one directory per scope
under vault/Dominios/<scope>/, with a strict path jail (no traversal, no
symlinks), per-scope locks, atomic writes, optional version copies, and an
in-memory BM25 index invalidated by file mtime.

Scope identifiers accept a single segment (``setor``) or a dotted hierarchy
(``setor.projeto``). HTTP routes stay ``/d/{scope}/mcp`` because the scope
never contains ``/``. The on-disk folder name is the scope id, including
dots, so a parent scope cannot see a child scope's files.
"""

from __future__ import annotations

import contextlib
import math
import os
import re
import secrets
import stat
import threading
import unicodedata
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator, Protocol

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows local runs
    fcntl = None  # type: ignore[assignment]


SCOPE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]+$")
SCOPE_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")
MAX_SCOPE_LENGTH = 128
RESERVED_SCOPES = frozenset({"_template", ".obsidian", ".git", ".trash", ".lixeira"})
RESERVED_SEGMENTS = frozenset({"_template"})

FORBIDDEN_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
TOKEN_RE = re.compile(r"[a-z0-9_-]{2,}")

NOTE_FOLDERS = ("Contextos", "Conhecimento")


class ScopeError(Exception):
    """Base error for scope resolution or validation failures."""


class InvalidScopeError(ScopeError):
    """Scope identifier syntax is invalid."""


class ForbiddenScopeError(ScopeError):
    """Scope is reserved or otherwise blocked."""


class ScopeNotFoundError(ScopeError):
    """Scope directory does not exist."""


class PathSecurityError(ValueError):
    """Path escapes the active scope jail, is a symlink, or is malformed."""


def scope_max_depth(default: int = 3) -> int:
    raw = (os.getenv("MCP_SCOPE_MAX_DEPTH") or "").strip()
    if not raw:
        return default
    try:
        depth = int(raw)
    except ValueError as exc:
        raise InvalidScopeError("MCP_SCOPE_MAX_DEPTH must be a positive integer.") from exc
    if depth < 1:
        raise InvalidScopeError("MCP_SCOPE_MAX_DEPTH must be a positive integer.")
    return depth


def validate_scope_id(scope: str, *, max_depth: int | None = None) -> str:
    if not scope or not isinstance(scope, str):
        raise InvalidScopeError("Scope name is required.")
    if len(scope) > MAX_SCOPE_LENGTH:
        raise InvalidScopeError(f"Scope name exceeds {MAX_SCOPE_LENGTH} characters.")
    if scope in RESERVED_SCOPES or scope.startswith("."):
        raise ForbiddenScopeError(f"Access to reserved scope '{scope}' is forbidden.")
    if not SCOPE_RE.fullmatch(scope):
        raise InvalidScopeError(
            f"Invalid scope '{scope}'. Use letters, numbers, '-', '_' and optional '.' "
            "between segments (example: setor or setor.projeto)."
        )
    segments = scope.split(".")
    for segment in segments:
        if segment in RESERVED_SEGMENTS or segment.startswith(".") or not SCOPE_SEGMENT_RE.fullmatch(segment):
            raise ForbiddenScopeError(f"Access to reserved scope '{scope}' is forbidden.")
    if max_depth is not None and len(segments) > max_depth:
        raise InvalidScopeError(
            f"Scope '{scope}' exceeds the maximum depth of {max_depth} segments."
        )
    return scope


def folder_of(rel_path: str) -> str:
    if "/" not in rel_path:
        return ""
    return rel_path.split("/", 1)[0]


def first_heading(text: str) -> str:
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            return line.lstrip("#").strip() or "(section)"
    return "(top)"


def normalize_context_rel(path_or_id: str, *, is_context_id: bool) -> str:
    cleaned = validate_relative_input(path_or_id)
    normalized = normalize_naoconfirmados_token(cleaned)

    if is_context_id:
        if "/" in normalized:
            raise PathSecurityError("context_id must be an identifier, not a nested path.")
        stem = normalized[:-3] if normalized.lower().endswith(".md") else normalized
        if not stem or stem.startswith(".") or FORBIDDEN_FILENAME_CHARS_RE.search(stem):
            raise PathSecurityError(f"Invalid context_id '{path_or_id}'.")
        rel_in_contextos = f"{stem}.md"
    else:
        if normalized.startswith("Contextos/"):
            inner = normalized[len("Contextos/") :]
        elif "/" in normalized:
            raise PathSecurityError("Write/update/delete operations are restricted to Contextos/.")
        else:
            inner = normalized
        inner_md = ensure_md_extension(inner)
        if inner_md.startswith(".") or any(
            FORBIDDEN_FILENAME_CHARS_RE.search(part) for part in inner_md.split("/")
        ):
            raise PathSecurityError(f"Invalid context memory path '{path_or_id}'.")
        rel_in_contextos = inner_md
    return f"Contextos/{rel_in_contextos}"


def candidate_read_paths(raw_path: str) -> list[str]:
    cleaned = validate_relative_input(raw_path)
    normalized = normalize_naoconfirmados_token(cleaned)
    normalized_md = ensure_md_extension(normalized)
    if "/" in normalized_md or normalized_md.upper() == "DOMAIN.MD":
        return [normalized_md]
    paths = [normalized_md]
    for prefix in ("Contextos", "Conhecimento"):
        paths.append(f"{prefix}/{normalized_md}")
    return paths


def normalize_naoconfirmados_token(name: str) -> str:
    """Map logical 'ID :: NAO-CONFIRMADOS' to NTFS-safe 'ID - NAO-CONFIRMADOS'."""
    return re.sub(r"\s*::\s*", " - ", name.strip())


def validate_relative_input(raw_path: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise PathSecurityError("Path must be a non-empty string.")
    if "\x00" in raw_path:
        raise PathSecurityError("Path contains null bytes.")
    cleaned = raw_path.strip().replace("\\", "/")
    if cleaned.startswith("/") or WINDOWS_DRIVE_RE.match(cleaned):
        raise PathSecurityError("Absolute paths are forbidden.")
    parts = [p for p in cleaned.split("/") if p != ""]
    if not parts or any(part in {".", ".."} for part in parts):
        raise PathSecurityError("Path traversal segments ('.' or '..') are forbidden.")
    return "/".join(parts)


def jail_resolve(base_dir: Path, rel_path: str) -> Path:
    """Resolve rel_path under base_dir without following symlinks."""
    if base_dir.is_symlink():
        raise PathSecurityError("Scope directory must not be a symlink.")
    base_resolved = base_dir.resolve()
    current = base_resolved
    for part in Path(rel_path).parts:
        if part in {"", ".", ".."}:
            raise PathSecurityError("Path traversal segments ('.' or '..') are forbidden.")
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise PathSecurityError(f"Symlinks are forbidden: '{rel_path}'.")
    candidate = current
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise PathSecurityError(f"Cannot resolve path '{rel_path}'.") from exc
    if not resolved.is_relative_to(base_resolved) or resolved == base_resolved:
        raise PathSecurityError(f"Path '{rel_path}' escapes the active scope directory.")
    return candidate


def ensure_md_extension(rel_path: str) -> str:
    suffix = Path(rel_path).suffix
    if suffix == "":
        return f"{rel_path}.md"
    if suffix.lower() != ".md":
        raise PathSecurityError(f"Only '.md' files are permitted (got '{suffix}').")
    return rel_path


def fold_text(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return stripped.lower()


def tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(fold_text(text))


def extract_summary_line(text: str) -> str:
    lines = text.splitlines()
    idx = 0
    if lines and lines[0].strip() == "---":
        idx = 1
        while idx < len(lines) and lines[idx].strip() != "---":
            idx += 1
        if idx < len(lines):
            idx += 1
    for line in lines[idx:]:
        stripped = line.strip()
        if stripped:
            cleaned = stripped.lstrip("#").strip()
            return cleaned[:140] + ("..." if len(cleaned) > 140 else "")
    return "(empty)"


def make_snippet(text: str, query_tokens: list[str], max_len: int = 380) -> str:
    snippet, _truncated = make_snippet_with_meta(text, query_tokens, max_len=max_len)
    return snippet


def make_snippet_with_meta(text: str, query_tokens: list[str], max_len: int = 380) -> tuple[str, bool]:
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= max_len:
        return compact, False
    folded = fold_text(compact)
    pos = -1
    for qt in query_tokens:
        idx = folded.find(qt)
        if idx != -1:
            pos = idx
            break
    if pos == -1:
        return compact[:max_len] + "...", True
    start = max(0, pos - max_len // 3)
    end = min(len(compact), start + max_len)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(compact) else ""
    snippet = f"{prefix}{compact[start:end]}{suffix}"
    return snippet, True


def snippet_is_truncated(full_text: str, snippet: str) -> bool:
    compact_full = re.sub(r"\s+", " ", full_text or "").strip()
    compact_snip = re.sub(r"\s+", " ", snippet or "").strip()
    if not compact_full:
        return False
    if compact_snip == compact_full:
        return False
    stripped = compact_snip.strip(".")
    if stripped and stripped in compact_full and len(compact_full) > len(stripped):
        return True
    return len(compact_full) > len(compact_snip) or compact_snip.startswith("...") or compact_snip.endswith("...")


def read_regular_file(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PathSecurityError(f"Not a regular file: {path.name}")
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def atomic_write_bytes(target: Path, data: bytes, mode: int = 0o640) -> None:
    if target.exists() and target.is_symlink():
        raise PathSecurityError(f"Refusing to write through symlink: {target.name}")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink():
        raise PathSecurityError("Parent directory must not be a symlink.")
    tmp = parent / f".{target.name}.{secrets.token_hex(4)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp, flags, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    else:
        os.close(fd)
    os.replace(tmp, target)
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


@dataclass(frozen=True)
class ScopeInfo:
    name: str
    has_domain_md: bool
    has_contextos: bool
    has_conhecimento: bool


@dataclass(frozen=True)
class MemoryEntry:
    rel_path: str
    status: str
    line_count: int
    summary: str


@dataclass(frozen=True)
class KnowledgeHit:
    rel_path: str
    heading: str
    body: str
    score: float
    truncated: bool = False


@dataclass
class _KnowledgeChunk:
    rel_path: str
    heading: str
    body: str
    tokens: list[str]
    heading_tokens: set[str]


def split_markdown_chunks(rel_path: str, text: str) -> list[_KnowledgeChunk]:
    chunks: list[_KnowledgeChunk] = []
    current_heading = "(top)"
    current_lines: list[str] = []

    def _flush() -> None:
        body = "\n".join(current_lines).strip()
        if not body and current_heading == "(top)":
            return
        full_text = f"{current_heading}\n{body}" if current_heading != "(top)" else body
        tokens = tokenize(full_text)
        if tokens:
            chunks.append(
                _KnowledgeChunk(
                    rel_path=rel_path,
                    heading=current_heading,
                    body=body or current_heading,
                    tokens=tokens,
                    heading_tokens=set(tokenize(current_heading)),
                )
            )

    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            _flush()
            current_heading = line.lstrip("#").strip() or "(section)"
            current_lines = []
        else:
            current_lines.append(line)
    _flush()
    return chunks


def rank_knowledge_chunks(
    chunks: list[_KnowledgeChunk], query: str, limit: int
) -> list[tuple[float, _KnowledgeChunk]]:
    query_tokens = tokenize(query)
    if not query_tokens or not chunks:
        return []

    n_docs = len(chunks)
    avg_dl = sum(len(c.tokens) for c in chunks) / max(n_docs, 1)
    df: Counter[str] = Counter()
    for chunk in chunks:
        for tok in set(chunk.tokens):
            df[tok] += 1

    folded_query = fold_text(query.strip())
    k1 = 1.5
    b = 0.75
    scored: list[tuple[float, _KnowledgeChunk]] = []

    for chunk in chunks:
        tf = Counter(chunk.tokens)
        dl = len(chunk.tokens)
        score = 0.0
        matched_terms = 0
        for qt in set(query_tokens):
            freq = tf.get(qt, 0)
            if freq == 0:
                continue
            matched_terms += 1
            idf = math.log(1.0 + (n_docs - df[qt] + 0.5) / (df[qt] + 0.5))
            denom = freq + k1 * (1.0 - b + b * (dl / max(avg_dl, 1.0)))
            score += idf * ((freq * (k1 + 1.0)) / max(denom, 1e-9))
            if qt in chunk.heading_tokens:
                score += idf * 0.75

        if matched_terms == 0:
            continue

        folded_body = fold_text(f"{chunk.heading}\n{chunk.body}")
        if len(folded_query) >= 4 and folded_query in folded_body:
            score += 2.0

        scored.append((score, chunk))

    scored.sort(key=lambda item: item[0], reverse=True)
    return scored[:limit]


class DocumentStore(Protocol):
    """Backend contract for scoped Markdown documents."""

    def list_scopes(self) -> list[ScopeInfo]:
        ...

    def scope_exists(self, scope: str) -> bool:
        ...

    def resolve_scope_root(self, scope: str) -> Path:
        ...

    def memory_rel_path(
        self, scope: str, path: str, *, must_exist: bool, is_context_id: bool = False
    ) -> str:
        ...

    def read_memory(self, scope: str, path: str) -> tuple[str, str]:
        ...

    def list_notes(self, scope: str) -> list[str]:
        ...

    def list_memories(self, scope: str) -> list[MemoryEntry]:
        ...

    def read_note(self, scope: str, path: str) -> tuple[str, str]:
        ...

    def search_memories(self, scope: str, query: str) -> list[str]:
        ...

    def search_knowledge(self, scope: str, query: str, limit: int) -> list[KnowledgeHit]:
        ...

    def create_memory(self, scope: str, context_id: str, content: str) -> str:
        ...

    def update_memory(self, scope: str, path: str, content: str, *, version: bool = True) -> str:
        ...

    def replace_memory_text(
        self, scope: str, path: str, old_text: str, new_text: str, *, version: bool = True
    ) -> str:
        ...


class FileSystemDocumentStore:
    """Filesystem DocumentStore with a per-scope jail and in-memory BM25."""

    def __init__(
        self,
        vault_dir: Path,
        *,
        versions_dir: Path | None = None,
        lock_dir: Path | None = None,
    ) -> None:
        self.vault_dir = Path(vault_dir)
        self.versions_dir = Path(versions_dir) if versions_dir else None
        if lock_dir is not None:
            self.lock_dir = Path(lock_dir)
        elif self.versions_dir is not None:
            self.lock_dir = self.versions_dir / ".locks"
        else:
            self.lock_dir = self.vault_dir / ".locks"
        self._index_guard = threading.Lock()
        self._indexes: dict[str, tuple[tuple[tuple[str, int, int], ...], list[_KnowledgeChunk]]] = {}
        self._scope_locks: dict[str, threading.Lock] = {}
        self._scope_locks_guard = threading.Lock()

    def _dominios_root(self) -> Path:
        root = self.vault_dir / "Dominios"
        if root.is_symlink():
            raise PathSecurityError("Dominios/ must not be a symlink.")
        return root

    def resolve_scope_root(self, scope: str) -> Path:
        validate_scope_id(scope)
        dominios_root = self._dominios_root().resolve()
        raw = self._dominios_root() / scope
        if raw.is_symlink():
            raise ForbiddenScopeError(f"Scope '{scope}' must not be a symlink.")
        domain_root = raw.resolve()
        if not domain_root.is_relative_to(dominios_root) or domain_root == dominios_root:
            raise ForbiddenScopeError(f"Scope '{scope}' escapes Dominios/ root.")
        if not domain_root.is_dir():
            raise ScopeNotFoundError(f"Scope '{scope}' does not exist.")
        return domain_root

    def scope_exists(self, scope: str) -> bool:
        try:
            self.resolve_scope_root(scope)
        except (ScopeError, PathSecurityError):
            return False
        return True

    def list_scopes(self) -> list[ScopeInfo]:
        dominios = self.vault_dir / "Dominios"
        if not dominios.is_dir() or dominios.is_symlink():
            return []
        items: list[ScopeInfo] = []
        for child in sorted(dominios.iterdir(), key=lambda p: p.name.lower()):
            if child.is_symlink() or not child.is_dir():
                continue
            try:
                validate_scope_id(child.name)
            except ScopeError:
                continue
            items.append(
                ScopeInfo(
                    name=child.name,
                    has_domain_md=(child / "DOMAIN.md").is_file() and not (child / "DOMAIN.md").is_symlink(),
                    has_contextos=(child / "Contextos").is_dir() and not (child / "Contextos").is_symlink(),
                    has_conhecimento=(child / "Conhecimento").is_dir()
                    and not (child / "Conhecimento").is_symlink(),
                )
            )
        return items

    def _rel_display(self, scope_root: Path, path: Path) -> str:
        return path.resolve().relative_to(scope_root.resolve()).as_posix()

    def _iter_markdown(self, scope_root: Path, folder_name: str) -> Iterator[Path]:
        folder = scope_root / folder_name
        if folder.is_symlink() or not folder.is_dir():
            return
        if not folder.resolve().is_relative_to(scope_root.resolve()):
            return
        for md_file in sorted(folder.rglob("*.md")):
            try:
                st = os.lstat(md_file)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            resolved = md_file.resolve()
            if resolved.is_relative_to(scope_root.resolve()):
                yield md_file

    def list_notes(self, scope: str) -> list[str]:
        scope_root = self.resolve_scope_root(scope)
        paths: list[str] = []
        for folder_name in NOTE_FOLDERS:
            for md_file in self._iter_markdown(scope_root, folder_name):
                paths.append(self._rel_display(scope_root, md_file))
        return paths

    def list_memories(self, scope: str) -> list[MemoryEntry]:
        scope_root = self.resolve_scope_root(scope)
        entries: list[MemoryEntry] = []
        contextos = scope_root / "Contextos"
        if contextos.is_symlink() or not contextos.is_dir():
            return entries
        for md_file in self._iter_markdown(scope_root, "Contextos"):
            text = read_regular_file(md_file)
            rel = self._rel_display(scope_root, md_file)
            status = "NAO-CONFIRMADOS" if "NAO-CONFIRMADOS" in md_file.stem else "PRINCIPAL"
            entries.append(
                MemoryEntry(
                    rel_path=rel,
                    status=status,
                    line_count=len(text.splitlines()),
                    summary=extract_summary_line(text),
                )
            )
        return entries

    def resolve_readable_path(self, scope_root: Path, raw_path: str) -> Path:
        cleaned = validate_relative_input(raw_path)
        normalized = normalize_naoconfirmados_token(cleaned)
        normalized_md = ensure_md_extension(normalized)

        if "/" in normalized_md or normalized_md.upper() == "DOMAIN.MD":
            target = jail_resolve(scope_root, normalized_md)
            if target.is_symlink() or not target.is_file():
                raise FileNotFoundError(f"Memory/note not found: {normalized_md}")
            return target

        for prefix in ("Contextos", "Conhecimento", ""):
            rel = f"{prefix}/{normalized_md}" if prefix else normalized_md
            candidate = jail_resolve(scope_root, rel)
            if candidate.is_file() and not candidate.is_symlink():
                return candidate

        raise FileNotFoundError(f"Memory/note not found for '{raw_path}' in active scope.")

    def read_note(self, scope: str, path: str) -> tuple[str, str]:
        scope_root = self.resolve_scope_root(scope)
        target = self.resolve_readable_path(scope_root, path)
        return self._rel_display(scope_root, target), read_regular_file(target)

    def search_memories(self, scope: str, query: str) -> list[str]:
        scope_root = self.resolve_scope_root(scope)
        contextos_dir = scope_root / "Contextos"
        if contextos_dir.is_symlink() or not contextos_dir.is_dir():
            return []

        q_folded = fold_text(query.strip())
        q_terms = tokenize(query)
        matches: list[str] = []
        for md_file in self._iter_markdown(scope_root, "Contextos"):
            rel = self._rel_display(scope_root, md_file)
            text = read_regular_file(md_file)
            for lineno, line in enumerate(text.splitlines(), start=1):
                line_folded = fold_text(line)
                if q_folded in line_folded or (q_terms and all(t in line_folded for t in q_terms)):
                    matches.append(f"- {rel}:{lineno}: {line.strip()[:220]}")
                    if len(matches) >= 50:
                        return matches
        return matches

    def _index_fingerprint(self, scope_root: Path) -> tuple[tuple[str, int, int], ...]:
        items: list[tuple[str, int, int]] = []
        for md_file in self._iter_markdown(scope_root, "Conhecimento"):
            st = os.lstat(md_file)
            items.append((self._rel_display(scope_root, md_file), st.st_mtime_ns, st.st_size))
        return tuple(items)

    def _knowledge_chunks(self, scope: str) -> list[_KnowledgeChunk]:
        scope_root = self.resolve_scope_root(scope)
        fingerprint = self._index_fingerprint(scope_root)
        with self._index_guard:
            cached = self._indexes.get(scope)
            if cached is not None and cached[0] == fingerprint:
                return cached[1]
        chunks: list[_KnowledgeChunk] = []
        for md_file in self._iter_markdown(scope_root, "Conhecimento"):
            rel = self._rel_display(scope_root, md_file)
            chunks.extend(split_markdown_chunks(rel, read_regular_file(md_file)))
        with self._index_guard:
            self._indexes[scope] = (fingerprint, chunks)
        return chunks

    def search_knowledge(self, scope: str, query: str, limit: int) -> list[KnowledgeHit]:
        clamped = max(1, min(int(limit), 20))
        ranked = rank_knowledge_chunks(self._knowledge_chunks(scope), query, clamped)
        return [
            KnowledgeHit(rel_path=chunk.rel_path, heading=chunk.heading, body=chunk.body, score=score)
            for score, chunk in ranked
        ]

    def invalidate_index(self, scope: str | None = None) -> None:
        with self._index_guard:
            if scope is None:
                self._indexes.clear()
            else:
                self._indexes.pop(scope, None)

    def resolve_context_target(
        self,
        scope_root: Path,
        path_or_id: str,
        *,
        must_exist: bool,
        is_context_id: bool = False,
    ) -> Path:
        rel_in_contextos = normalize_context_rel(path_or_id, is_context_id=is_context_id)[
            len("Contextos/") :
        ]

        contextos_dir = scope_root / "Contextos"
        if contextos_dir.is_symlink():
            raise PathSecurityError("Invalid Contextos directory.")
        if not contextos_dir.exists():
            contextos_dir.mkdir(parents=True, exist_ok=True)
        contextos_resolved = contextos_dir.resolve()
        if not contextos_resolved.is_relative_to(scope_root.resolve()):
            raise PathSecurityError("Invalid Contextos directory.")

        target = jail_resolve(contextos_resolved, rel_in_contextos)

        if must_exist and (target.is_symlink() or not target.is_file()):
            raise FileNotFoundError(f"Memory entry not found in Contextos/: {rel_in_contextos}")
        if not must_exist and target.exists():
            raise FileExistsError(
                f"Memory entry already exists: Contextos/{rel_in_contextos}. "
                "Use replace_memory_content or update_memory instead."
            )
        return target

    def _thread_lock(self, scope: str) -> threading.Lock:
        with self._scope_locks_guard:
            lock = self._scope_locks.get(scope)
            if lock is None:
                lock = threading.Lock()
                self._scope_locks[scope] = lock
            return lock

    @contextmanager
    def scope_lock(self, scope: str) -> Iterator[None]:
        validate_scope_id(scope)
        thread_lock = self._thread_lock(scope)
        thread_lock.acquire()
        fd = None
        try:
            self.lock_dir.mkdir(parents=True, exist_ok=True)
            if self.lock_dir.is_symlink():
                raise PathSecurityError("Lock directory must not be a symlink.")
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", scope)[:120] or "scope"
            lock_path = self.lock_dir / f"{safe}.lock"
            fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o640)
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            if fd is not None:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
            thread_lock.release()

    def version_copy(self, src: Path, scope: str) -> None:
        if self.versions_dir is None:
            raise OSError("MCP_WRITE_VERSIONS_DIR is not configured")
        validate_scope_id(scope)
        root = self.versions_dir
        if root.is_symlink():
            raise OSError("versions dir must not be a symlink")
        dest_dir = root / scope
        dest_dir.mkdir(parents=True, exist_ok=True)
        if dest_dir.is_symlink() or root.is_symlink():
            raise OSError("versions dir must not be a symlink")
        stamp = datetime.now().strftime("%Y%m%d%H%M%S")
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", src.name)[:80] or "note.md"
        dest = dest_dir / f"{stamp}-{secrets.token_hex(4)}-{safe}"
        data = read_regular_file(src).encode("utf-8")
        atomic_write_bytes(dest, data, mode=0o640)

    def create_memory(self, scope: str, context_id: str, content: str) -> str:
        with self.scope_lock(scope):
            scope_root = self.resolve_scope_root(scope)
            target = self.resolve_context_target(
                scope_root, context_id, must_exist=False, is_context_id=True
            )
            atomic_write_bytes(target, content.encode("utf-8"))
            self.invalidate_index(scope)
            return self._rel_display(scope_root, target)

    def update_memory(self, scope: str, path: str, content: str, *, version: bool = True) -> str:
        with self.scope_lock(scope):
            scope_root = self.resolve_scope_root(scope)
            target = self.resolve_context_target(scope_root, path, must_exist=True, is_context_id=False)
            if version and self.versions_dir is not None:
                self.version_copy(target, scope)
            atomic_write_bytes(target, content.encode("utf-8"))
            self.invalidate_index(scope)
            return self._rel_display(scope_root, target)

    def replace_memory_text(
        self, scope: str, path: str, old_text: str, new_text: str, *, version: bool = True
    ) -> str:
        if not old_text:
            raise ValueError("old_text must not be empty.")
        with self.scope_lock(scope):
            scope_root = self.resolve_scope_root(scope)
            target = self.resolve_context_target(scope_root, path, must_exist=True, is_context_id=False)
            existing = read_regular_file(target)
            occurrences = existing.count(old_text)
            rel = self._rel_display(scope_root, target)
            if occurrences == 0:
                raise ValueError(f"old_text was not found in {rel}.")
            if occurrences > 1:
                raise ValueError(
                    f"old_text matched {occurrences} times in {rel}; "
                    "provide more surrounding context so the replacement is unique."
                )
            updated = existing.replace(old_text, new_text, 1)
            if version and self.versions_dir is not None:
                self.version_copy(target, scope)
            atomic_write_bytes(target, updated.encode("utf-8"))
            self.invalidate_index(scope)
            return rel

    def memory_rel_path(
        self, scope: str, path: str, *, must_exist: bool, is_context_id: bool = False
    ) -> str:
        scope_root = self.resolve_scope_root(scope)
        target = self.resolve_context_target(
            scope_root, path, must_exist=must_exist, is_context_id=is_context_id
        )
        return self._rel_display(scope_root, target)

    def read_memory(self, scope: str, path: str) -> tuple[str, str]:
        rel = self.memory_rel_path(scope, path, must_exist=True, is_context_id=False)
        _, content = self.read_note(scope, rel)
        return rel, content

    def read_memory_for_replace(self, scope: str, path: str) -> tuple[Path, str, str]:
        scope_root = self.resolve_scope_root(scope)
        target = self.resolve_context_target(scope_root, path, must_exist=True, is_context_id=False)
        return target, self._rel_display(scope_root, target), read_regular_file(target)
