"""Rotatable API keys bound to a group of scopes.

The store keeps only the SHA-256 hex of each bearer. The raw token is returned
once on issue or rotate and is never written to disk, database, or logs.

Filesystem mode uses a runtime JSON file. Postgres mode uses tables created by
zidsvault-migrate; this module never runs DDL.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

from storage import ForbiddenScopeError, InvalidScopeError, validate_scope_id

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
MAX_JSON_FILE = 1 << 20
DEFAULT_KEYS_NAME = "api-keys.json"
DEFAULT_RATE_PER_MIN = 60
DEFAULT_MAX_CONCURRENCY = 8
BEARER_PREFIX = "zv_"


class KeyStoreError(Exception):
    """Key store is missing, unreadable, or otherwise unusable."""


class KeyNotFoundError(KeyStoreError):
    """Requested key id does not exist."""


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_bearer() -> str:
    return BEARER_PREFIX + secrets.token_urlsafe(32)


def generate_key_id() -> str:
    return secrets.token_hex(8)


def _now() -> datetime:
    return datetime.now().astimezone().replace(microsecond=0)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return value.isoformat()


def normalize_scopes(raw: Any) -> list[str]:
    if isinstance(raw, str):
        items = [part.strip() for part in raw.replace(",", " ").split() if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(part).strip() for part in raw if str(part).strip()]
    else:
        raise ValueError("Informe ao menos um escopo.")
    if not items:
        raise ValueError("Informe ao menos um escopo.")
    out: list[str] = []
    for item in items:
        try:
            scope = validate_scope_id(item)
        except ForbiddenScopeError as exc:
            raise ValueError(f"O escopo '{item}' é reservado.") from exc
        except InvalidScopeError as exc:
            raise ValueError(
                "Use letras, números, '-', '_' e '.' entre segmentos (ex.: setor ou setor.projeto)."
            ) from exc
        if scope not in out:
            out.append(scope)
    return out


LAST_USED_THROTTLE_SECONDS = 5.0
_LAST_USED_TOUCH: dict[str, float] = {}
_LAST_USED_LOCK = threading.Lock()


def public_view(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": rec.get("id"),
        "name": rec.get("name") or "",
        "scopes": list(rec.get("scopes") or []),
        "created_at": rec.get("created_at"),
        "rotated_at": rec.get("rotated_at") or None,
        "revoked_at": rec.get("revoked_at") or None,
        "last_used_at": rec.get("last_used_at") or None,
    }


def _should_touch_last_used(key_id: str) -> bool:
    now = time.monotonic()
    with _LAST_USED_LOCK:
        previous = _LAST_USED_TOUCH.get(key_id, 0.0)
        if now - previous < LAST_USED_THROTTLE_SECONDS:
            return False
        _LAST_USED_TOUCH[key_id] = now
        return True


def audit_log(action: str, *, key_id: str | None = None, scopes: list[str] | None = None, ok: bool = True,
              reason: str | None = None, actor: str | None = None) -> None:
    rec: dict[str, Any] = {
        "ts": _now().isoformat(),
        "evt": "api-key",
        "action": action,
        "ok": ok,
        "id": (key_id or "")[:8] or "-",
    }
    if scopes:
        rec["scopes"] = list(scopes)
    if reason:
        rec["reason"] = reason
    if actor:
        rec["actor"] = actor
    sys.stdout.write(json.dumps(rec, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _hashes_equal(left: str, right: str) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


@dataclass(frozen=True)
class AuthenticatedKey:
    id: str
    scopes: tuple[str, ...]
    revoked: bool


class KeyStore(Protocol):
    def list_keys(self) -> list[dict[str, Any]]:
        ...

    def has_active_keys(self) -> bool:
        ...

    def issue(self, scopes: list[str], *, name: str = "", actor: str | None = None) -> tuple[dict[str, Any], str]:
        ...

    def rotate(self, key_id: str, *, actor: str | None = None) -> tuple[dict[str, Any], str]:
        ...

    def revoke(self, key_id: str, *, actor: str | None = None) -> dict[str, Any]:
        ...

    def delete(self, key_id: str, *, actor: str | None = None) -> None:
        ...

    def authenticate(self, bearer: str) -> AuthenticatedKey | None:
        ...

    def touch_last_used(self, key_id: str) -> None:
        ...

    def healthy(self) -> bool:
        ...


def _read_json_nofollow(path: Path) -> Any:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JSON_FILE:
        raise KeyStoreError("arquivo de chaves inválido")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        data = b""
        while len(data) <= MAX_JSON_FILE:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > MAX_JSON_FILE:
            raise KeyStoreError("arquivo de chaves grande demais")
        return json.loads(data.decode("utf-8"))
    finally:
        os.close(fd)


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.is_symlink():
        raise KeyStoreError("recusa gravar chaves em symlink")
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def parse_keys_document(obj: Any) -> list[dict[str, Any]]:
    if not isinstance(obj, dict) or obj.get("version") != 1:
        raise KeyStoreError("arquivo de chaves inválido")
    keys = obj.get("keys")
    if not isinstance(keys, list):
        raise KeyStoreError("arquivo de chaves inválido")
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_hashes: set[str] = set()
    for item in keys:
        if not isinstance(item, dict):
            raise KeyStoreError("arquivo de chaves inválido")
        key_id = item.get("id")
        digest = item.get("hash")
        scopes = item.get("scopes")
        if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
            raise KeyStoreError("arquivo de chaves inválido")
        if not isinstance(digest, str) or not HASH_RE.fullmatch(digest):
            raise KeyStoreError("arquivo de chaves inválido")
        if not isinstance(scopes, list) or not scopes:
            raise KeyStoreError("arquivo de chaves inválido")
        clean_scopes = normalize_scopes(scopes)
        if key_id in seen_ids or digest in seen_hashes:
            raise KeyStoreError("arquivo de chaves inválido")
        seen_ids.add(key_id)
        seen_hashes.add(digest)
        out.append(
            {
                "id": key_id,
                "name": str(item.get("name") or ""),
                "hash": digest,
                "scopes": clean_scopes,
                "created_at": item.get("created_at"),
                "rotated_at": item.get("rotated_at"),
                "revoked_at": item.get("revoked_at"),
                "last_used_at": item.get("last_used_at"),
            }
        )
    return out


class FileKeyStore:
    """JSON key store with atomic replace and fail-closed reload."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def ensure_file(self) -> None:
        if self.path.exists():
            return
        _write_json_atomic(self.path, {"version": 1, "keys": []})

    def _load(self) -> list[dict[str, Any]]:
        try:
            obj = _read_json_nofollow(self.path)
        except (OSError, json.JSONDecodeError, KeyStoreError, ValueError) as exc:
            raise KeyStoreError("arquivo de chaves ilegível") from exc
        if obj is None:
            raise KeyStoreError("arquivo de chaves ausente")
        return parse_keys_document(obj)

    def healthy(self) -> bool:
        try:
            self._load()
            return True
        except KeyStoreError:
            return False

    def list_keys(self) -> list[dict[str, Any]]:
        with self._lock:
            return [public_view(item) for item in self._load()]

    def has_active_keys(self) -> bool:
        try:
            return any(not item.get("revoked_at") for item in self._load())
        except KeyStoreError:
            return False

    def _save(self, keys: list[dict[str, Any]]) -> None:
        _write_json_atomic(self.path, {"version": 1, "keys": keys})

    def issue(self, scopes: list[str], *, name: str = "", actor: str | None = None) -> tuple[dict[str, Any], str]:
        clean = normalize_scopes(scopes)
        bearer = generate_bearer()
        rec = {
            "id": generate_key_id(),
            "name": (name or "").strip()[:80],
            "hash": sha256_hex(bearer),
            "scopes": clean,
            "created_at": _iso(_now()),
            "rotated_at": None,
            "revoked_at": None,
            "last_used_at": None,
        }
        with self._lock:
            keys = self._load()
            keys.append(rec)
            self._save(keys)
        audit_log("issue", key_id=rec["id"], scopes=clean, actor=actor)
        return public_view(rec), bearer

    def rotate(self, key_id: str, *, actor: str | None = None) -> tuple[dict[str, Any], str]:
        if not KEY_ID_RE.fullmatch(key_id):
            raise KeyNotFoundError("chave não encontrada")
        bearer = generate_bearer()
        with self._lock:
            keys = self._load()
            found = None
            for item in keys:
                if item.get("id") == key_id:
                    found = item
                    break
            if found is None:
                raise KeyNotFoundError("chave não encontrada")
            if found.get("revoked_at"):
                raise KeyStoreError("chave revogada não pode ser rotacionada")
            found["hash"] = sha256_hex(bearer)
            found["rotated_at"] = _iso(_now())
            self._save(keys)
            view = public_view(found)
        audit_log("rotate", key_id=key_id, scopes=view["scopes"], actor=actor)
        return view, bearer

    def revoke(self, key_id: str, *, actor: str | None = None) -> dict[str, Any]:
        if not KEY_ID_RE.fullmatch(key_id):
            raise KeyNotFoundError("chave não encontrada")
        with self._lock:
            keys = self._load()
            found = None
            for item in keys:
                if item.get("id") == key_id:
                    found = item
                    break
            if found is None:
                raise KeyNotFoundError("chave não encontrada")
            found["revoked_at"] = found.get("revoked_at") or _iso(_now())
            self._save(keys)
            view = public_view(found)
        audit_log("revoke", key_id=key_id, scopes=view["scopes"], actor=actor)
        return view

    def delete(self, key_id: str, *, actor: str | None = None) -> None:
        if not KEY_ID_RE.fullmatch(key_id):
            raise KeyNotFoundError("chave não encontrada")
        with self._lock:
            keys = self._load()
            kept = [item for item in keys if item.get("id") != key_id]
            if len(kept) == len(keys):
                raise KeyNotFoundError("chave não encontrada")
            removed = next(item for item in keys if item.get("id") == key_id)
            self._save(kept)
        audit_log("delete", key_id=key_id, scopes=list(removed.get("scopes") or []), actor=actor)

    def authenticate(self, bearer: str) -> AuthenticatedKey | None:
        if not bearer:
            return None
        digest = sha256_hex(bearer)
        try:
            keys = self._load()
        except KeyStoreError:
            raise
        for item in keys:
            if _hashes_equal(str(item.get("hash") or ""), digest):
                return AuthenticatedKey(
                    id=str(item["id"]),
                    scopes=tuple(item.get("scopes") or []),
                    revoked=bool(item.get("revoked_at")),
                )
        return None

    def touch_last_used(self, key_id: str) -> None:
        # MCP must not rewrite api-keys.json on every call. last_used_at is derived
        # from telemetry so the management process can keep exclusive writes.
        return


class PostgresKeyStore:
    """API keys in PostgreSQL. Schema comes only from zidsvault-migrate."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url

    def _connect(self):
        from db import connect

        return connect(self.database_url)

    def healthy(self) -> bool:
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM api_keys LIMIT 1")
                    cur.fetchone()
            return True
        except Exception:
            return False

    def _row_to_public(self, row: tuple[Any, ...], scopes: list[str]) -> dict[str, Any]:
        return {
            "id": row[0],
            "name": row[1] or "",
            "scopes": scopes,
            "created_at": _iso(row[2]),
            "rotated_at": _iso(row[3]),
            "revoked_at": _iso(row[4]),
            "last_used_at": _iso(row[5]) if len(row) > 5 else None,
        }

    def _scopes_for(self, cur, key_id: str) -> list[str]:
        cur.execute(
            "SELECT scope_id FROM api_key_scopes WHERE key_id = %s ORDER BY scope_id",
            (key_id,),
        )
        return [row[0] for row in cur.fetchall()]

    def list_keys(self) -> list[dict[str, Any]]:
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id, name, created_at, rotated_at, revoked_at, last_used_at
                        FROM api_keys
                        ORDER BY created_at, id
                        """
                    )
                    rows = cur.fetchall()
                    return [self._row_to_public(row, self._scopes_for(cur, row[0])) for row in rows]
        except Exception as exc:
            raise KeyStoreError("repositório de chaves indisponível") from exc

    def has_active_keys(self) -> bool:
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1 FROM api_keys WHERE revoked_at IS NULL LIMIT 1")
                    return cur.fetchone() is not None
        except Exception:
            return False

    def issue(self, scopes: list[str], *, name: str = "", actor: str | None = None) -> tuple[dict[str, Any], str]:
        clean = normalize_scopes(scopes)
        bearer = generate_bearer()
        key_id = generate_key_id()
        now = _now()
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO api_keys (id, name, key_hash, created_at)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (key_id, (name or "").strip()[:80], sha256_hex(bearer), now),
                    )
                    for scope in clean:
                        cur.execute(
                            "INSERT INTO api_key_scopes (key_id, scope_id) VALUES (%s, %s)",
                            (key_id, scope),
                        )
                conn.commit()
        except Exception as exc:
            raise KeyStoreError("falha ao emitir chave") from exc
        view = {
            "id": key_id,
            "name": (name or "").strip()[:80],
            "scopes": clean,
            "created_at": _iso(now),
            "rotated_at": None,
            "revoked_at": None,
            "last_used_at": None,
        }
        audit_log("issue", key_id=key_id, scopes=clean, actor=actor)
        return view, bearer

    def rotate(self, key_id: str, *, actor: str | None = None) -> tuple[dict[str, Any], str]:
        if not KEY_ID_RE.fullmatch(key_id):
            raise KeyNotFoundError("chave não encontrada")
        bearer = generate_bearer()
        now = _now()
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, name, created_at, rotated_at, revoked_at, last_used_at FROM api_keys WHERE id = %s",
                        (key_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise KeyNotFoundError("chave não encontrada")
                    if row[4] is not None:
                        raise KeyStoreError("chave revogada não pode ser rotacionada")
                    cur.execute(
                        "UPDATE api_keys SET key_hash = %s, rotated_at = %s WHERE id = %s",
                        (sha256_hex(bearer), now, key_id),
                    )
                    scopes = self._scopes_for(cur, key_id)
                conn.commit()
        except (KeyNotFoundError, KeyStoreError):
            raise
        except Exception as exc:
            raise KeyStoreError("falha ao rotacionar chave") from exc
        view = {
            "id": row[0],
            "name": row[1] or "",
            "scopes": scopes,
            "created_at": _iso(row[2]),
            "rotated_at": _iso(now),
            "revoked_at": None,
            "last_used_at": _iso(row[5]) if len(row) > 5 else None,
        }
        audit_log("rotate", key_id=key_id, scopes=scopes, actor=actor)
        return view, bearer

    def revoke(self, key_id: str, *, actor: str | None = None) -> dict[str, Any]:
        if not KEY_ID_RE.fullmatch(key_id):
            raise KeyNotFoundError("chave não encontrada")
        now = _now()
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, name, created_at, rotated_at, revoked_at, last_used_at FROM api_keys WHERE id = %s",
                        (key_id,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise KeyNotFoundError("chave não encontrada")
                    revoked_at = row[4] or now
                    if row[4] is None:
                        cur.execute("UPDATE api_keys SET revoked_at = %s WHERE id = %s", (now, key_id))
                    scopes = self._scopes_for(cur, key_id)
                conn.commit()
        except KeyNotFoundError:
            raise
        except Exception as exc:
            raise KeyStoreError("falha ao revogar chave") from exc
        view = {
            "id": row[0],
            "name": row[1] or "",
            "scopes": scopes,
            "created_at": _iso(row[2]),
            "rotated_at": _iso(row[3]),
            "revoked_at": _iso(revoked_at),
            "last_used_at": _iso(row[5]) if len(row) > 5 else None,
        }
        audit_log("revoke", key_id=key_id, scopes=scopes, actor=actor)
        return view

    def delete(self, key_id: str, *, actor: str | None = None) -> None:
        if not KEY_ID_RE.fullmatch(key_id):
            raise KeyNotFoundError("chave não encontrada")
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    scopes = self._scopes_for(cur, key_id)
                    cur.execute("DELETE FROM api_keys WHERE id = %s", (key_id,))
                    deleted = cur.rowcount
                conn.commit()
        except Exception as exc:
            raise KeyStoreError("falha ao remover chave") from exc
        if not deleted:
            raise KeyNotFoundError("chave não encontrada")
        audit_log("delete", key_id=key_id, scopes=scopes, actor=actor)

    def authenticate(self, bearer: str) -> AuthenticatedKey | None:
        if not bearer:
            return None
        digest = sha256_hex(bearer)
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, revoked_at FROM api_keys WHERE key_hash = %s",
                        (digest,),
                    )
                    row = cur.fetchone()
                    if row is None:
                        return None
                    scopes = self._scopes_for(cur, row[0])
        except Exception as exc:
            raise KeyStoreError("repositório de chaves indisponível") from exc
        return AuthenticatedKey(id=row[0], scopes=tuple(scopes), revoked=row[1] is not None)

    def touch_last_used(self, key_id: str) -> None:
        if not KEY_ID_RE.fullmatch(key_id):
            return
        try:
            from telemetry import get_telemetry_store

            store = get_telemetry_store()
            touch = getattr(store, "touch_last_used", None)
            if callable(touch):
                touch(key_id)
                return
        except Exception:
            pass
        if not _should_touch_last_used(key_id):
            return
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE api_keys
                        SET last_used_at = now()
                        WHERE id = %s
                          AND revoked_at IS NULL
                          AND (last_used_at IS NULL OR last_used_at < now() - interval '5 seconds')
                        """,
                        (key_id,),
                    )
                conn.commit()
        except Exception:
            return


class KeyLimiter:
    """In-process rate and concurrency limits keyed by API key id."""

    def __init__(
        self,
        *,
        rate_per_min: int = DEFAULT_RATE_PER_MIN,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        mono=None,
    ) -> None:
        self.rate_per_min = max(1, int(rate_per_min))
        self.max_concurrency = max(1, int(max_concurrency))
        self.mono = mono or time.monotonic
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}
        self._inflight: dict[str, int] = {}

    def try_acquire(self, key_id: str) -> tuple[bool, int]:
        now = self.mono()
        with self._lock:
            inflight = self._inflight.get(key_id, 0)
            if inflight >= self.max_concurrency:
                return False, 1
            hits = self._hits.setdefault(key_id, deque())
            while hits and now - hits[0] > 60:
                hits.popleft()
            if len(hits) >= self.rate_per_min:
                retry = max(1, int(60 - (now - hits[0])) + 1)
                return False, retry
            hits.append(now)
            self._inflight[key_id] = inflight + 1
            return True, 0

    def release(self, key_id: str) -> None:
        with self._lock:
            current = self._inflight.get(key_id, 0)
            if current <= 1:
                self._inflight.pop(key_id, None)
            else:
                self._inflight[key_id] = current - 1


def limiter_from_env(env: dict[str, str] | None = None) -> KeyLimiter:
    source = os.environ if env is None else env
    try:
        rate = int((source.get("MCP_KEY_RATE_PER_MIN") or str(DEFAULT_RATE_PER_MIN)).strip())
    except ValueError:
        rate = DEFAULT_RATE_PER_MIN
    try:
        conc = int((source.get("MCP_KEY_MAX_CONCURRENCY") or str(DEFAULT_MAX_CONCURRENCY)).strip())
    except ValueError:
        conc = DEFAULT_MAX_CONCURRENCY
    return KeyLimiter(rate_per_min=rate if rate > 0 else DEFAULT_RATE_PER_MIN,
                      max_concurrency=conc if conc > 0 else DEFAULT_MAX_CONCURRENCY)


def default_keys_path() -> Path:
    raw = (os.getenv("MCP_API_KEYS_FILE") or "").strip()
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parent / "data" / "keys" / DEFAULT_KEYS_NAME


def keys_file_configured() -> bool:
    return bool((os.getenv("MCP_API_KEYS_FILE") or "").strip())


def build_key_store(*, create_file: bool = False) -> KeyStore | None:
    from db import storage_backend

    backend = storage_backend()
    if backend == "postgres":
        from db import require_database_url

        return PostgresKeyStore(require_database_url())
    path = default_keys_path()
    if keys_file_configured() or path.exists() or create_file:
        store = FileKeyStore(path)
        if create_file:
            store.ensure_file()
        return store
    return None
