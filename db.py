"""Database URL, backend selection, and Postgres readiness checks."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from storage import FileSystemDocumentStore


def load_env_file(path: Path) -> None:
    """Load KEY=VALUE pairs from a .env file without overriding the process environment.

    Values are not shell-expanded, so JSON such as MCP_DOMAIN_TOKENS_JSON keeps
    its quotes and braces. Surrounding matching quotes on the whole value are
    stripped. Missing or unreadable files are ignored.
    """
    if not path.is_file():
        return
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.lower().startswith("export "):
            key = key[7:].strip()
        if not key or not key.replace("_", "").isalnum() or key[0].isdigit() or key in os.environ:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        os.environ[key] = value


def default_env_file() -> Path:
    """Prefer cwd .env when present; otherwise the file next to this module.

    Installed console scripts live under site-packages, so resolving only
    ``__file__`` misses the repo ``.env``. Checkout ``python server.py`` /
    ``python admin.py`` still finds the module-directory file when cwd has none.
    """
    cwd_env = Path.cwd() / ".env"
    if cwd_env.is_file():
        return cwd_env
    return Path(__file__).resolve().parent / ".env"


def _parse_backend(raw: str | None) -> str:
    value = (raw or "filesystem").strip().lower() or "filesystem"
    if value not in {"filesystem", "postgres"}:
        raise ValueError("STORAGE_BACKEND must be filesystem or postgres.")
    return value


def storage_backend() -> str:
    return _parse_backend(os.getenv("STORAGE_BACKEND"))


def read_database_url() -> str:
    direct = (os.getenv("DATABASE_URL") or "").strip()
    file_name = (os.getenv("DATABASE_URL_FILE") or "").strip()
    if direct and file_name:
        raise ValueError("Set only one of DATABASE_URL or DATABASE_URL_FILE.")
    if file_name:
        try:
            value = Path(file_name).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"Cannot read DATABASE_URL_FILE {file_name!r}: {exc.strerror}") from exc
        if not value:
            raise ValueError(f"DATABASE_URL_FILE {file_name!r} is empty.")
        return value
    return direct


def require_database_url() -> str:
    url = read_database_url()
    if not url:
        raise ValueError("STORAGE_BACKEND=postgres requires DATABASE_URL or DATABASE_URL_FILE.")
    return url


def migration_files() -> list[Path]:
    root = Path(__file__).resolve().parent / "migrations"
    files = sorted(path for path in root.glob("*.sql") if path.is_file())
    if not files:
        raise FileNotFoundError(f"No SQL migrations found in {root}")
    return files


def expected_migration_versions() -> list[str]:
    return [path.stem for path in migration_files()]


def connect(database_url: str | None = None):
    import psycopg

    url = database_url or require_database_url()
    return psycopg.connect(url)


def applied_migrations(conn) -> list[str]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT EXISTS (
                SELECT 1
                FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = 'schema_migrations'
            )
            """
        )
        exists = bool(cur.fetchone()[0])
        if not exists:
            return []
        cur.execute("SELECT version FROM schema_migrations ORDER BY version")
        return [row[0] for row in cur.fetchall()]


def postgres_ready(database_url: str | None = None) -> dict[str, Any]:
    """Fail-closed readiness: connectivity, ltree, and applied migrations."""
    result: dict[str, Any] = {
        "database": False,
        "migrations": False,
        "ltree": False,
        "pending": [],
    }
    try:
        url = database_url or require_database_url()
    except ValueError as exc:
        result["error"] = str(exc)
        return result

    try:
        with connect(url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
            result["database"] = True
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM pg_extension WHERE extname = 'ltree'")
                result["ltree"] = cur.fetchone() is not None
            applied = set(applied_migrations(conn))
            expected = expected_migration_versions()
            pending = [version for version in expected if version not in applied]
            result["pending"] = pending
            result["migrations"] = result["ltree"] and not pending
    except Exception as exc:  # noqa: BLE001 - readiness must fail closed
        result["error"] = str(exc)
        result["database"] = False
        result["migrations"] = False
    return result


def build_document_store(vault_dir: Path, *, versions_dir: Path | None = None):
    backend = storage_backend()
    if backend == "filesystem":
        return FileSystemDocumentStore(vault_dir, versions_dir=versions_dir)
    from postgres_store import PostgresDocumentStore

    return PostgresDocumentStore(require_database_url(), vault_dir=vault_dir)
