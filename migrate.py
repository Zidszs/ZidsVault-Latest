"""Apply versioned SQL migrations. The MCP server never runs DDL on boot."""

from __future__ import annotations

import argparse
import sys

from db import (
    applied_migrations,
    connect,
    default_env_file,
    expected_migration_versions,
    load_env_file,
    migration_files,
    require_database_url,
)

BOOTSTRAP_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


def apply_migrations(database_url: str) -> list[str]:
    applied_now: list[str] = []
    with connect(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(BOOTSTRAP_SQL)
        conn.commit()
        already = set(applied_migrations(conn))
        for path in migration_files():
            version = path.stem
            if version in already:
                continue
            sql = path.read_text(encoding="utf-8")
            with conn.cursor() as cur:
                cur.execute(sql)
                cur.execute(
                    "INSERT INTO schema_migrations (version) VALUES (%s)",
                    (version,),
                )
            conn.commit()
            applied_now.append(version)
    return applied_now


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply ZidsVault SQL migrations.")
    parser.add_argument(
        "--database-url",
        default="",
        help="Postgres URL. Defaults to DATABASE_URL or DATABASE_URL_FILE.",
    )
    args = parser.parse_args(argv)
    load_env_file(default_env_file())
    try:
        url = (args.database_url or "").strip() or require_database_url()
        applied = apply_migrations(url)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"migrate failed: {exc}\n")
        return 1
    expected = expected_migration_versions()
    if applied:
        sys.stdout.write("applied: " + ", ".join(applied) + "\n")
    else:
        sys.stdout.write("already up to date: " + ", ".join(expected) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
