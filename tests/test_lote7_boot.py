from __future__ import annotations

import os
import stat
from pathlib import Path

from db import load_env_file

ROOT = Path(__file__).resolve().parents[1]


def test_load_env_file_keeps_json_and_does_not_override(tmp_path: Path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "# comment",
                'MCP_DOMAIN_TOKENS_JSON={"notas":"REPLACE_WITH_STRONG_NOTAS_TOKEN"}',
                "ADMIN_HOST=127.0.0.1",
                'QUOTED_JSON=\'{"notas":"token-value"}\'',
                "export SHOULD_SKIP=1",
                "",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("MCP_DOMAIN_TOKENS_JSON", raising=False)
    monkeypatch.setenv("ADMIN_HOST", "localhost")
    monkeypatch.delenv("QUOTED_JSON", raising=False)
    load_env_file(env_file)
    assert os.environ["MCP_DOMAIN_TOKENS_JSON"] == '{"notas":"REPLACE_WITH_STRONG_NOTAS_TOKEN"}'
    assert os.environ["ADMIN_HOST"] == "localhost"
    assert os.environ["QUOTED_JSON"] == '{"notas":"token-value"}'
    assert os.environ["SHOULD_SKIP"] == "1"


def test_apply_roles_script_is_present_and_executable() -> None:
    script = ROOT / "deploy" / "sql" / "apply-roles.sh"
    roles = ROOT / "deploy" / "sql" / "roles.sql"
    assert script.is_file()
    assert roles.is_file()
    mode = script.stat().st_mode
    assert mode & stat.S_IXUSR
    text = script.read_text(encoding="utf-8")
    assert "REPLACE_WITH_OWNER_DB_PASSWORD" in text
    assert "psql" in text
    assert "Does not need host psql" in text


def test_prod_compose_applies_roles_before_migrate() -> None:
    compose = (ROOT / "deploy" / "compose" / "compose.prod.yaml").read_text(encoding="utf-8")
    assert "zidsvault-roles:" in compose
    assert "zidsvault-grants:" in compose
    assert "apply-roles.sh" in compose
    migrate_idx = compose.index("zidsvault-migrate:")
    roles_idx = compose.index("zidsvault-roles:")
    grants_idx = compose.index("zidsvault-grants:")
    assert roles_idx < migrate_idx < grants_idx
    assert "5432:5432" not in compose


def test_local_compose_admin_is_opt_in_profile() -> None:
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    assert 'profiles: ["admin"]' in compose
    assert "ADMIN_HOST: \"0.0.0.0\"" in compose
