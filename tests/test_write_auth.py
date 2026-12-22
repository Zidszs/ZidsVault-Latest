from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

from server import hash_token
from write_auth import AuthContext, WriteAuthStore


def _store(
    tmp_path: Path, *, kill: bool, expires_delta: timedelta, revoked: bool = False
) -> tuple[WriteAuthStore, str]:
    tokens = tmp_path / "write-tokens.json"
    kill_file = tmp_path / "write-kill.json"
    bearer = "write-token-value-0003"
    now = datetime.now().astimezone().replace(microsecond=0)
    rec = {
        "id": "wrt1deadbeef",
        "domain": "alpha",
        "hash": hash_token(bearer),
        "created_at": now.isoformat(),
        "expires_at": (now + expires_delta).isoformat(),
    }
    if revoked:
        rec["revoked_at"] = now.isoformat()
    tokens.write_text(json.dumps({"version": 1, "tokens": [rec]}), encoding="utf-8")
    kill_file.write_text(json.dumps({"version": 1, "kill_switch": kill}), encoding="utf-8")
    store = WriteAuthStore(str(tokens), str(kill_file), None, str(tmp_path / "versions"))
    return store, bearer


def test_kill_switch_refuses_writes(tmp_path: Path) -> None:
    store, bearer = _store(tmp_path, kill=True, expires_delta=timedelta(days=1))
    decision = store.require_write(
        AuthContext(domain="alpha", bearer=bearer, kind="write-token"),
        "update_memory",
        "Contextos/nota.md",
        "texto",
        {},
    )
    assert decision.ok is False
    assert "kill switch" in (decision.error or "")


def test_expired_and_revoked_write_tokens_are_invalid(tmp_path: Path) -> None:
    expired_dir = tmp_path / "expired"
    expired_dir.mkdir()
    store, bearer = _store(expired_dir, kill=False, expires_delta=timedelta(days=-1))
    assert store.session_write_token(bearer, "alpha") is None

    revoked_dir = tmp_path / "revoked"
    revoked_dir.mkdir()
    store, bearer = _store(revoked_dir, kill=False, expires_delta=timedelta(days=1), revoked=True)
    decision = store.require_write(
        AuthContext(domain="alpha", bearer=bearer, kind="write-token"),
        "add_memory",
        "Contextos/nova.md",
        "texto",
        {},
    )
    assert decision.ok is False


def test_valid_write_token_is_accepted(tmp_path: Path) -> None:
    store, bearer = _store(tmp_path, kill=False, expires_delta=timedelta(days=1))
    decision = store.require_write(
        AuthContext(domain="alpha", bearer=bearer, kind="write-token"),
        "add_memory",
        "Contextos/nova.md",
        "texto",
        {},
    )
    assert decision.ok is True
    assert decision.token_id == "wrt1deadbeef"
