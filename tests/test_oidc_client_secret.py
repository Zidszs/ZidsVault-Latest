from __future__ import annotations

from pathlib import Path

import pytest

from oidc_auth import OidcConfig, OidcConfigError, read_oidc_client_secret


def _oidc_env(monkeypatch) -> None:
    monkeypatch.setenv("OIDC_ENABLED", "true")
    monkeypatch.setenv("OIDC_ISSUER", "https://idp.example.local")
    monkeypatch.setenv("OIDC_AUDIENCE", "zidsvault-admin")
    monkeypatch.setenv("OIDC_CLIENT_ID", "zidsvault-admin")
    monkeypatch.setenv("OIDC_JWKS_URL", "https://idp.example.local/jwks")
    monkeypatch.delenv("OIDC_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("OIDC_CLIENT_SECRET_FILE", raising=False)


def test_oidc_client_secret_compat(monkeypatch) -> None:
    _oidc_env(monkeypatch)
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "  REPLACE_WITH_OIDC_CLIENT_SECRET  ")
    assert read_oidc_client_secret() == "REPLACE_WITH_OIDC_CLIENT_SECRET"
    cfg = OidcConfig.from_env()
    assert cfg.client_secret == "REPLACE_WITH_OIDC_CLIENT_SECRET"


def test_oidc_client_secret_file(tmp_path: Path, monkeypatch) -> None:
    _oidc_env(monkeypatch)
    secret_file = tmp_path / "oidc_client_secret"
    secret_file.write_text("  REPLACE_WITH_OIDC_CLIENT_SECRET\n", encoding="utf-8")
    monkeypatch.setenv("OIDC_CLIENT_SECRET_FILE", str(secret_file))
    assert read_oidc_client_secret() == "REPLACE_WITH_OIDC_CLIENT_SECRET"
    cfg = OidcConfig.from_env()
    assert cfg.client_secret == "REPLACE_WITH_OIDC_CLIENT_SECRET"


def test_oidc_client_secret_file_missing(tmp_path: Path, monkeypatch) -> None:
    _oidc_env(monkeypatch)
    missing = tmp_path / "missing-oidc-secret"
    monkeypatch.setenv("OIDC_CLIENT_SECRET_FILE", str(missing))
    with pytest.raises(OidcConfigError, match="Cannot read OIDC_CLIENT_SECRET_FILE"):
        read_oidc_client_secret()
    with pytest.raises(OidcConfigError, match="Cannot read OIDC_CLIENT_SECRET_FILE"):
        OidcConfig.from_env()


def test_oidc_client_secret_file_empty(tmp_path: Path, monkeypatch) -> None:
    _oidc_env(monkeypatch)
    secret_file = tmp_path / "empty-oidc-secret"
    secret_file.write_text(" \n", encoding="utf-8")
    monkeypatch.setenv("OIDC_CLIENT_SECRET_FILE", str(secret_file))
    with pytest.raises(OidcConfigError, match="is empty"):
        read_oidc_client_secret()


def test_oidc_client_secret_and_file_are_exclusive(tmp_path: Path, monkeypatch) -> None:
    _oidc_env(monkeypatch)
    secret_file = tmp_path / "oidc_client_secret"
    secret_file.write_text("REPLACE_WITH_OIDC_CLIENT_SECRET\n", encoding="utf-8")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "REPLACE_WITH_OIDC_CLIENT_SECRET")
    monkeypatch.setenv("OIDC_CLIENT_SECRET_FILE", str(secret_file))
    with pytest.raises(OidcConfigError, match="Set only one of OIDC_CLIENT_SECRET"):
        read_oidc_client_secret()
    with pytest.raises(OidcConfigError, match="Set only one of OIDC_CLIENT_SECRET"):
        OidcConfig.from_env()
