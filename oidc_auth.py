"""Pluggable OIDC/SSO helper with fail-closed JWT checks and RBAC roles."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

KNOWN_ROLES = ("viewer", "editor", "scope_admin", "admin")
ROLE_RANK = {"viewer": 1, "editor": 2, "scope_admin": 3, "admin": 4}
JWKS_TTL_SECONDS = 300
JWKS_FAIL_TTL_SECONDS = 5
HTTP_TIMEOUT = 5


class OidcError(Exception):
    """OIDC configuration or token validation failed."""


class OidcConfigError(OidcError):
    """OIDC is enabled but required settings are missing or invalid."""


class OidcAuthError(OidcError):
    """Bearer is missing, invalid, or expired."""


class OidcRoleError(OidcError):
    """Token is valid but the role claim is missing or unknown."""


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None or not str(val).strip():
        return default
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def _http_json(url: str) -> Any:
    req = Request(url, method="GET", headers={"Accept": "application/json"})
    try:
        with urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            body = resp.read(1 << 20)
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise OidcAuthError("oidc endpoint unreachable") from exc
    try:
        return json.loads(body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise OidcAuthError("oidc endpoint returned invalid JSON") from exc


def read_oidc_client_secret() -> str:
    direct = (os.getenv("OIDC_CLIENT_SECRET") or "").strip()
    file_name = (os.getenv("OIDC_CLIENT_SECRET_FILE") or "").strip()
    if direct and file_name:
        raise OidcConfigError("Set only one of OIDC_CLIENT_SECRET or OIDC_CLIENT_SECRET_FILE.")
    if file_name:
        try:
            value = Path(file_name).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise OidcConfigError(
                f"Cannot read OIDC_CLIENT_SECRET_FILE {file_name!r}: {exc.strerror}"
            ) from exc
        if not value:
            raise OidcConfigError(f"OIDC_CLIENT_SECRET_FILE {file_name!r} is empty.")
        return value
    return direct


def looks_like_jwt(token: str) -> bool:
    parts = token.split(".")
    return len(parts) == 3 and all(parts)


def scope_covers(granted: list[str] | tuple[str, ...], domain: str) -> bool:
    for item in granted:
        if domain == item or domain.startswith(item + "."):
            return True
    return False


def parse_role_claim(raw: Any) -> str:
    values: list[str] = []
    if isinstance(raw, str) and raw.strip():
        values = [part.strip() for part in raw.replace(",", " ").split() if part.strip()]
    elif isinstance(raw, (list, tuple)):
        values = [str(part).strip() for part in raw if str(part).strip()]
    known = [value for value in values if value in ROLE_RANK]
    unknown = [value for value in values if value not in ROLE_RANK]
    if unknown or not known:
        raise OidcRoleError("unknown or missing role")
    return max(known, key=lambda role: ROLE_RANK[role])


def parse_scope_claim(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [part.strip() for part in raw.replace(",", " ").split() if part.strip()]
    elif isinstance(raw, (list, tuple)):
        items = [str(part).strip() for part in raw if str(part).strip()]
    else:
        raise OidcRoleError("invalid scope claim")
    return items


@dataclass(frozen=True)
class Principal:
    role: str
    scopes: tuple[str, ...] = ()
    subject: str = ""
    auth: str = "oidc"

    def has_role(self, minimum: str) -> bool:
        return ROLE_RANK.get(self.role, 0) >= ROLE_RANK.get(minimum, 99)

    def allows_scope(self, domain: str) -> bool:
        if self.role == "admin":
            return True
        if not self.scopes:
            return False
        return scope_covers(self.scopes, domain)

    def allows_all_scopes(self, domains: list[str]) -> bool:
        return all(self.allows_scope(domain) for domain in domains)

    @classmethod
    def local_admin(cls, auth: str = "open-loopback") -> Principal:
        return cls(role="admin", scopes=(), subject="local-admin", auth=auth)


@dataclass
class OidcConfig:
    enabled: bool = False
    issuer: str = ""
    audience: str = ""
    client_id: str = ""
    client_secret: str = ""
    jwks_url: str = ""
    authorize_url: str = ""
    token_url: str = ""
    role_claim: str = "role"
    scope_claim: str = "scopes"
    redirect_url: str = ""
    _jwks: dict[str, Any] = field(default_factory=dict, repr=False)
    _jwks_loaded_at: float = 0.0
    _jwks_fail_until: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _fetch_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def from_env(cls, *, public_url: str = "", audience: str | None = None) -> OidcConfig:
        issuer = (os.getenv("OIDC_ISSUER") or "").strip().rstrip("/")
        enabled_flag = _parse_bool(os.getenv("OIDC_ENABLED"), default=False)
        enabled = enabled_flag or bool(issuer)
        resolved_audience = (audience or "").strip() or (os.getenv("OIDC_AUDIENCE") or "").strip()
        client_id = (os.getenv("OIDC_CLIENT_ID") or "").strip()
        if not resolved_audience:
            resolved_audience = client_id
        audience = resolved_audience
        cfg = cls(
            enabled=enabled,
            issuer=issuer,
            audience=audience,
            client_id=client_id or audience,
            client_secret=read_oidc_client_secret(),
            jwks_url=(os.getenv("OIDC_JWKS_URL") or "").strip(),
            authorize_url=(os.getenv("OIDC_AUTHORIZE_URL") or "").strip(),
            token_url=(os.getenv("OIDC_TOKEN_URL") or "").strip(),
            role_claim=(os.getenv("OIDC_ROLE_CLAIM") or "role").strip() or "role",
            scope_claim=(os.getenv("OIDC_SCOPE_CLAIM") or "scopes").strip() or "scopes",
            redirect_url=((public_url or "").rstrip("/") + "/oidc/callback") if public_url else "",
        )
        if not enabled:
            return cfg
        if not cfg.issuer:
            raise OidcConfigError("OIDC_ISSUER is required when OIDC is enabled.")
        if not cfg.audience:
            raise OidcConfigError("OIDC_AUDIENCE or OIDC_CLIENT_ID is required when OIDC is enabled.")
        if not cfg.jwks_url:
            cfg.jwks_url = cfg._discover_jwks_url()
        if not cfg.jwks_url:
            raise OidcConfigError("OIDC_JWKS_URL is required when discovery is unavailable.")
        return cfg

    @classmethod
    def from_mcp_env(cls) -> OidcConfig:
        issuer = (os.getenv("OIDC_ISSUER") or "").strip().rstrip("/")
        enabled_flag = _parse_bool(os.getenv("OIDC_ENABLED"), default=False)
        enabled = enabled_flag or bool(issuer)
        if not enabled:
            return cls.from_env()
        mcp_audience = (os.getenv("OIDC_MCP_AUDIENCE") or "").strip()
        if not mcp_audience:
            raise OidcConfigError("OIDC_MCP_AUDIENCE is required when OIDC is enabled for MCP.")
        management = {
            (os.getenv("OIDC_AUDIENCE") or "").strip(),
            (os.getenv("OIDC_CLIENT_ID") or "").strip(),
        }
        management.discard("")
        if mcp_audience in management:
            raise OidcConfigError(
                "OIDC_MCP_AUDIENCE must differ from the management OIDC audience."
            )
        return cls.from_env(audience=mcp_audience)

    def _discover_jwks_url(self) -> str:
        well_known = self.issuer.rstrip("/") + "/.well-known/openid-configuration"
        try:
            meta = _http_json(well_known)
        except OidcError:
            return ""
        if not isinstance(meta, dict):
            return ""
        jwks = str(meta.get("jwks_uri") or "").strip()
        if not self.authorize_url:
            self.authorize_url = str(meta.get("authorization_endpoint") or "").strip()
        if not self.token_url:
            self.token_url = str(meta.get("token_endpoint") or "").strip()
        discovered_issuer = str(meta.get("issuer") or "").strip().rstrip("/")
        if discovered_issuer and discovered_issuer != self.issuer:
            raise OidcConfigError("OIDC discovery issuer does not match OIDC_ISSUER.")
        return jwks

    def _cached_jwks(self, *, allow_stale: bool) -> dict[str, Any] | None:
        now = time.monotonic()
        if not self._jwks:
            return None
        age = now - self._jwks_loaded_at
        if age < JWKS_TTL_SECONDS or allow_stale:
            return self._jwks
        return None

    def jwks(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            fresh = self._cached_jwks(allow_stale=False)
            if fresh is not None:
                return fresh
            if now < self._jwks_fail_until:
                stale = self._cached_jwks(allow_stale=True)
                if stale is not None:
                    return stale
                raise OidcAuthError("jwks unavailable")
        with self._fetch_lock:
            now = time.monotonic()
            with self._lock:
                fresh = self._cached_jwks(allow_stale=False)
                if fresh is not None:
                    return fresh
                if now < self._jwks_fail_until:
                    stale = self._cached_jwks(allow_stale=True)
                    if stale is not None:
                        return stale
                    raise OidcAuthError("jwks unavailable")
            try:
                payload = _http_json(self.jwks_url)
                if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
                    raise OidcAuthError("jwks document is invalid")
            except OidcError:
                with self._lock:
                    self._jwks_fail_until = time.monotonic() + JWKS_FAIL_TTL_SECONDS
                    stale = self._cached_jwks(allow_stale=True)
                    if stale is not None:
                        return stale
                raise
            with self._lock:
                self._jwks = payload
                self._jwks_loaded_at = time.monotonic()
                self._jwks_fail_until = 0.0
                return self._jwks

    async def ensure_jwks(self) -> dict[str, Any]:
        return await asyncio.to_thread(self.jwks)

    def verify(self, token: str) -> Principal:
        if not self.enabled:
            raise OidcConfigError("OIDC is not enabled.")
        if not token or not looks_like_jwt(token):
            raise OidcAuthError("invalid token")
        try:
            import jwt
        except ImportError as exc:  # pragma: no cover
            raise OidcConfigError("PyJWT is required for OIDC.") from exc

        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:
            raise OidcAuthError("invalid token") from exc
        kid = header.get("kid")
        jwks = self.jwks()
        keys = jwks.get("keys") or []
        selected = None
        if kid:
            for item in keys:
                if isinstance(item, dict) and item.get("kid") == kid:
                    selected = item
                    break
        elif len(keys) == 1 and isinstance(keys[0], dict):
            selected = keys[0]
        if selected is None:
            raise OidcAuthError("unknown signing key")
        try:
            from jwt.algorithms import ECAlgorithm, RSAAlgorithm

            kty = str(selected.get("kty") or "")
            if kty == "RSA":
                key = RSAAlgorithm.from_jwk(json.dumps(selected))
                algorithms = ["RS256", "RS384", "RS512"]
            elif kty == "EC":
                key = ECAlgorithm.from_jwk(json.dumps(selected))
                algorithms = ["ES256", "ES384", "ES512"]
            else:
                raise OidcAuthError("unsupported signing key")
            claims = jwt.decode(
                token,
                key=key,
                algorithms=algorithms,
                audience=self.audience,
                issuer=self.issuer,
                options={"require": ["exp", "iss", "aud"]},
            )
        except OidcError:
            raise
        except Exception as exc:
            raise OidcAuthError("invalid or expired token") from exc
        if not isinstance(claims, dict):
            raise OidcAuthError("invalid token")
        role = parse_role_claim(_claim_value(claims, self.role_claim))
        scopes = parse_scope_claim(_claim_value(claims, self.scope_claim))
        if role != "admin" and not scopes:
            raise OidcRoleError("scope claim is required for non-admin roles")
        subject = str(claims.get("sub") or "").strip()
        if not subject:
            raise OidcAuthError("invalid token")
        return Principal(role=role, scopes=tuple(scopes), subject=subject, auth="oidc")


def _claim_value(claims: dict[str, Any], name: str) -> Any:
    if name in claims:
        return claims[name]
    # Nested claim path: realm_access.roles
    current: Any = claims
    for part in name.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current

