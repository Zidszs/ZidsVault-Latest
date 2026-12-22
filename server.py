"""Multi-scope isolated MCP server for an Obsidian Markdown vault.

Exposes REA-Mode + local RAG tools over:
- Streamable HTTP: /d/{scope}/mcp
- Streamable HTTP: /mcp  (multi-domain; API key or OIDC; tools require `domain`)
- SSE:             /d/{scope}/sse  (with /d/{scope}/messages/)
- Liveness:        GET /healthz
- Readiness:       GET /readyz
- Compatibility:   GET /health
- Optional stdio:  MCP_TRANSPORT=stdio (scoped to MCP_DEFAULT_DOMAIN)

Security guarantees:
- On `/d/{scope}/mcp` tools do NOT accept a `scope`/`domain` parameter; the LLM cannot switch scopes.
- On `/mcp`, tools require `domain`, validated against the session credential.
- Unauthorized `/mcp` domains are blocked without leaking existence.
- Scope ids are `segment` or `segment.segment` ([A-Za-z0-9_-]); `_template` is blocked.
- Filesystem access goes through DocumentStore with a strict path jail.
- Authentication fails closed unless tokens or an explicit dev bypass are configured.
- Domain tokens are stored and compared as SHA-256 hex. Bearer values are never logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import hmac
import json
import os
import re
import signal
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from mcp.server.fastmcp import FastMCP
from mcp.server.sse import SseServerTransport
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import Receive, Scope, Send

import write_auth
from api_keys import (
    AuthenticatedKey,
    KeyStore,
    KeyStoreError,
    build_key_store,
    keys_file_configured,
    limiter_from_env,
)
from db import build_document_store as build_backend_store
from db import default_env_file, load_env_file, postgres_ready, storage_backend
from oidc_auth import OidcAuthError, OidcConfig, OidcConfigError, OidcRoleError, looks_like_jwt
from storage import (
    DocumentStore,
    ForbiddenScopeError,
    InvalidScopeError,
    KnowledgeHit,
    PathSecurityError,
    ScopeNotFoundError,
    make_snippet_with_meta,
    tokenize,
    validate_scope_id,
)
from telemetry import PREAUTH_STATUSES, record_call, reset_telemetry_store, tool_from_jsonrpc

DOMAIN_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{16,256}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
TOKEN_PLACEHOLDER_PREFIX = "REPLACE_WITH_"

MCP_REQUEST_MAX_BYTES = 1 << 20
ROUTE_MCP_RE = re.compile(r"^/d/([^/]+)/mcp/?$")
ROUTE_SSE_RE = re.compile(r"^/d/([^/]+)/sse/?$")
ROUTE_MESSAGES_RE = re.compile(r"^/d/([^/]+)/messages/?$")
ROUTE_MULTI_MCP_RE = re.compile(r"^/mcp/?$")

WRITE_TOOL_NAMES = frozenset(
    {"add_memory", "replace_memory_content", "update_memory", "delete_memory"}
)
JSONRPC_UNAUTHORIZED = -32001
JSONRPC_FORBIDDEN = -32003
JSONRPC_RATE_LIMITED = -32029
JSONRPC_INVALID_PARAMS = -32602

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("OpenAI/API secret key (sk-...)", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
]


class SecretLeakError(ValueError):
    """Raised when content contains a raw secret pattern."""


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None or not val.strip():
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _read_env_or_file(name: str) -> str:
    direct = (os.getenv(name) or "").strip()
    file_name = (os.getenv(f"{name}_FILE") or "").strip()
    if direct and file_name:
        raise ValueError(f"Set only one of {name} or {name}_FILE.")
    if file_name:
        try:
            value = Path(file_name).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError(f"Cannot read {name}_FILE {file_name!r}: {exc.strerror}") from exc
        if not value:
            raise ValueError(f"{name}_FILE {file_name!r} is empty.")
        return value
    return direct


def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _token_without_sha256_prefix(value: str) -> str:
    raw = value.strip()
    if raw.lower().startswith("sha256:"):
        return raw[7:].strip()
    return raw


def is_placeholder_token(value: str) -> bool:
    """True when the configured token is still an example REPLACE_WITH_* placeholder."""
    return _token_without_sha256_prefix(value).startswith(TOKEN_PLACEHOLDER_PREFIX)


def normalize_stored_token(value: str, *, label: str) -> str:
    """Accept a SHA-256 hex digest, optional sha256: prefix, or a plaintext token to hash.

    Values matching REPLACE_WITH_* are example placeholders and are refused (fail-closed).
    """
    raw = value.strip()
    if is_placeholder_token(raw):
        raise ValueError(
            f"{label} still uses a REPLACE_WITH_* placeholder. "
            "Replace it with a generated token or SHA-256 hex."
        )
    raw = _token_without_sha256_prefix(raw)
    if SHA256_HEX_RE.fullmatch(raw):
        return raw.lower()
    if not DOMAIN_TOKEN_RE.fullmatch(raw):
        raise ValueError(f"Invalid token format for {label} (16-256 chars, no spaces, or SHA-256 hex).")
    return hash_token(raw)


def token_log_id(bearer: str | None) -> str:
    if not bearer:
        return "-"
    return hash_token(bearer)[:8]


def _default_vault_dir() -> Path:
    env_val = os.getenv("RAG_MEMORY_VAULT_DIR") or os.getenv("VAULT_DIR")
    if env_val and env_val.strip():
        return Path(env_val.strip())
    local_candidate = Path(__file__).resolve().parent / "vault"
    if local_candidate.exists():
        return local_candidate
    return Path("/vault")


def _vault_is_readonly(vault_dir: Path) -> bool:
    try:
        return bool(os.statvfs(vault_dir).f_flag & os.ST_RDONLY)
    except OSError as exc:
        raise ValueError(f"Cannot stat vault {str(vault_dir)!r}: {exc.strerror}") from exc


@dataclass(frozen=True)
class ServerConfig:
    vault_dir: Path
    domain_token_hashes: dict[str, str] = field(default_factory=dict)
    auth_token_hash: str | None = None
    allow_unauthenticated: bool = False
    allow_default_route: bool = False
    default_domain: str = ""
    allowed_hosts: list[str] = field(default_factory=list)
    read_only: bool = False
    api_keys_enabled: bool = False
    oidc_enabled: bool = False

    @classmethod
    def from_env(cls) -> ServerConfig:
        vault_dir = _default_vault_dir()
        if not vault_dir.is_dir():
            raise ValueError(f"Vault directory does not exist: {vault_dir}")
        dominios = vault_dir / "Dominios"
        if not dominios.is_dir():
            raise ValueError(f"Vault is missing Dominios/: {dominios}")

        raw_tokens_json = (os.getenv("MCP_DOMAIN_TOKENS_JSON") or "").strip()
        tokens_file = (os.getenv("MCP_DOMAIN_TOKENS_FILE") or "").strip()
        if tokens_file:
            if raw_tokens_json:
                raise ValueError("Set only one of MCP_DOMAIN_TOKENS_FILE or MCP_DOMAIN_TOKENS_JSON.")
            try:
                raw_tokens_json = Path(tokens_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise ValueError(f"Cannot read MCP_DOMAIN_TOKENS_FILE {tokens_file!r}: {exc.strerror}") from exc
            if not raw_tokens_json:
                raise ValueError(f"MCP_DOMAIN_TOKENS_FILE {tokens_file!r} is empty.")

        domain_token_hashes: dict[str, str] = {}
        if raw_tokens_json:
            try:
                parsed = json.loads(raw_tokens_json)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid MCP_DOMAIN_TOKENS_JSON: {exc}") from exc
            if not isinstance(parsed, dict):
                raise ValueError("MCP_DOMAIN_TOKENS_JSON must be a JSON object mapping scope -> token.")
            for key, value in parsed.items():
                if not isinstance(key, str) or not isinstance(value, str) or not value.strip():
                    raise ValueError(
                        "MCP_DOMAIN_TOKENS_JSON entries must map non-empty scope names to non-empty string tokens "
                        f"(got key={key!r})."
                    )
                try:
                    validate_scope_id(key)
                except (InvalidScopeError, ForbiddenScopeError) as exc:
                    raise ValueError(f"Invalid or reserved scope in MCP_DOMAIN_TOKENS_JSON: {key!r}") from exc
                domain_token_hashes[key] = normalize_stored_token(value, label=f"scope {key!r}")

        auth_token_raw = _read_env_or_file("MCP_AUTH_TOKEN")
        auth_token_hash = normalize_stored_token(auth_token_raw, label="MCP_AUTH_TOKEN") if auth_token_raw else None

        allow_unauthenticated = _parse_bool(os.getenv("MCP_ALLOW_UNAUTHENTICATED"), default=False)
        allow_default_route = _parse_bool(os.getenv("MCP_ALLOW_DEFAULT_ROUTE"), default=False)
        default_domain = (os.getenv("MCP_DEFAULT_DOMAIN") or "").strip()
        read_only = _parse_bool(os.getenv("MCP_READ_ONLY"), default=False)

        if allow_unauthenticated and (domain_token_hashes or auth_token_hash):
            raise ValueError(
                "MCP_ALLOW_UNAUTHENTICATED=true cannot be combined with domain tokens or MCP_AUTH_TOKEN."
            )
        if domain_token_hashes and auth_token_hash:
            raise ValueError("Set only one of MCP_DOMAIN_TOKENS_JSON/FILE or MCP_AUTH_TOKEN.")
        if allow_default_route and not default_domain:
            raise ValueError("MCP_ALLOW_DEFAULT_ROUTE=true requires MCP_DEFAULT_DOMAIN.")
        if default_domain:
            try:
                validate_scope_id(default_domain)
            except (InvalidScopeError, ForbiddenScopeError) as exc:
                raise ValueError(f"Invalid MCP_DEFAULT_DOMAIN: {default_domain!r}") from exc

        if read_only and storage_backend() == "filesystem" and not _vault_is_readonly(vault_dir):
            raise ValueError("MCP_READ_ONLY=true requires the vault to be mounted read-only (:ro).")
        if storage_backend() == "postgres":
            from db import require_database_url

            require_database_url()

        try:
            oidc = OidcConfig.from_mcp_env()
        except OidcConfigError as exc:
            raise ValueError(str(exc)) from exc
        api_keys_enabled = storage_backend() == "postgres" or bool((os.getenv("MCP_API_KEYS_FILE") or "").strip())

        raw_hosts = (os.getenv("MCP_ALLOWED_HOSTS") or "").strip()
        allowed_hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()] if raw_hosts else []

        return cls(
            vault_dir=vault_dir,
            domain_token_hashes=domain_token_hashes,
            auth_token_hash=auth_token_hash,
            allow_unauthenticated=allow_unauthenticated,
            allow_default_route=allow_default_route,
            default_domain=default_domain,
            allowed_hosts=allowed_hosts,
            read_only=read_only,
            api_keys_enabled=api_keys_enabled,
            oidc_enabled=oidc.enabled,
        )

    def transport_security_settings(self) -> TransportSecuritySettings:
        if self.allowed_hosts:
            return TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=self.allowed_hosts,
            )
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)

    def auth_configured(self) -> bool:
        if self.allow_unauthenticated or self.domain_token_hashes or self.auth_token_hash:
            return True
        if self.oidc_enabled:
            return True
        if _WRITE_STORE is not None:
            return True
        if self.api_keys_enabled and _KEY_STORE is not None and _KEY_STORE.has_active_keys():
            return True
        if self.api_keys_enabled and _KEY_STORE is not None:
            # Store is present: require a bearer even before the first key exists.
            return True
        return False

    def auth_mode(self) -> str:
        if self.domain_token_hashes:
            return "per-domain"
        if self.auth_token_hash:
            return "global-token"
        # Write-token store exige Bearer mesmo com MCP_ALLOW_UNAUTHENTICATED.
        # /readyz precisa anunciar o mesmo modo que a rota MCP aplica.
        if _WRITE_STORE is not None:
            return "write-token"
        if self.api_keys_enabled:
            return "api-key"
        if self.oidc_enabled:
            return "oidc"
        if self.allow_unauthenticated:
            return "unauthenticated-dev"
        return "fail-closed"

    def token_required(self) -> bool:
        return self.auth_mode() != "unauthenticated-dev"


_active_domain: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "rag_memory_active_domain", default=None
)
_active_config: contextvars.ContextVar[ServerConfig | None] = contextvars.ContextVar(
    "rag_memory_active_config", default=None
)
_active_auth: contextvars.ContextVar[write_auth.AuthContext | None] = contextvars.ContextVar(
    "rag_memory_active_auth", default=None
)
_active_store: contextvars.ContextVar[DocumentStore | None] = contextvars.ContextVar(
    "rag_memory_active_store", default=None
)
_telemetry_key_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "rag_memory_telemetry_key_id", default=None
)
_mcp_log_scope: contextvars.ContextVar[str] = contextvars.ContextVar(
    "rag_memory_mcp_log_scope", default="-"
)
_WRITE_STORE: write_auth.WriteAuthStore | None = None
_DOCUMENT_STORE: DocumentStore | None = None
_KEY_STORE: KeyStore | None = None
_KEY_LIMITER = limiter_from_env()
_OIDC: OidcConfig | None = None


def _get_config() -> ServerConfig:
    cfg = _active_config.get()
    if cfg is None:
        cfg = ServerConfig.from_env()
    return cfg


def _get_store() -> DocumentStore:
    store = _active_store.get()
    if store is not None:
        return store
    if _DOCUMENT_STORE is None:
        raise RuntimeError("Document store is not initialized.")
    return _DOCUMENT_STORE


def get_active_scope() -> str:
    domain = _active_domain.get()
    if not domain:
        raise RuntimeError("No active scope bound to the current MCP execution context.")
    return domain


def check_no_secrets(content: str) -> None:
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(content):
            raise SecretLeakError(
                f"Refused to write content: detected potential raw secret ({label}). "
                "Store only non-secret references or placeholders."
            )


def _tool_ok(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], isError=False)


def _tool_error(message: str) -> CallToolResult:
    text = message if str(message).startswith("Error:") else f"Error: {message}"
    return CallToolResult(content=[TextContent(type="text", text=text)], isError=True)


def _as_tool_result(value: str | CallToolResult) -> CallToolResult:
    if isinstance(value, CallToolResult):
        return value
    text = str(value)
    if text.startswith("Error:") or text.startswith("Refused:"):
        return _tool_error(text)
    return _tool_ok(text)


def _session_can_write() -> bool:
    cfg = _active_config.get()
    if cfg is not None and cfg.read_only:
        return False
    ctx = _active_auth.get()
    if ctx is None:
        return False
    if ctx.kind == "api-key":
        return False
    if ctx.kind == "oidc":
        return (ctx.role or "") in {"editor", "scope_admin", "admin"}
    store = _WRITE_STORE
    if store is None:
        return False
    domain = ctx.domain or (_active_domain.get() or "")
    if ctx.kind == "write-token" and not domain:
        return True
    if not domain:
        return False
    try:
        return store.session_write_token(ctx.bearer, domain) is not None
    except Exception:
        return False


def _scope_has_folder(scope: str, folder: str) -> bool:
    prefix = folder.rstrip("/") + "/"
    try:
        return any(path.startswith(prefix) for path in _get_store().list_notes(scope))
    except Exception:
        return False


def _empty_folder_note(scope: str, *, searched: str) -> str:
    if searched == "Contextos" and _scope_has_folder(scope, "Conhecimento"):
        return (
            " Note: this tool searches Contextos/ only. "
            "This domain has documents in Conhecimento/; use search_vault_knowledge."
        )
    if searched == "Conhecimento" and _scope_has_folder(scope, "Contextos"):
        return (
            " Note: this tool searches Conhecimento/ only. "
            "This domain has documents in Contextos/; use search_memories or list_memories."
        )
    return ""


def _session_allows_domain(domain: str) -> bool:
    ctx = _active_auth.get()
    cfg = _active_config.get()
    if ctx is None:
        return bool(cfg is not None and cfg.allow_unauthenticated)
    if ctx.kind == "api-key":
        return domain in ctx.scopes
    if ctx.kind == "oidc":
        if (ctx.role or "") == "admin":
            return True
        from oidc_auth import scope_covers

        return scope_covers(ctx.scopes, domain)
    if ctx.kind == "global-bearer":
        return True
    return domain == ctx.domain


def _authorized_existing_domains() -> list[str]:
    store = _get_store()
    names: list[str] = []
    try:
        scopes = store.list_scopes()
    except Exception:
        return []
    for item in scopes:
        name = item.name
        if name == "_template":
            continue
        if _session_allows_domain(name):
            names.append(name)
    return names


def _bind_multi_domain(domain: str) -> CallToolResult | str:
    raw = (domain or "").strip()
    if not raw:
        return _tool_error("domain is required on POST /mcp.")
    try:
        validate_scope_id(raw)
    except (InvalidScopeError, ForbiddenScopeError) as exc:
        return _tool_error(str(exc))
    if not _session_allows_domain(raw):
        ctx = _active_auth.get()
        _audit_multi_access(authctx=ctx, domain=raw, ok=False, reason="unauthorized")
        return _tool_error("domain is not authorized for this session.")
    if not _domain_exists(raw):
        return _tool_error("domain does not exist.")
    _active_domain.set(raw)
    ctx = _active_auth.get()
    if ctx is not None and ctx.domain != raw:
        _active_auth.set(
            write_auth.AuthContext(
                domain=raw,
                bearer=ctx.bearer,
                kind=ctx.kind,
                key_id=ctx.key_id,
                role=ctx.role,
                scopes=ctx.scopes,
                subject=ctx.subject,
            )
        )
    return raw


def _install_tool_list_filter(mcp: FastMCP) -> None:
    manager = mcp._tool_manager
    original = manager.list_tools

    def filtered() -> list[Any]:
        tools = original()
        if _session_can_write():
            return tools
        return [tool for tool in tools if tool.name not in WRITE_TOOL_NAMES]

    manager.list_tools = filtered  # type: ignore[method-assign]


def build_document_store(cfg: ServerConfig) -> DocumentStore:
    versions = (os.getenv("MCP_WRITE_VERSIONS_DIR") or "").strip()
    versions_dir = Path(versions) if versions else None
    return build_backend_store(cfg.vault_dir, versions_dir=versions_dir)


def _knowledge_hit_line(idx: int, hit: KnowledgeHit, query_tokens: list[str]) -> str:
    snippet, truncated = make_snippet_with_meta(hit.body, query_tokens)
    if hit.truncated:
        truncated = True
    flag = "true" if truncated else "false"
    return (
        f"{idx}. path: {hit.rel_path}\n"
        f"   truncated: {flag}\n"
        f"   § {hit.heading} (score={hit.score:.2f})\n"
        f"   {snippet}\n"
        f'   read_memory_path path="{hit.rel_path}"'
    )


def build_fastmcp(config: ServerConfig, *, multi_domain: bool = False) -> FastMCP:
    mcp = FastMCP(
        name="rag-memory",
        instructions=(
            "Scope-isolated Obsidian REA-Mode memory and local RAG server. "
            + (
                "POST /mcp requires domain on each content tool. "
                "Call list_authorized_domains to see scopes allowed for this credential."
                if multi_domain
                else "All operations are strictly scoped to the authenticated scope."
            )
        ),
        stateless_http=True,
        json_response=True,
        streamable_http_path="/mcp",
        transport_security=config.transport_security_settings(),
    )

    def write_tool():
        if config.read_only:
            return lambda fn: fn
        return mcp.tool()

    def _scope_or_error(domain: str | None) -> str | CallToolResult:
        if multi_domain:
            return _bind_multi_domain(domain or "")
        return get_active_scope()

    if multi_domain:

        @mcp.tool()
        def list_authorized_domains() -> CallToolResult:
            """List domains authorized for this session credential. Never lists scopes outside the credential."""
            names = _authorized_existing_domains()
            if not names:
                return _tool_ok("No authorized domains for this session.")
            return _tool_ok("Authorized domains:\n" + "\n".join(f"- {name}" for name in names))

        @mcp.tool()
        async def search_memories(domain: str, query: str) -> CallToolResult:
            """Search Contextos/*.md only (not Conhecimento/). Requires domain on POST /mcp."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            if not query or not query.strip():
                return _tool_error("query must not be empty.")
            matches = await asyncio.to_thread(_get_store().search_memories, bound, query)
            if not matches:
                return _tool_ok(
                    f"No matches for '{query}' in scope '{bound}' Contextos/."
                    + _empty_folder_note(bound, searched="Contextos")
                )
            return _tool_ok(
                f"Search results in Contextos/ of scope '{bound}' ({len(matches)} match(es)):\n"
                + "\n".join(matches)
            )

        @mcp.tool()
        def list_memory_paths(domain: str) -> CallToolResult:
            """List markdown paths in Contextos/ and Conhecimento/ of the given domain."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            paths = _get_store().list_notes(bound)
            if not paths:
                return _tool_ok(f"No markdown files found in Contextos/ or Conhecimento/ for scope '{bound}'.")
            return _tool_ok(f"Paths in scope '{bound}' ({len(paths)}):\n" + "\n".join(f"- {p}" for p in paths))

        @mcp.tool()
        def read_memory_path(domain: str, path: str) -> CallToolResult:
            """Read a markdown file in the given domain (Contextos/, Conhecimento/, or DOMAIN.md)."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            try:
                rel, content = _get_store().read_note(bound, path)
            except (PathSecurityError, FileNotFoundError, InvalidScopeError, ForbiddenScopeError) as exc:
                return _tool_error(str(exc))
            return _tool_ok(f"# Path: {rel}\n\n{content}")

        @mcp.tool()
        def list_memories(domain: str) -> CallToolResult:
            """List Contextos/ memory entries only (not Conhecimento/). Requires domain on POST /mcp."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            entries = _get_store().list_memories(bound)
            if not entries:
                return _tool_ok(
                    f"No memory entries found in scope '{bound}' Contextos/."
                    + _empty_folder_note(bound, searched="Contextos")
                )
            lines = [
                f"- [{item.status}] {item.rel_path} ({item.line_count} lines) — {item.summary}"
                for item in entries
            ]
            return _tool_ok(f"Memories in Contextos/ of scope '{bound}' ({len(entries)}):\n" + "\n".join(lines))

        @write_tool()
        def add_memory(domain: str, context_id: str, content: str) -> CallToolResult:
            """Create a new memory entry in Contextos/ of the given domain if it does not already exist."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            return _as_tool_result(_add_memory_impl(bound, context_id, content))

        @write_tool()
        def replace_memory_content(domain: str, path: str, old_text: str, new_text: str) -> CallToolResult:
            """Exact unique text replacement inside an existing Contextos/ memory file of the given domain."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            return _as_tool_result(_replace_memory_impl(bound, path, old_text, new_text))

        @write_tool()
        def update_memory(domain: str, path: str, content: str) -> CallToolResult:
            """Replace the full content of an existing Contextos/ memory file of the given domain."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            return _as_tool_result(_update_memory_impl(bound, path, content))

        @write_tool()
        def delete_memory(domain: str, path: str, confirm: bool = False) -> CallToolResult:
            """Delete an existing memory file in Contextos/. Disabled in v1."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            return _as_tool_result(_delete_memory_impl(bound, path, confirm))

        @mcp.tool()
        async def search_vault_knowledge(domain: str, query: str, limit: int = 5) -> CallToolResult:
            """Ranked local RAG search across Conhecimento/*.md only (not Contextos/). Requires domain."""
            bound = _scope_or_error(domain)
            if isinstance(bound, CallToolResult):
                return bound
            return await _search_knowledge_impl(bound, query, limit)

        _install_tool_list_filter(mcp)
        return mcp

    @mcp.tool()
    async def search_memories(query: str) -> CallToolResult:
        """Search Contextos/*.md only (not Conhecimento/). Use search_vault_knowledge for Conhecimento/."""
        if not query or not query.strip():
            return _tool_error("query must not be empty.")
        scope = get_active_scope()
        matches = await asyncio.to_thread(_get_store().search_memories, scope, query)
        if not matches:
            return _tool_ok(
                f"No matches for '{query}' in scope '{scope}' Contextos/."
                + _empty_folder_note(scope, searched="Contextos")
            )
        return _tool_ok(
            f"Search results in Contextos/ of scope '{scope}' ({len(matches)} match(es)):\n" + "\n".join(matches)
        )

    @mcp.tool()
    def list_memory_paths() -> CallToolResult:
        """List markdown paths inside Contextos/ and Conhecimento/ of the active scope."""
        scope = get_active_scope()
        paths = _get_store().list_notes(scope)
        if not paths:
            return _tool_ok(f"No markdown files found in Contextos/ or Conhecimento/ for scope '{scope}'.")
        return _tool_ok(f"Paths in scope '{scope}' ({len(paths)}):\n" + "\n".join(f"- {p}" for p in paths))

    @mcp.tool()
    def read_memory_path(path: str) -> CallToolResult:
        """Read a markdown memory or knowledge file in the active scope.

        Supports logical IDs (e.g. 'NOTA_PRINCIPAL', 'NOTA_PRINCIPAL :: NAO-CONFIRMADOS')
        or relative paths (e.g. 'Contextos/...', 'Conhecimento/...', 'DOMAIN.md').
        """
        try:
            rel, content = _get_store().read_note(get_active_scope(), path)
        except (PathSecurityError, FileNotFoundError, InvalidScopeError, ForbiddenScopeError) as exc:
            return _tool_error(str(exc))
        return _tool_ok(f"# Path: {rel}\n\n{content}")

    @mcp.tool()
    def list_memories() -> CallToolResult:
        """List Contextos/ memory entries only (not Conhecimento/). Use search_vault_knowledge for Conhecimento/."""
        scope = get_active_scope()
        entries = _get_store().list_memories(scope)
        if not entries:
            return _tool_ok(
                f"No memory entries found in scope '{scope}' Contextos/."
                + _empty_folder_note(scope, searched="Contextos")
            )
        lines = [
            f"- [{item.status}] {item.rel_path} ({item.line_count} lines) — {item.summary}"
            for item in entries
        ]
        return _tool_ok(f"Memories in Contextos/ of scope '{scope}' ({len(entries)}):\n" + "\n".join(lines))

    @write_tool()
    def add_memory(context_id: str, content: str) -> CallToolResult:
        """Create a new memory entry in Contextos/ if it does not already exist."""
        return _as_tool_result(_add_memory_impl(get_active_scope(), context_id, content))

    @write_tool()
    def replace_memory_content(path: str, old_text: str, new_text: str) -> CallToolResult:
        """Perform an exact unique text replacement inside an existing Contextos/ memory file."""
        return _as_tool_result(_replace_memory_impl(get_active_scope(), path, old_text, new_text))

    @write_tool()
    def update_memory(path: str, content: str) -> CallToolResult:
        """Replace the full content of an existing Contextos/ memory file."""
        return _as_tool_result(_update_memory_impl(get_active_scope(), path, content))

    @write_tool()
    def delete_memory(path: str, confirm: bool = False) -> CallToolResult:
        """Delete an existing memory file in Contextos/. Disabled in v1."""
        return _as_tool_result(_delete_memory_impl(get_active_scope(), path, confirm))

    @mcp.tool()
    async def search_vault_knowledge(query: str, limit: int = 5) -> CallToolResult:
        """Ranked local RAG search across Conhecimento/*.md only (not Contextos/)."""
        return await _search_knowledge_impl(get_active_scope(), query, limit)

    _install_tool_list_filter(mcp)
    return mcp


def _add_memory_impl(scope: str, context_id: str, content: str) -> str:
    store = _get_store()
    try:
        check_no_secrets(content)
        rel = store.memory_rel_path(scope, context_id, must_exist=False, is_context_id=True)
    except (PathSecurityError, FileExistsError, SecretLeakError, ScopeNotFoundError) as exc:
        return f"Error: {exc}"

    dec = _enforce_write("add_memory", rel, content)
    if isinstance(dec, str):
        return dec
    payload = _WRITE_STORE.apply_frontmatter(content, dec.token_id or "-") if _WRITE_STORE else content
    try:
        created = store.create_memory(scope, context_id, payload)
    except (PathSecurityError, FileExistsError, OSError) as exc:
        return f"Error: {exc}"
    if _WRITE_STORE:
        _WRITE_STORE.log(
            ok=True,
            token_id=dec.token_id,
            tool="add_memory",
            path=created,
            sha=write_auth.content_sha256(payload),
        )
    return f"Created memory entry: {created}"


def _replace_memory_impl(scope: str, path: str, old_text: str, new_text: str) -> str:
    if not old_text:
        return "Error: old_text must not be empty."
    store = _get_store()
    try:
        check_no_secrets(new_text)
        rel, existing = store.read_memory(scope, path)
    except (PathSecurityError, FileNotFoundError, SecretLeakError, ScopeNotFoundError) as exc:
        return f"Error: {exc}"

    occurrences = existing.count(old_text)
    if occurrences == 0:
        return f"Error: old_text was not found in {rel}."
    if occurrences > 1:
        return (
            f"Error: old_text matched {occurrences} times in {rel}; "
            "provide more surrounding context so the replacement is unique."
        )

    updated = existing.replace(old_text, new_text, 1)
    dec = _enforce_write("replace_memory_content", rel, updated)
    if isinstance(dec, str):
        return dec
    payload = _WRITE_STORE.apply_frontmatter(updated, dec.token_id or "-") if _WRITE_STORE else updated
    try:
        store.update_memory(scope, path, payload, version=bool(_WRITE_STORE))
    except OSError as exc:
        return f"Error: write refused (versioning failed: {exc})."
    except (PathSecurityError, FileNotFoundError, ValueError) as exc:
        return f"Error: {exc}"
    if _WRITE_STORE:
        _WRITE_STORE.log(
            ok=True,
            token_id=dec.token_id,
            tool="replace_memory_content",
            path=rel,
            sha=write_auth.content_sha256(payload),
        )
    return f"Updated memory entry: {rel}"


def _update_memory_impl(scope: str, path: str, content: str) -> str:
    store = _get_store()
    try:
        check_no_secrets(content)
        rel, _existing = store.read_memory(scope, path)
    except (PathSecurityError, FileNotFoundError, SecretLeakError, ScopeNotFoundError) as exc:
        return f"Error: {exc}"

    dec = _enforce_write("update_memory", rel, content)
    if isinstance(dec, str):
        return dec
    payload = _WRITE_STORE.apply_frontmatter(content, dec.token_id or "-") if _WRITE_STORE else content
    try:
        store.update_memory(scope, path, payload, version=bool(_WRITE_STORE))
    except OSError as exc:
        return f"Error: write refused (versioning failed: {exc})."
    except (PathSecurityError, FileNotFoundError) as exc:
        return f"Error: {exc}"
    if _WRITE_STORE:
        _WRITE_STORE.log(
            ok=True,
            token_id=dec.token_id,
            tool="update_memory",
            path=rel,
            sha=write_auth.content_sha256(payload),
        )
    return f"Replaced content of memory entry: {rel}"


def _delete_memory_impl(scope: str, path: str, confirm: bool) -> str:
    if confirm is not True:
        return "Refused: delete_memory requires confirm=True."
    store = _get_store()
    try:
        rel, _existing = store.read_memory(scope, path)
    except (PathSecurityError, FileNotFoundError, ScopeNotFoundError) as exc:
        return f"Error: {exc}"
    dec = _enforce_write("delete_memory", rel, None)
    if isinstance(dec, str):
        return dec
    return "Error: write refused (delete_memory is disabled in v1)."


async def _search_knowledge_impl(scope: str, query: str, limit: int) -> CallToolResult:
    if not query or not query.strip():
        return _tool_error("query must not be empty.")
    hits: list[KnowledgeHit] = await asyncio.to_thread(_get_store().search_knowledge, scope, query, limit)
    if not hits:
        return _tool_ok(
            f"No knowledge matches for '{query}' in scope '{scope}' Conhecimento/."
            + _empty_folder_note(scope, searched="Conhecimento")
        )
    query_tokens = tokenize(query)
    lines: list[str] = [f"Knowledge search results in Conhecimento/ of scope '{scope}' (top {len(hits)}):"]
    for idx, hit in enumerate(hits, start=1):
        lines.append(_knowledge_hit_line(idx, hit, query_tokens))
    return _tool_ok("\n".join(lines))


def _extract_bearer_token(headers: list[tuple[bytes, bytes]]) -> str | None:
    for name, value in headers:
        if name.lower() == b"authorization":
            decoded = value.decode("latin-1").strip()
            parts = decoded.split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
                return parts[1].strip()
            return ""
    return None


def _bearer_matches_hash(provided: str, expected_hash: str) -> bool:
    if is_placeholder_token(provided):
        return False
    return _hashes_equal(provided, expected_hash)


def _hashes_equal(provided: str, expected_hash: str) -> bool:
    digest = hash_token(provided)
    if len(digest) != len(expected_hash):
        return False
    return hmac.compare_digest(digest, expected_hash)


def _jsonrpc_id_from_body(body: bytes) -> Any:
    if not body:
        return None
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return parsed[0].get("id")
    if isinstance(parsed, dict):
        return parsed.get("id")
    return None


def _jsonrpc_http_error(
    status: int,
    message: str,
    *,
    rpc_id: Any = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    code = {
        401: JSONRPC_UNAUTHORIZED,
        403: JSONRPC_FORBIDDEN,
        429: JSONRPC_RATE_LIMITED,
        400: JSONRPC_INVALID_PARAMS,
    }.get(status, -32000)
    hdrs = dict(headers or {})
    if status == 401 and "WWW-Authenticate" not in hdrs:
        hdrs["WWW-Authenticate"] = "Bearer"
    return JSONResponse(
        {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}},
        status_code=status,
        headers=hdrs,
    )


def _mcp_http_error(resp: JSONResponse, rpc_id: Any = None) -> JSONResponse:
    if resp.status_code not in {400, 401, 403, 404, 429}:
        return resp
    try:
        body = json.loads(bytes(resp.body).decode("utf-8"))
    except Exception:
        body = {}
    if isinstance(body, dict) and body.get("jsonrpc") == "2.0" and isinstance(body.get("error"), dict):
        return resp
    message = "Request blocked."
    if isinstance(body, dict):
        raw = body.get("error")
        if isinstance(raw, str) and raw.strip():
            message = raw.strip()
        elif isinstance(raw, dict) and isinstance(raw.get("message"), str):
            message = raw["message"]
    headers: dict[str, str] = {}
    www = resp.headers.get("www-authenticate")
    retry = resp.headers.get("retry-after")
    if www:
        headers["WWW-Authenticate"] = www
    if retry:
        headers["Retry-After"] = retry
    return _jsonrpc_http_error(resp.status_code, message, rpc_id=rpc_id, headers=headers)


def _unauthorized(message: str = "Unauthorized: missing or invalid Bearer token.") -> JSONResponse:
    return JSONResponse(
        {"error": message},
        status_code=401,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _forbidden(message: str = "Forbidden: domain not authorized.") -> JSONResponse:
    return JSONResponse({"error": message}, status_code=403)


def _authenticate_api_key_session(provided: str) -> JSONResponse | write_auth.AuthContext | None:
    store = _KEY_STORE
    if store is None or not provided:
        return None
    try:
        found: AuthenticatedKey | None = store.authenticate(provided)
    except KeyStoreError:
        return None
    if found is None:
        return None
    _telemetry_key_id.set(found.id)
    if found.revoked:
        return _unauthorized("Unauthorized: missing or invalid Bearer token.")
    touch = getattr(store, "touch_last_used", None)
    if callable(touch):
        try:
            touch(found.id)
        except Exception:
            pass
    return write_auth.AuthContext(
        domain="",
        bearer=provided,
        kind="api-key",
        key_id=found.id,
        scopes=found.scopes,
    )


def _authenticate_oidc_session(provided: str) -> JSONResponse | write_auth.AuthContext | None:
    oidc = _OIDC
    if oidc is None or not oidc.enabled or not provided or not looks_like_jwt(provided):
        return None
    try:
        principal = oidc.verify(provided)
    except OidcRoleError:
        _oidc_audit(ok=False, domain="-", reason="role-denied")
        return _forbidden("Forbidden: role is not allowed.")
    except (OidcAuthError, OidcConfigError):
        _oidc_audit(ok=False, domain="-", reason="invalid-token")
        return _unauthorized()
    _oidc_audit(
        ok=True,
        domain="-",
        reason="authenticated",
        subject=principal.subject,
        role=principal.role,
    )
    return write_auth.AuthContext(
        domain="",
        bearer=provided,
        kind="oidc",
        role=principal.role,
        scopes=principal.scopes,
        subject=principal.subject,
    )


def _authenticate_multi(
    headers: list[tuple[bytes, bytes]], cfg: ServerConfig
) -> JSONResponse | write_auth.AuthContext | None:
    provided = _extract_bearer_token(headers)
    keyed = _authenticate_api_key_session(provided or "")
    if keyed is not None:
        return keyed
    oidc_res = _authenticate_oidc_session(provided or "")
    if oidc_res is not None:
        return oidc_res
    if cfg.auth_token_hash:
        if not provided:
            return _unauthorized()
        if not _bearer_matches_hash(provided, cfg.auth_token_hash):
            return _unauthorized("Unauthorized: invalid Bearer token.")
        return write_auth.AuthContext(domain="", bearer=provided, kind="global-bearer")
    if cfg.allow_unauthenticated and not cfg.token_required():
        return None
    if not provided:
        return _unauthorized()
    return _unauthorized("Unauthorized: POST /mcp requires an API key or OIDC token.")


def _multi_call_domain(body: bytes) -> tuple[str | None, str | None, Any]:
    rpc_id = _jsonrpc_id_from_body(body)
    if not body:
        return None, None, rpc_id
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None, rpc_id
    item = parsed[0] if isinstance(parsed, list) and parsed else parsed
    if not isinstance(item, dict):
        return None, None, rpc_id
    method = str(item.get("method") or "")
    if method != "tools/call":
        return None, method, item.get("id", rpc_id)
    params = item.get("params") if isinstance(item.get("params"), dict) else {}
    name = str(params.get("name") or "")
    arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    domain = arguments.get("domain")
    domain_s = domain.strip() if isinstance(domain, str) else None
    return domain_s, name, item.get("id", rpc_id)


def _authenticate_api_key(provided: str, domain: str) -> JSONResponse | write_auth.AuthContext | None:
    store = _KEY_STORE
    if store is None or not provided:
        return None
    try:
        found: AuthenticatedKey | None = store.authenticate(provided)
    except KeyStoreError:
        return None
    if found is None:
        return None
    _telemetry_key_id.set(found.id)
    if found.revoked:
        return _unauthorized("Unauthorized: missing or invalid Bearer token.")
    touch = getattr(store, "touch_last_used", None)
    if callable(touch):
        try:
            touch(found.id)
        except Exception:
            pass
    if domain not in found.scopes:
        return _forbidden("Forbidden: key is not authorized for this domain.")
    return write_auth.AuthContext(
        domain=domain,
        bearer=provided,
        kind="api-key",
        key_id=found.id,
        scopes=found.scopes,
    )


def _audit_multi_access(
    *,
    authctx: write_auth.AuthContext | None,
    domain: str,
    ok: bool,
    reason: str,
) -> None:
    scope = (domain or "").strip() or "-"
    if scope != "-":
        _mcp_log_scope.set(scope)
    key_id = "-"
    subject = "-"
    role = "-"
    if authctx is not None:
        if authctx.kind == "api-key" and authctx.key_id:
            key_id = authctx.key_id
        if authctx.kind == "oidc":
            subject = authctx.subject or "-"
            role = authctx.role or "-"
            _oidc_audit(ok=ok, domain=scope, reason=reason, subject=subject, role=role)
    _json_log(
        {
            "evt": "mcp-call",
            "ok": ok,
            "scope": scope,
            "key_id": key_id,
            "sub": subject,
            "reason": reason,
        }
    )


def _oidc_audit(*, ok: bool, domain: str, reason: str, subject: str = "", role: str = "") -> None:
    _json_log(
        {
            "evt": "oidc-auth",
            "ok": ok,
            "scope": domain,
            "sub": subject or "-",
            "role": role or "-",
            "reason": reason,
        }
    )


def _authenticate_oidc(provided: str, domain: str) -> JSONResponse | write_auth.AuthContext | None:
    oidc = _OIDC
    if oidc is None or not oidc.enabled or not provided or not looks_like_jwt(provided):
        return None
    try:
        principal = oidc.verify(provided)
    except OidcRoleError:
        _oidc_audit(ok=False, domain=domain, reason="role-denied")
        return _forbidden("Forbidden: role is not allowed.")
    except (OidcAuthError, OidcConfigError):
        _oidc_audit(ok=False, domain=domain, reason="invalid-token")
        return _unauthorized()
    if not principal.allows_scope(domain):
        _oidc_audit(
            ok=False,
            domain=domain,
            reason="scope-denied",
            subject=principal.subject,
            role=principal.role,
        )
        return _forbidden("Forbidden: token is not authorized for this domain.")
    _oidc_audit(
        ok=True,
        domain=domain,
        reason="authenticated",
        subject=principal.subject,
        role=principal.role,
    )
    return write_auth.AuthContext(
        domain=domain,
        bearer=provided,
        kind="oidc",
        role=principal.role,
        scopes=principal.scopes,
        subject=principal.subject,
    )


def _authenticate_domain(
    headers: list[tuple[bytes, bytes]], domain: str, cfg: ServerConfig
) -> JSONResponse | write_auth.AuthContext | None:
    provided = _extract_bearer_token(headers)

    keyed = _authenticate_api_key(provided or "", domain)
    if keyed is not None:
        return keyed
    oidc_res = _authenticate_oidc(provided or "", domain)
    if oidc_res is not None:
        return oidc_res

    keys_required = False
    if _KEY_STORE is not None:
        keys_required = (
            keys_file_configured()
            or storage_backend() == "postgres"
            or _KEY_STORE.has_active_keys()
        )
    extra_auth = bool(keys_required or (_OIDC is not None and _OIDC.enabled))
    if cfg.domain_token_hashes or _WRITE_STORE is not None or extra_auth:
        if not provided:
            return JSONResponse(
                {"error": "Unauthorized: missing or invalid Bearer token."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        expected = cfg.domain_token_hashes.get(domain) if cfg.domain_token_hashes else None
        if isinstance(expected, str) and expected and _bearer_matches_hash(provided, expected):
            return write_auth.AuthContext(domain=domain, bearer=provided, kind="domain-bearer")
        store = _WRITE_STORE
        if store is not None and store.session_write_token(provided, domain) is not None:
            return write_auth.AuthContext(domain=domain, bearer=provided, kind="write-token")
        if expected is not None:
            return JSONResponse(
                {"error": "Unauthorized: invalid Bearer token for domain."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        if cfg.domain_token_hashes:
            return JSONResponse({"error": "Forbidden: domain not authorized."}, status_code=403)
        # Write store ativa a exigência de Bearer. Não cair no bypass de desenvolvimento.
        return JSONResponse(
            {"error": "Unauthorized: missing or invalid Bearer token."},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )

    if cfg.auth_token_hash:
        provided = _extract_bearer_token(headers)
        if not provided:
            return JSONResponse(
                {"error": "Unauthorized: missing or invalid Bearer token."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not _bearer_matches_hash(provided, cfg.auth_token_hash):
            return JSONResponse(
                {"error": "Unauthorized: invalid Bearer token."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        return write_auth.AuthContext(domain=domain, bearer=provided, kind="global-bearer")

    if cfg.allow_unauthenticated:
        return None

    return JSONResponse(
        {
            "error": (
                "Unauthorized: server authentication is not configured. "
                "Set MCP_DOMAIN_TOKENS_JSON, MCP_AUTH_TOKEN, or MCP_ALLOW_UNAUTHENTICATED=true."
            )
        },
        status_code=401,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _raw_path_has_traversal(scope: Scope) -> bool:
    raw = scope.get("raw_path")
    if not raw:
        return False
    decoded = unquote(raw.decode("latin-1", errors="replace"))
    return ".." in decoded.split("/") or "\\" in decoded


def _oidc_write_allowed(ctx: write_auth.AuthContext) -> str | None:
    if ctx.kind != "oidc":
        return None
    role = ctx.role or ""
    if role == "viewer" or role not in {"editor", "scope_admin", "admin"}:
        return "Error: write refused (role cannot write)."
    store = _WRITE_STORE
    if store is None:
        return "Error: write refused (write-token store not configured)."
    kill = store.kill.get()
    if kill is write_auth.BROKEN or kill is True:
        return "Error: write refused (write kill switch is on)."
    if store.allowed is not None:
        pub = store.allowed.get()
        if pub is write_auth.BROKEN:
            return "Error: write refused (allowed.json unreadable)."
        if ctx.domain in pub:
            return "Error: write refused (domain is published; origin writes are blocked)."
    return ""


def _enforce_write(tool: str, rel: str, content: str | None):
    ctx = _active_auth.get()
    store = _WRITE_STORE
    if ctx is None or store is None:
        return "Error: write refused (write-token store not configured)."
    oidc_gate = _oidc_write_allowed(ctx)
    if oidc_gate is not None:
        subject = ctx.subject or ""
        if oidc_gate:
            _json_log(
                {
                    "evt": "oidc-write",
                    "ok": False,
                    "sub": subject or "-",
                    "role": ctx.role or "-",
                    "scope": ctx.domain,
                    "tool": tool,
                    "reason": oidc_gate,
                }
            )
            return oidc_gate
        if tool == "delete_memory":
            _json_log(
                {
                    "evt": "oidc-write",
                    "ok": False,
                    "sub": subject or "-",
                    "role": ctx.role or "-",
                    "scope": ctx.domain,
                    "tool": tool,
                    "reason": "delete-disabled",
                }
            )
            return "Error: write refused (delete_memory is disabled in v1)."
        if content is not None:
            raw = content.encode("utf-8")
            if len(raw) > store.max_bytes:
                _json_log(
                    {
                        "evt": "oidc-write",
                        "ok": False,
                        "sub": subject or "-",
                        "role": ctx.role or "-",
                        "scope": ctx.domain,
                        "tool": tool,
                        "reason": "content-too-large",
                    }
                )
                return "Error: write refused (content exceeds size limit)."
        _json_log(
            {
                "evt": "oidc-write",
                "ok": True,
                "sub": subject or "-",
                "role": ctx.role or "-",
                "scope": ctx.domain,
                "tool": tool,
            }
        )
        return write_auth.WriteDecision(True, None, write_auth.oidc_frontmatter_id(subject))
    dec = store.require_write(ctx, tool, rel, content, {})
    if not dec.ok:
        return dec.error or "Error: write refused."
    return dec


def _json_log(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _scope_from_path(path: str) -> str:
    for pattern in (ROUTE_MCP_RE, ROUTE_SSE_RE, ROUTE_MESSAGES_RE):
        match = pattern.fullmatch(path)
        if match:
            return unquote(match.group(1))
    if ROUTE_MULTI_MCP_RE.fullmatch(path):
        return "-"
    return "-"


class RequestLogMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        status_holder = {"status": 500}
        path = scope.get("path", "")
        headers = scope.get("headers", [])
        bearer = _extract_bearer_token(headers)
        tok_scope = _mcp_log_scope.set("-")

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            logged_scope = _scope_from_path(path)
            if ROUTE_MULTI_MCP_RE.fullmatch(path):
                resolved = _mcp_log_scope.get()
                if resolved and resolved != "-":
                    logged_scope = resolved
            _json_log(
                {
                    "evt": "http",
                    "scope": logged_scope,
                    "route": path,
                    "status": status_holder["status"],
                    "latency_ms": int((time.perf_counter() - started) * 1000),
                    "token_id": token_log_id(bearer if bearer else None),
                }
            )
            _mcp_log_scope.reset(tok_scope)


class RequestBodyTooLarge(Exception):
    """Raised when an authenticated MCP request exceeds the body cap."""


def _header_content_length(headers: list[tuple[bytes, bytes]]) -> int | None:
    for name, value in headers:
        if name.lower() == b"content-length":
            try:
                return int(value.decode("latin-1").strip())
            except ValueError:
                return None
    return None


async def _buffer_request_body(
    receive: Receive, *, max_bytes: int = MCP_REQUEST_MAX_BYTES
) -> tuple[bytes, Receive]:
    chunks: list[dict[str, Any]] = []
    more = True
    total = 0
    while more:
        message = await receive()
        chunks.append(message)
        if message.get("type") == "http.request":
            total += len(message.get("body") or b"")
            if total > max_bytes:
                raise RequestBodyTooLarge()
        if message.get("type") != "http.request" or not message.get("more_body"):
            more = False
    body = b"".join(item.get("body", b"") for item in chunks if item.get("type") == "http.request")
    index = 0

    async def replay() -> dict[str, Any]:
        nonlocal index
        if index < len(chunks):
            item = chunks[index]
            index += 1
            return item
        return await receive()

    return body, replay


def _key_id_for_telemetry(authctx: write_auth.AuthContext | None) -> str | None:
    if authctx is not None and authctx.kind == "api-key" and authctx.key_id:
        return authctx.key_id
    return _telemetry_key_id.get()


def _domain_exists(domain: str) -> bool:
    store = _DOCUMENT_STORE
    if store is None:
        return False
    try:
        return bool(store.scope_exists(domain))
    except Exception:
        return False


def _should_persist_event(status: int, authenticated: bool) -> bool:
    if authenticated:
        return True
    return int(status) not in PREAUTH_STATUSES


async def _send_and_record(
    resp_or_app: Any,
    scope: Scope,
    receive: Receive,
    send: Send,
    *,
    started: float,
    domain: str,
    tool: str,
    key_id: str | None,
    authenticated: bool,
    domain_exists: bool | None = None,
) -> None:
    status_holder = {"status": 500}

    async def send_wrapper(message: dict[str, Any]) -> None:
        if message.get("type") == "http.response.start":
            status_holder["status"] = int(message.get("status", 500))
        await send(message)

    try:
        await resp_or_app(scope, receive, send_wrapper)
    finally:
        status = status_holder["status"]
        record_call(
            tool=tool,
            status=status,
            latency_ms=int((time.perf_counter() - started) * 1000),
            domain=domain,
            key_id=key_id,
            persist=_should_persist_event(status, authenticated),
            domain_exists=domain_exists,
        )


def create_app(config: ServerConfig | None = None) -> Starlette:
    """Build the scope-isolated Starlette ASGI application."""
    cfg = config or ServerConfig.from_env()
    global _WRITE_STORE, _DOCUMENT_STORE, _KEY_STORE, _KEY_LIMITER, _OIDC
    if (os.getenv("MCP_WRITE_TOKENS_FILE") or "").strip() and not cfg.read_only:
        _WRITE_STORE = write_auth.store_from_env()
    else:
        _WRITE_STORE = None
    _DOCUMENT_STORE = build_document_store(cfg)
    keys_on = bool(
        cfg.api_keys_enabled
        or storage_backend() == "postgres"
        or (os.getenv("MCP_API_KEYS_FILE") or "").strip()
    )
    _KEY_STORE = build_key_store() if keys_on else None
    _KEY_LIMITER = limiter_from_env()
    reset_telemetry_store()
    try:
        _OIDC = OidcConfig.from_mcp_env()
    except OidcConfigError as exc:
        raise ValueError(str(exc)) from exc
    mcp = build_fastmcp(cfg)
    mcp_multi = build_fastmcp(cfg, multi_domain=True)
    streamable_app = mcp.streamable_http_app()
    streamable_multi_app = mcp_multi.streamable_http_app()
    security_settings = cfg.transport_security_settings()
    sse_transports: dict[str, SseServerTransport] = {}

    def _get_sse_transport(domain: str) -> SseServerTransport:
        transport = sse_transports.get(domain)
        if transport is None:
            transport = SseServerTransport(
                f"/d/{domain}/messages/",
                security_settings=security_settings,
            )
            sse_transports[domain] = transport
        return transport

    def _health_payload() -> dict[str, Any]:
        store = _DOCUMENT_STORE or build_document_store(cfg)
        return {
            "status": "ok",
            "service": "mcp-rag-memory",
            "vault_configured": (cfg.vault_dir / "Dominios").is_dir(),
            "domains_count": len(store.list_scopes()),
            "auth_mode": cfg.auth_mode(),
        }

    async def health_endpoint(request: Request) -> JSONResponse:
        return JSONResponse(_health_payload())

    async def healthz_endpoint(request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "mcp-rag-memory"})

    async def readyz_endpoint(request: Request) -> JSONResponse:
        vault_ok = (cfg.vault_dir / "Dominios").is_dir()
        auth_ok = cfg.auth_configured()
        backend = storage_backend()
        store = _DOCUMENT_STORE or build_document_store(cfg)
        domains_count = 0
        try:
            domains_count = len(store.list_scopes())
        except Exception:
            domains_count = 0
        payload = {
            "status": "not-ready",
            "vault": vault_ok,
            "auth": auth_ok,
            "auth_mode": cfg.auth_mode(),
            "token_required": cfg.token_required(),
            "storage_backend": backend,
            "domains_count": domains_count,
        }
        ready = vault_ok and auth_ok
        if backend == "postgres":
            db_status = postgres_ready()
            payload["database"] = bool(db_status.get("database"))
            payload["migrations"] = bool(db_status.get("migrations"))
            ready = ready and payload["database"] and payload["migrations"]
        payload["status"] = "ok" if ready else "not-ready"
        return JSONResponse(payload, status_code=200 if ready else 503)

    async def _validate_and_auth(
        scope: Scope, domain: str
    ) -> tuple[JSONResponse | None, write_auth.AuthContext | None]:
        try:
            validate_scope_id(domain)
        except ForbiddenScopeError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403), None
        except InvalidScopeError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400), None

        provided = _extract_bearer_token(scope.get("headers", []))
        oidc = _OIDC
        if oidc is not None and oidc.enabled and provided and looks_like_jwt(provided):
            try:
                await oidc.ensure_jwks()
            except (OidcAuthError, OidcConfigError):
                pass
        auth_res = _authenticate_domain(scope.get("headers", []), domain, cfg)
        if isinstance(auth_res, JSONResponse):
            return auth_res, None

        try:
            (_DOCUMENT_STORE or build_document_store(cfg)).resolve_scope_root(domain)
        except ForbiddenScopeError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403), None
        except InvalidScopeError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400), None
        except ScopeNotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404), None
        except PathSecurityError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403), None

        return None, auth_res

    def _limit_identity(authctx: write_auth.AuthContext | None) -> str | None:
        if authctx is None:
            return None
        if authctx.kind == "api-key" and authctx.key_id:
            return authctx.key_id
        if authctx.kind == "oidc" and authctx.subject:
            return "oidc:" + authctx.subject
        return None

    def _acquire_key_slot(authctx: write_auth.AuthContext | None) -> tuple[JSONResponse | None, str | None]:
        identity = _limit_identity(authctx)
        if identity is None:
            return None, None
        ok, retry_after = _KEY_LIMITER.try_acquire(identity)
        if not ok:
            return (
                JSONResponse(
                    {"error": "Too many requests."},
                    status_code=429,
                    headers={"Retry-After": str(max(1, retry_after))},
                ),
                None,
            )
        return None, identity

    async def domain_dispatcher(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            resp = JSONResponse({"error": "Unsupported scope type"}, status_code=404)
            await resp(scope, receive, send)
            return

        if _raw_path_has_traversal(scope):
            resp = JSONResponse({"error": "Invalid path."}, status_code=400)
            await resp(scope, receive, send)
            return

        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET").upper()

        m_mcp = ROUTE_MCP_RE.fullmatch(path)
        if m_mcp:
            started = time.perf_counter()
            domain = unquote(m_mcp.group(1))
            tok_tel = _telemetry_key_id.set(None)
            err, authctx = await _validate_and_auth(scope, domain)
            key_id = _key_id_for_telemetry(authctx)
            authenticated = authctx is not None or (key_id is not None and err is not None and err.status_code == 403)
            exists = _domain_exists(domain)
            if err is not None:
                try:
                    await _send_and_record(
                        _mcp_http_error(err),
                        scope,
                        receive,
                        send,
                        started=started,
                        domain=domain,
                        tool="mcp",
                        key_id=key_id,
                        authenticated=authenticated,
                        domain_exists=exists,
                    )
                finally:
                    _telemetry_key_id.reset(tok_tel)
                return
            limited, slot = _acquire_key_slot(authctx)
            if limited is not None:
                try:
                    await _send_and_record(
                        _mcp_http_error(limited),
                        scope,
                        receive,
                        send,
                        started=started,
                        domain=domain,
                        tool="mcp",
                        key_id=key_id,
                        authenticated=True,
                        domain_exists=exists,
                    )
                finally:
                    _telemetry_key_id.reset(tok_tel)
                return

            declared = _header_content_length(scope.get("headers", []))
            if declared is not None and declared > MCP_REQUEST_MAX_BYTES:
                too_large = JSONResponse({"error": "Payload too large."}, status_code=413)
                try:
                    await _send_and_record(
                        too_large,
                        scope,
                        receive,
                        send,
                        started=started,
                        domain=domain,
                        tool="mcp",
                        key_id=key_id,
                        authenticated=True,
                        domain_exists=exists,
                    )
                finally:
                    if slot:
                        _KEY_LIMITER.release(slot)
                    _telemetry_key_id.reset(tok_tel)
                return
            try:
                body, replay = await _buffer_request_body(receive)
            except RequestBodyTooLarge:
                too_large = JSONResponse({"error": "Payload too large."}, status_code=413)
                try:
                    await _send_and_record(
                        too_large,
                        scope,
                        receive,
                        send,
                        started=started,
                        domain=domain,
                        tool="mcp",
                        key_id=key_id,
                        authenticated=True,
                        domain_exists=exists,
                    )
                finally:
                    if slot:
                        _KEY_LIMITER.release(slot)
                    _telemetry_key_id.reset(tok_tel)
                return
            tool = tool_from_jsonrpc(body)

            inner_scope = dict(scope)
            inner_scope["path"] = "/mcp"
            inner_scope["raw_path"] = b"/mcp"
            inner_scope["root_path"] = ""

            tok_cfg = _active_config.set(cfg)
            tok_dom = _active_domain.set(domain)
            tok_auth = _active_auth.set(authctx)
            tok_store = _active_store.set(_DOCUMENT_STORE)
            try:
                await _send_and_record(
                    streamable_app,
                    inner_scope,
                    replay,
                    send,
                    started=started,
                    domain=domain,
                    tool=tool,
                    key_id=key_id,
                    authenticated=True,
                    domain_exists=exists,
                )
            finally:
                if slot:
                    _KEY_LIMITER.release(slot)
                _active_store.reset(tok_store)
                _active_auth.reset(tok_auth)
                _active_domain.reset(tok_dom)
                _active_config.reset(tok_cfg)
                _telemetry_key_id.reset(tok_tel)
            return

        m_sse = ROUTE_SSE_RE.fullmatch(path)
        if m_sse:
            if method != "GET":
                resp = JSONResponse({"error": "Method not allowed"}, status_code=405)
                await resp(scope, receive, send)
                return
            domain = unquote(m_sse.group(1))
            err, authctx = await _validate_and_auth(scope, domain)
            if err is not None:
                await err(scope, receive, send)
                return
            limited, slot = _acquire_key_slot(authctx)
            if limited is not None:
                await limited(scope, receive, send)
                return

            sse = _get_sse_transport(domain)
            tok_cfg = _active_config.set(cfg)
            tok_dom = _active_domain.set(domain)
            tok_auth = _active_auth.set(authctx)
            tok_store = _active_store.set(_DOCUMENT_STORE)
            try:
                async with sse.connect_sse(scope, receive, send) as streams:
                    await mcp._mcp_server.run(
                        streams[0],
                        streams[1],
                        mcp._mcp_server.create_initialization_options(),
                    )
            finally:
                if slot:
                    _KEY_LIMITER.release(slot)
                _active_store.reset(tok_store)
                _active_auth.reset(tok_auth)
                _active_domain.reset(tok_dom)
                _active_config.reset(tok_cfg)
            return

        m_msg = ROUTE_MESSAGES_RE.fullmatch(path)
        if m_msg:
            if method != "POST":
                resp = JSONResponse({"error": "Method not allowed"}, status_code=405)
                await resp(scope, receive, send)
                return
            domain = unquote(m_msg.group(1))
            err, authctx = await _validate_and_auth(scope, domain)
            if err is not None:
                await err(scope, receive, send)
                return
            limited, slot = _acquire_key_slot(authctx)
            if limited is not None:
                await limited(scope, receive, send)
                return

            sse = _get_sse_transport(domain)
            tok_cfg = _active_config.set(cfg)
            tok_dom = _active_domain.set(domain)
            tok_auth = _active_auth.set(authctx)
            tok_store = _active_store.set(_DOCUMENT_STORE)
            try:
                await sse.handle_post_message(scope, receive, send)
            finally:
                if slot:
                    _KEY_LIMITER.release(slot)
                _active_store.reset(tok_store)
                _active_auth.reset(tok_auth)
                _active_domain.reset(tok_dom)
                _active_config.reset(tok_cfg)
            return

        if ROUTE_MULTI_MCP_RE.fullmatch(path):
            started = time.perf_counter()
            tok_tel = _telemetry_key_id.set(None)
            provided = _extract_bearer_token(scope.get("headers", []))
            oidc = _OIDC
            if oidc is not None and oidc.enabled and provided and looks_like_jwt(provided):
                try:
                    await oidc.ensure_jwks()
                except (OidcAuthError, OidcConfigError):
                    pass

            multi_auth_available = bool(
                cfg.api_keys_enabled or cfg.oidc_enabled or cfg.auth_token_hash or cfg.allow_unauthenticated
            )
            use_legacy_default = bool(cfg.allow_default_route and not multi_auth_available)

            if use_legacy_default:
                domain = cfg.default_domain
                err, authctx = await _validate_and_auth(scope, domain)
                key_id = _key_id_for_telemetry(authctx)
                authenticated = authctx is not None or (
                    key_id is not None and err is not None and err.status_code == 403
                )
                exists = _domain_exists(domain)
                if err is not None:
                    try:
                        await _send_and_record(
                            _mcp_http_error(err),
                            scope,
                            receive,
                            send,
                            started=started,
                            domain=domain,
                            tool="mcp",
                            key_id=key_id,
                            authenticated=authenticated,
                            domain_exists=exists,
                        )
                    finally:
                        _telemetry_key_id.reset(tok_tel)
                    return
                limited, slot = _acquire_key_slot(authctx)
                if limited is not None:
                    try:
                        await _send_and_record(
                            _mcp_http_error(limited),
                            scope,
                            receive,
                            send,
                            started=started,
                            domain=domain,
                            tool="mcp",
                            key_id=key_id,
                            authenticated=True,
                            domain_exists=exists,
                        )
                    finally:
                        _telemetry_key_id.reset(tok_tel)
                    return
                inner_scope = dict(scope)
                inner_scope["path"] = "/mcp"
                inner_scope["raw_path"] = b"/mcp"
                inner_scope["root_path"] = ""
                tok_cfg = _active_config.set(cfg)
                tok_dom = _active_domain.set(domain)
                tok_auth = _active_auth.set(authctx)
                tok_store = _active_store.set(_DOCUMENT_STORE)
                try:
                    await _send_and_record(
                        streamable_app,
                        inner_scope,
                        receive,
                        send,
                        started=started,
                        domain=domain,
                        tool="mcp",
                        key_id=key_id,
                        authenticated=True,
                        domain_exists=exists,
                    )
                finally:
                    if slot:
                        _KEY_LIMITER.release(slot)
                    _active_store.reset(tok_store)
                    _active_auth.reset(tok_auth)
                    _active_domain.reset(tok_dom)
                    _active_config.reset(tok_cfg)
                    _telemetry_key_id.reset(tok_tel)
                return

            auth_res = _authenticate_multi(scope.get("headers", []), cfg)
            err = auth_res if isinstance(auth_res, JSONResponse) else None
            authctx = None if err is not None else auth_res
            key_id = _key_id_for_telemetry(authctx)
            authenticated = authctx is not None or (
                key_id is not None and err is not None and err.status_code == 403
            )
            if err is not None:
                try:
                    await _send_and_record(
                        _mcp_http_error(err),
                        scope,
                        receive,
                        send,
                        started=started,
                        domain="-",
                        tool="mcp",
                        key_id=key_id,
                        authenticated=authenticated,
                    )
                finally:
                    _telemetry_key_id.reset(tok_tel)
                return
            limited, slot = _acquire_key_slot(authctx)
            if limited is not None:
                try:
                    await _send_and_record(
                        _mcp_http_error(limited),
                        scope,
                        receive,
                        send,
                        started=started,
                        domain="-",
                        tool="mcp",
                        key_id=key_id,
                        authenticated=True,
                    )
                finally:
                    _telemetry_key_id.reset(tok_tel)
                return

            declared = _header_content_length(scope.get("headers", []))
            if declared is not None and declared > MCP_REQUEST_MAX_BYTES:
                too_large = JSONResponse({"error": "Payload too large."}, status_code=413)
                try:
                    await _send_and_record(
                        too_large,
                        scope,
                        receive,
                        send,
                        started=started,
                        domain="-",
                        tool="mcp",
                        key_id=key_id,
                        authenticated=True,
                    )
                finally:
                    if slot:
                        _KEY_LIMITER.release(slot)
                    _telemetry_key_id.reset(tok_tel)
                return
            try:
                body, replay = await _buffer_request_body(receive)
            except RequestBodyTooLarge:
                too_large = JSONResponse({"error": "Payload too large."}, status_code=413)
                try:
                    await _send_and_record(
                        too_large,
                        scope,
                        receive,
                        send,
                        started=started,
                        domain="-",
                        tool="mcp",
                        key_id=key_id,
                        authenticated=True,
                    )
                finally:
                    if slot:
                        _KEY_LIMITER.release(slot)
                    _telemetry_key_id.reset(tok_tel)
                return
            tool = tool_from_jsonrpc(body)
            call_domain, call_name, rpc_id = _multi_call_domain(body)
            tel_domain = "-"
            exists: bool | None = None
            if call_name and call_name != "list_authorized_domains":
                if call_domain:
                    try:
                        validate_scope_id(call_domain)
                    except (InvalidScopeError, ForbiddenScopeError):
                        tel_domain = call_domain
                        exists = False
                    else:
                        tok_cfg_pre = _active_config.set(cfg)
                        tok_auth_pre = _active_auth.set(authctx)
                        tok_store_pre = _active_store.set(_DOCUMENT_STORE)
                        try:
                            allowed = _session_allows_domain(call_domain)
                        finally:
                            _active_store.reset(tok_store_pre)
                            _active_auth.reset(tok_auth_pre)
                            _active_config.reset(tok_cfg_pre)
                        if not allowed:
                            _audit_multi_access(
                                authctx=authctx,
                                domain=call_domain,
                                ok=False,
                                reason=(
                                    "scope-denied"
                                    if authctx is not None and authctx.kind == "oidc"
                                    else "unauthorized"
                                ),
                            )
                            denied = _jsonrpc_http_error(
                                403,
                                "Forbidden: domain is not authorized for this session.",
                                rpc_id=rpc_id,
                            )
                            try:
                                await _send_and_record(
                                    denied,
                                    scope,
                                    replay,
                                    send,
                                    started=started,
                                    domain=call_domain,
                                    tool=tool,
                                    key_id=key_id,
                                    authenticated=True,
                                    domain_exists=False,
                                )
                            finally:
                                if slot:
                                    _KEY_LIMITER.release(slot)
                                _telemetry_key_id.reset(tok_tel)
                            return
                        tel_domain = call_domain
                        exists = _domain_exists(call_domain)

            _audit_multi_access(
                authctx=authctx,
                domain=tel_domain,
                ok=True,
                reason="authenticated",
            )

            inner_scope = dict(scope)
            inner_scope["path"] = "/mcp"
            inner_scope["raw_path"] = b"/mcp"
            inner_scope["root_path"] = ""

            tok_cfg = _active_config.set(cfg)
            tok_dom = _active_domain.set(call_domain if exists else None)
            tok_auth = _active_auth.set(authctx)
            tok_store = _active_store.set(_DOCUMENT_STORE)
            try:
                await _send_and_record(
                    streamable_multi_app,
                    inner_scope,
                    replay,
                    send,
                    started=started,
                    domain=tel_domain,
                    tool=tool,
                    key_id=key_id,
                    authenticated=True,
                    domain_exists=exists,
                )
            finally:
                if slot:
                    _KEY_LIMITER.release(slot)
                _active_store.reset(tok_store)
                _active_auth.reset(tok_auth)
                _active_domain.reset(tok_dom)
                _active_config.reset(tok_cfg)
                _telemetry_key_id.reset(tok_tel)
            return

        resp = JSONResponse(
            {"error": "Not found. Use /d/{scope}/mcp, /mcp, or /d/{scope}/sse."},
            status_code=404,
        )
        await resp(scope, receive, send)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette):
        loop = asyncio.get_running_loop()
        stopping = asyncio.Event()

        def _on_sigterm() -> None:
            stopping.set()

        try:
            loop.add_signal_handler(signal.SIGTERM, _on_sigterm)
        except (NotImplementedError, RuntimeError):
            pass
        async with mcp.session_manager.run():
            async with mcp_multi.session_manager.run():
                yield
        reset_telemetry_store()
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.remove_signal_handler(signal.SIGTERM)

    app = Starlette(
        routes=[
            Route("/health", endpoint=health_endpoint, methods=["GET"]),
            Route("/healthz", endpoint=healthz_endpoint, methods=["GET"]),
            Route("/readyz", endpoint=readyz_endpoint, methods=["GET"]),
            Mount("/", app=domain_dispatcher),
        ],
        lifespan=lifespan,
        middleware=[Middleware(RequestLogMiddleware)],
    )
    app.state.server_config = cfg
    app.state.fastmcp = mcp
    app.state.fastmcp_multi = mcp_multi
    app.state.document_store = _DOCUMENT_STORE
    return app


class _LazyASGI:
    def __init__(self) -> None:
        self._app: Any = None

    def _ensure(self) -> Any:
        if self._app is None:
            self._app = create_app()
        return self._app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._ensure()(scope, receive, send)


app = _LazyASGI()


def main() -> None:
    import uvicorn

    load_env_file(default_env_file())
    cfg = ServerConfig.from_env()
    transport = (os.getenv("MCP_TRANSPORT") or "http").strip().lower()

    if transport == "stdio":
        if not cfg.default_domain:
            raise ValueError("MCP_TRANSPORT=stdio requires MCP_DEFAULT_DOMAIN.")
        store = build_document_store(cfg)
        store.resolve_scope_root(cfg.default_domain)
        global _DOCUMENT_STORE
        _DOCUMENT_STORE = store
        mcp = build_fastmcp(cfg)
        tok_cfg = _active_config.set(cfg)
        tok_dom = _active_domain.set(cfg.default_domain)
        tok_auth = _active_auth.set(None)
        tok_store = _active_store.set(store)
        try:
            mcp.run(transport="stdio")
        finally:
            _active_store.reset(tok_store)
            _active_auth.reset(tok_auth)
            _active_domain.reset(tok_dom)
            _active_config.reset(tok_cfg)
        return

    host = (os.getenv("MCP_HOST") or "0.0.0.0").strip()
    port = int(os.getenv("MCP_PORT") or "8090")
    config = uvicorn.Config(
        create_app(cfg),
        host=host,
        port=port,
        timeout_graceful_shutdown=20,
        lifespan="on",
    )
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
