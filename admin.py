"""Tela de gestão local do esqueleto ZidsVault.

Serve a interface em português e as ações que o repositório já documenta:
health do mcp-rag-memory e do gate público, listar/criar domínio a partir de
_template, inicializar JSON de runtime vazios, kill switch de escrita,
allowlist pública e tokens (só o SHA-256 fica no disco).

Não recria corpus, tokens nem allowlist do uso anterior. Bind padrão em
127.0.0.1. Host, porta e URL pública vêm de ADMIN_HOST, ADMIN_PORT e
ADMIN_PUBLIC_URL / ADMIN_PUBLIC_DOMAIN.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request as UrlRequest
from urllib.request import urlopen

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import Receive, Scope, Send

from api_keys import (
    KeyNotFoundError,
    KeyStoreError,
    build_key_store,
    default_keys_path,
    normalize_scopes,
)
from db import build_document_store, default_env_file, load_env_file, storage_backend
from oidc_auth import (
    OidcAuthError,
    OidcConfig,
    OidcConfigError,
    OidcRoleError,
    Principal,
    looks_like_jwt,
)
from storage import (
    ForbiddenScopeError,
    InvalidScopeError,
    ScopeError,
    validate_scope_id,
)
from telemetry import empty_metrics, get_telemetry_store, summarize_events

WRITE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
PUBLIC_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,256}$")
MCP_WRITE_POSTGRES_DISABLED = (
    "MCP write is fail-closed with STORAGE_BACKEND=postgres until a shared write store exists."
)


def mcp_local_write_enabled() -> bool:
    return storage_backend() != "postgres"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
PROXY_HEADERS = ("forwarded", "x-forwarded-for", "x-real-ip")
MAX_JSON_FILE = 1 << 20
ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "admin_static"
MANAGEMENT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def _now() -> datetime:
    return datetime.now().astimezone().replace(microsecond=0)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None or not val.strip():
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _env_path(name: str, default: Path) -> Path:
    raw = (os.getenv(name) or "").strip()
    return Path(raw) if raw else default


def _repo_root() -> Path:
    return ROOT


class AdminConfig:
    def __init__(self) -> None:
        root = _repo_root()
        self.vault_dir = _env_path(
            "RAG_MEMORY_VAULT_DIR",
            _env_path("VAULT_DIR", root / "vault"),
        )
        self.write_tokens = _env_path("MCP_WRITE_TOKENS_FILE", root / "data" / "write" / "write-tokens.json")
        self.write_kill = _env_path("MCP_WRITE_KILL_FILE", root / "data" / "write" / "write-kill.json")
        self.public_tokens = _env_path(
            "GATE_TOKENS_FILE",
            root / "mcp-rag-public" / "data" / "tokens" / "public-tokens.json",
        )
        self.public_allowed = _env_path(
            "GATE_ALLOWED_FILE",
            root / "mcp-rag-public" / "data" / "state" / "allowed.json",
        )
        self.host = (os.getenv("ADMIN_HOST") or "127.0.0.1").strip() or "127.0.0.1"
        try:
            self.port = int((os.getenv("ADMIN_PORT") or "18090").strip())
        except ValueError:
            self.port = 18090
        if self.port <= 0 or self.port > 65535:
            self.port = 18090
        self.public_domain = (os.getenv("ADMIN_PUBLIC_DOMAIN") or "").strip()
        public_url = (os.getenv("ADMIN_PUBLIC_URL") or "").strip()
        if not public_url:
            display_host = self.public_domain or (
                "127.0.0.1" if self.host in {"0.0.0.0", "::", "[::]"} else self.host
            )
            public_url = f"http://{display_host}:{self.port}"
        self.public_url = public_url.rstrip("/")
        mcp_port = (os.getenv("MCP_PUBLISH_PORT") or "18091").strip() or "18091"
        public_port = (os.getenv("RAG_PUBLIC_PUBLISH_PORT") or "18088").strip() or "18088"
        self.mcp_health_url = (os.getenv("MCP_HEALTH_URL") or f"http://127.0.0.1:{mcp_port}/readyz").strip()
        self.mcp_ready_url = _readyz_url(self.mcp_health_url)
        self.api_keys_file = _env_path("MCP_API_KEYS_FILE", default_keys_path())
        self.public_health_url = (
            os.getenv("RAG_PUBLIC_HEALTH_URL") or f"http://127.0.0.1:{public_port}/healthz"
        ).strip()
        leftover_token = (os.getenv("ADMIN_TOKEN") or "").strip() or (os.getenv("ADMIN_TOKEN_FILE") or "").strip()
        if leftover_token:
            raise ValueError(
                "ADMIN_TOKEN e ADMIN_TOKEN_FILE foram removidos. "
                "Use OIDC/SSO ou bind em loopback (127.0.0.1 / ::1 / localhost)."
            )
        extra_hosts = (os.getenv("ADMIN_ALLOWED_HOSTS") or "").strip()
        self.allowed_hosts = {h.strip().lower() for h in extra_hosts.split(",") if h.strip()}
        self.allowed_hosts.update({"127.0.0.1", "localhost", "[::1]"})
        if self.host not in {"0.0.0.0", "::", "[::]"}:
            self.allowed_hosts.add(self.host.lower())
        if self.public_domain:
            self.allowed_hosts.add(self.public_domain.lower())
            self.allowed_hosts.add(f"{self.public_domain.lower()}:{self.port}")
        parsed = urlparse(self.public_url)
        if parsed.hostname:
            self.allowed_hosts.add(parsed.hostname.lower())
            if parsed.port:
                self.allowed_hosts.add(f"{parsed.hostname.lower()}:{parsed.port}")
            elif parsed.scheme == "http":
                self.allowed_hosts.add(f"{parsed.hostname.lower()}:80")
            elif parsed.scheme == "https":
                self.allowed_hosts.add(f"{parsed.hostname.lower()}:443")
        self.allowed_hosts.add(f"127.0.0.1:{self.port}")
        self.allowed_hosts.add(f"localhost:{self.port}")
        self.init_runtime = _parse_bool(os.getenv("ADMIN_INIT_RUNTIME"), default=True)
        self.https = self.public_url.lower().startswith("https://")
        try:
            self.oidc = OidcConfig.from_env(public_url=self.public_url)
        except OidcConfigError as exc:
            raise ValueError(str(exc)) from exc
        if not self.oidc.enabled and not self.bind_is_loopback():
            raise ValueError(
                "OIDC_ENABLED=false só é permitido com bind em loopback "
                "(127.0.0.1, ::1 ou localhost). Recuse a subida em 0.0.0.0 ou outro IP."
            )
        if not self.oidc.enabled:
            self._refuse_nologin_public_exposure(extra_hosts)

    def bind_is_loopback(self) -> bool:
        return self.host.lower() in LOOPBACK_HOSTS

    def _refuse_nologin_public_exposure(self, extra_hosts: str) -> None:
        if self.public_domain:
            raise ValueError(
                "OIDC_ENABLED=false recusa ADMIN_PUBLIC_DOMAIN. "
                "Gestão sem login só em loopback, sem hostname público."
            )
        for raw in extra_hosts.split(","):
            host = raw.strip().lower()
            if not host:
                continue
            if not _host_is_loopback(host):
                raise ValueError(
                    "OIDC_ENABLED=false recusa ADMIN_ALLOWED_HOSTS fora de loopback."
                )
        parsed = urlparse(self.public_url)
        hostname = (parsed.hostname or "").strip().lower()
        if self.https or (hostname and not _host_is_loopback(hostname)):
            raise ValueError(
                "OIDC_ENABLED=false recusa ADMIN_PUBLIC_URL https ou fora de loopback."
            )


def _json_error(message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"ok": False, "error": message}, status_code=status)


def _readyz_url(health_url: str) -> str:
    trimmed = health_url.rstrip("/")
    if trimmed.endswith("/healthz"):
        return trimmed[: -len("/healthz")] + "/readyz"
    if trimmed.endswith("/health"):
        return trimmed[: -len("/health")] + "/readyz"
    if trimmed.endswith("/readyz"):
        return trimmed
    return trimmed + "/readyz"


def _read_json_file(path: Path) -> Any:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JSON_FILE:
        raise ValueError(f"Arquivo inválido: {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        data = b""
        while len(data) <= MAX_JSON_FILE:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > MAX_JSON_FILE:
            raise ValueError(f"Arquivo grande demais: {path.name}")
        return json.loads(data.decode("utf-8"))
    finally:
        os.close(fd)


def _write_json_file(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.is_symlink():
        raise ValueError(f"Recusa gravar em symlink: {path.name}")
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _file_status(path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {"path": str(path), "exists": False, "valid": False}
    try:
        obj = _read_json_file(path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        info["exists"] = path.exists()
        info["error"] = str(exc)
        return info
    if obj is None:
        return info
    info["exists"] = True
    info["valid"] = isinstance(obj, dict)
    return info


def ensure_runtime_files(cfg: AdminConfig) -> list[str]:
    """Cria JSON de runtime vazios e fail-closed. Não sobrescreve arquivo existente."""
    created: list[str] = []
    specs = (
        (cfg.write_tokens, {"version": 1, "tokens": []}),
        (cfg.write_kill, {"version": 1, "kill_switch": True}),
        (cfg.public_tokens, {"version": 1, "tokens": []}),
        (cfg.public_allowed, {"version": 1, "kill_switch": True, "domains": []}),
        (cfg.api_keys_file, {"version": 1, "keys": []}),
    )
    for path, payload in specs:
        if storage_backend() == "postgres" and path == cfg.api_keys_file:
            continue
        if not mcp_local_write_enabled() and path in {cfg.write_tokens, cfg.write_kill}:
            continue
        if path.exists():
            continue
        _write_json_file(path, payload)
        created.append(str(path))
    return created


def validate_domain_name(name: str) -> str:
    domain = (name or "").strip()
    if not domain:
        raise ValueError("Informe o nome do domínio.")
    try:
        return validate_scope_id(domain)
    except ForbiddenScopeError as exc:
        raise ValueError(f"O nome '{domain}' é reservado.") from exc
    except InvalidScopeError as exc:
        raise ValueError("Use letras, números, '-', '_' e '.' entre segmentos (ex.: setor ou setor.projeto).") from exc


def _store_for(vault_dir: Path):
    return build_document_store(vault_dir)


def list_domains(vault_dir: Path) -> list[dict[str, Any]]:
    return [
        {
            "name": item.name,
            "has_domain_md": item.has_domain_md,
            "has_contextos": item.has_contextos,
            "has_conhecimento": item.has_conhecimento,
        }
        for item in _store_for(vault_dir).list_scopes()
    ]


def _replace_placeholders(root: Path, domain: str) -> None:
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() not in {".md", ".txt"}:
            continue
        text = path.read_text(encoding="utf-8")
        if "{{domain}}" in text:
            path.write_text(text.replace("{{domain}}", domain), encoding="utf-8")


def _create_postgres_domain_from_template(vault_dir: Path, domain: str) -> dict[str, Any]:
    store = _store_for(vault_dir)
    template = vault_dir / "Dominios" / "_template"
    if not template.is_dir():
        raise ValueError("Pasta vault/Dominios/_template não encontrada.")
    if store.scope_exists(domain):
        raise ValueError(f"O domínio '{domain}' já existe.")
    try:
        store.create_scope(domain)
    except ScopeError as exc:
        raise ValueError(str(exc)) from exc
    for path in sorted(template.rglob("*.md")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.resolve().relative_to(template.resolve()).as_posix()
        text = path.read_text(encoding="utf-8").replace("{{domain}}", domain)
        store.put_document(domain, rel, text)
    return {"name": domain, "path": f"postgres:{domain}"}


def create_domain_from_template(vault_dir: Path, name: str) -> dict[str, Any]:
    domain = validate_domain_name(name)
    if storage_backend() == "postgres":
        return _create_postgres_domain_from_template(vault_dir, domain)
    template = (vault_dir / "Dominios" / "_template").resolve()
    dest_parent = (vault_dir / "Dominios").resolve()
    dest = (dest_parent / domain).resolve()
    if not template.is_dir():
        raise ValueError("Pasta vault/Dominios/_template não encontrada.")
    if not dest.is_relative_to(dest_parent) or dest == dest_parent:
        raise ValueError("Caminho de domínio inválido.")
    if dest.exists():
        raise ValueError(f"O domínio '{domain}' já existe.")
    shutil.copytree(template, dest, symlinks=False, dirs_exist_ok=False)
    _replace_placeholders(dest, domain)
    return {"name": domain, "path": str(dest)}


def read_domain_manifest(vault_dir: Path, name: str) -> dict[str, Any]:
    domain = validate_domain_name(name)
    store = _store_for(vault_dir)
    if storage_backend() == "postgres":
        if not store.scope_exists(domain):
            raise ValueError(f"Domínio '{domain}' não encontrado.")
        text = ""
        try:
            _, text = store.read_note(domain, "DOMAIN.md")
        except FileNotFoundError:
            text = ""
        return {"name": domain, "domain_md": text, "notes": store.list_notes(domain)}
    root = (vault_dir / "Dominios" / domain).resolve()
    parent = (vault_dir / "Dominios").resolve()
    if not root.is_relative_to(parent) or not root.is_dir():
        raise ValueError(f"Domínio '{domain}' não encontrado.")
    manifest = root / "DOMAIN.md"
    text = ""
    if manifest.is_file() and not manifest.is_symlink():
        text = manifest.read_text(encoding="utf-8", errors="replace")
    notes = store.list_notes(domain)
    return {"name": domain, "domain_md": text, "notes": notes}


def _token_public_view(rec: dict[str, Any], kind: str) -> dict[str, Any]:
    view = {
        "id": rec.get("id"),
        "created_at": rec.get("created_at"),
        "expires_at": rec.get("expires_at"),
        "revoked_at": rec.get("revoked_at") or None,
        "suspended_at": rec.get("suspended_at") or None,
    }
    if kind == "write":
        view["domain"] = rec.get("domain")
    else:
        view["domains"] = rec.get("domains") if isinstance(rec.get("domains"), list) else []
    return view


def _load_tokens(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    obj = _read_json_file(path)
    if obj is None:
        raise FileNotFoundError(path.name)
    if not isinstance(obj, dict) or obj.get("version") != 1 or not isinstance(obj.get("tokens"), list):
        raise ValueError(f"{path.name} inválido.")
    tokens = [t for t in obj["tokens"] if isinstance(t, dict)]
    return obj, tokens


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _clamp_days(raw: Any, maximum: int) -> int:
    try:
        days = int(raw)
    except (TypeError, ValueError):
        days = maximum
    return max(1, min(days, maximum))


def _fetch_health(url: str) -> dict[str, Any]:
    result: dict[str, Any] = {"url": url, "reachable": False}
    try:
        req = UrlRequest(url, method="GET", headers={"Accept": "application/json"})
        with urlopen(req, timeout=2) as resp:
            body = resp.read(65536)
            result["reachable"] = True
            result["status_code"] = getattr(resp, "status", 200)
            try:
                result["body"] = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                result["body"] = {"raw": body.decode("utf-8", errors="replace")[:500]}
    except HTTPError as exc:
        result["reachable"] = True
        result["status_code"] = exc.code
        result["error"] = f"HTTP {exc.code}"
    except (URLError, TimeoutError, OSError) as exc:
        result["error"] = str(getattr(exc, "reason", exc))
    return result


def _mcp_status(cfg: AdminConfig) -> dict[str, Any]:
    ready = _fetch_health(cfg.mcp_ready_url)
    if ready.get("reachable") and isinstance(ready.get("body"), dict):
        return ready
    live = _fetch_health(cfg.mcp_health_url)
    if ready.get("reachable"):
        return ready
    return live if live.get("reachable") else ready


def _key_store(cfg: AdminConfig):
    store = build_key_store(create_file=storage_backend() != "postgres")
    if store is None:
        from api_keys import FileKeyStore

        store = FileKeyStore(cfg.api_keys_file)
        store.ensure_file()
    return store


def _domain_token_names() -> list[str]:
    raw = (os.getenv("MCP_DOMAIN_TOKENS_JSON") or "").strip()
    tokens_file = (os.getenv("MCP_DOMAIN_TOKENS_FILE") or "").strip()
    if tokens_file and not raw:
        try:
            raw = Path(tokens_file).read_text(encoding="utf-8").strip()
        except OSError:
            return []
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, dict):
        return []
    names = []
    for key, value in parsed.items():
        if isinstance(key, str) and isinstance(value, str) and value.strip():
            names.append(key)
    return sorted(names)


def build_status(cfg: AdminConfig) -> dict[str, Any]:
    write_tokens_info = _file_status(cfg.write_tokens)
    write_kill_info = _file_status(cfg.write_kill)
    public_tokens_info = _file_status(cfg.public_tokens)
    public_allowed_info = _file_status(cfg.public_allowed)

    write_kill_on = True
    write_token_count = 0
    if write_kill_info.get("valid"):
        try:
            obj = _read_json_file(cfg.write_kill)
            write_kill_on = not (isinstance(obj, dict) and obj.get("version") == 1 and obj.get("kill_switch") is False)
        except (OSError, ValueError, json.JSONDecodeError):
            write_kill_on = True
    if write_tokens_info.get("valid"):
        try:
            _, tokens = _load_tokens(cfg.write_tokens)
            write_token_count = len(tokens)
        except (OSError, ValueError, FileNotFoundError, json.JSONDecodeError):
            write_tokens_info["valid"] = False

    public_kill_on = True
    allowed_domains: list[str] = []
    public_token_count = 0
    if public_allowed_info.get("valid"):
        try:
            obj = _read_json_file(cfg.public_allowed)
            if isinstance(obj, dict) and obj.get("version") == 1:
                public_kill_on = obj.get("kill_switch") is not False
                raw_domains = obj.get("domains")
                if isinstance(raw_domains, list):
                    allowed_domains = [d for d in raw_domains if isinstance(d, str)]
        except (OSError, ValueError, json.JSONDecodeError):
            public_kill_on = True
    if public_tokens_info.get("valid"):
        try:
            _, tokens = _load_tokens(cfg.public_tokens)
            public_token_count = len(tokens)
        except (OSError, ValueError, FileNotFoundError, json.JSONDecodeError):
            public_tokens_info["valid"] = False

    domains = list_domains(cfg.vault_dir)
    write_ready = bool(write_tokens_info.get("valid") and write_kill_info.get("valid") and not write_kill_on)
    write_enabled = mcp_local_write_enabled()
    if not write_enabled:
        write_ready = False
        write_kill_on = True
        write_token_count = 0
    public_ready = bool(
        public_tokens_info.get("valid") and public_allowed_info.get("valid") and not public_kill_on and allowed_domains
    )

    return {
        "ok": True,
        "service": "zidsvault-admin",
        "bind": {
            "host": cfg.host,
            "port": cfg.port,
            "public_url": cfg.public_url,
            "public_domain": cfg.public_domain or None,
            "loopback": cfg.bind_is_loopback(),
        },
        "vault": {
            "path": str(cfg.vault_dir),
            "dominios_dir": (cfg.vault_dir / "Dominios").is_dir(),
            "template_present": (cfg.vault_dir / "Dominios" / "_template").is_dir(),
            "domains_count": len(domains),
        },
        "mcp": _mcp_status(cfg),
        "public_gate": _fetch_health(cfg.public_health_url),
        "auth": {
            "domain_token_names": _domain_token_names(),
            "global_token_configured": bool((os.getenv("MCP_AUTH_TOKEN") or "").strip()),
            "allow_unauthenticated": _parse_bool(os.getenv("MCP_ALLOW_UNAUTHENTICATED"), default=False),
        },
        "write": {
            "tokens_file": write_tokens_info,
            "kill_file": write_kill_info,
            "kill_switch": write_kill_on,
            "token_count": write_token_count,
            "fail_closed": not write_ready,
            "enabled": write_enabled,
            "reason": None if write_enabled else MCP_WRITE_POSTGRES_DISABLED,
        },
        "public": {
            "tokens_file": public_tokens_info,
            "allowed_file": public_allowed_info,
            "kill_switch": public_kill_on,
            "allowed_domains": allowed_domains,
            "token_count": public_token_count,
            "fail_closed": not public_ready,
        },
    }


def _host_is_loopback(value: str) -> bool:
    host = (value or "").strip().lower()
    if not host:
        return False
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    if host.startswith("::ffff:"):
        host = host[7:]
    return host in LOOPBACK_HOSTS or host == "localhost"


def _client_is_loopback(request: Request) -> bool:
    client = request.client
    if client is None:
        return False
    return _host_is_loopback(client.host or "")


def _nologin_request_denied(request: Request) -> JSONResponse | None:
    for name in PROXY_HEADERS:
        if (request.headers.get(name) or "").strip():
            return _json_error("Acesso local recusado atrás de proxy.", 403)
    if not _client_is_loopback(request):
        return _json_error("Gestão sem login aceita só clientes em loopback.", 403)
    return None


def _csrf_denied(request: Request) -> JSONResponse | None:
    if request.method.upper() not in MUTATING_METHODS:
        return None
    if not request.url.path.startswith("/api/"):
        return None
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        return _json_error("Content-Type application/json é obrigatório.", 415)
    origin = (request.headers.get("origin") or "").strip()
    if origin:
        parsed = urlparse(origin)
        origin_host = (parsed.netloc or "").strip().lower()
        request_host = (request.headers.get("host") or "").strip().lower()
        if not origin_host or origin_host != request_host:
            return _json_error("Origin não permitido.", 403)
    fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if fetch_site and fetch_site != "same-origin":
        return _json_error("Sec-Fetch-Site recusado.", 403)
    return None


def _host_allowed(request: Request, cfg: AdminConfig) -> bool:
    extra_hosts = (os.getenv("ADMIN_ALLOWED_HOSTS") or "").strip()
    if cfg.host in {"0.0.0.0", "::", "[::]"} and not extra_hosts and not cfg.public_domain:
        # Em bind amplo sem lista extra, aceita o Host da requisição; o operador
        # deve restringir ADMIN_ALLOWED_HOSTS ou ADMIN_PUBLIC_DOMAIN em rede aberta.
        host_hdr = (request.headers.get("host") or "").strip().lower()
        return bool(host_hdr)
    host_hdr = (request.headers.get("host") or "").strip().lower()
    if not host_hdr:
        return False
    hostname = host_hdr.split("%")[0]
    if hostname in cfg.allowed_hosts:
        return True
    bare = hostname.rsplit(":", 1)[0] if hostname.count(":") == 1 else hostname
    return bare in cfg.allowed_hosts


class AdminAuth:
    """OIDC JWT when the IdP is configured. Loopback without login when OIDC is off."""

    def __init__(self, cfg: AdminConfig) -> None:
        self.cfg = cfg
        self.required = cfg.oidc.enabled

    def authenticate(self, request: Request) -> tuple[JSONResponse | None, Principal | None]:
        header = (request.headers.get("authorization") or "").strip()
        bearer = ""
        if header.lower().startswith("bearer "):
            bearer = header[7:].strip()

        if self.cfg.oidc.enabled:
            if bearer and looks_like_jwt(bearer):
                try:
                    return None, self.cfg.oidc.verify(bearer)
                except OidcRoleError:
                    return _json_error("Não autorizado.", 403), None
                except (OidcAuthError, OidcConfigError):
                    return _json_error("Não autorizado.", 401), None
            return _json_error("Não autorizado.", 401), None

        if self.cfg.bind_is_loopback():
            return None, Principal.local_admin("open-loopback")
        return _json_error("Não autorizado.", 401), None

    def check(self, request: Request) -> JSONResponse | None:
        error, _principal = self.authenticate(request)
        return error


def _require_admin_auth(request: Request, cfg: AdminConfig) -> JSONResponse | None:
    error, principal = AdminAuth(cfg).authenticate(request)
    if principal is not None:
        request.state.principal = principal
    return error


def _principal(request: Request) -> Principal:
    principal = getattr(request.state, "principal", None)
    if isinstance(principal, Principal):
        return principal
    return Principal.local_admin("open-loopback")


def _rbac(request: Request, minimum: str, domain: str | None = None) -> JSONResponse | None:
    principal = _principal(request)
    if not principal.has_role(minimum):
        return _json_error("Não autorizado.", 403)
    if domain and not principal.allows_scope(domain):
        return _json_error("Não autorizado.", 403)
    return None


def _visible_domains(request: Request, domains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    principal = _principal(request)
    if principal.role == "admin":
        return domains
    return [item for item in domains if principal.allows_scope(str(item.get("name") or ""))]


def _strip_file_path(info: Any) -> Any:
    if not isinstance(info, dict):
        return info
    cleaned = dict(info)
    cleaned.pop("path", None)
    return cleaned


def _status_for_principal(payload: dict[str, Any], principal: Principal, cfg: AdminConfig) -> dict[str, Any]:
    if principal.role == "admin":
        return payload
    out = dict(payload)
    bind = dict(out.get("bind") or {})
    bind.pop("host", None)
    bind.pop("port", None)
    out["bind"] = bind

    vault = dict(out.get("vault") or {})
    vault.pop("path", None)
    visible = [item for item in list_domains(cfg.vault_dir) if principal.allows_scope(item["name"])]
    vault["domains_count"] = len(visible)
    out["vault"] = vault

    mcp = dict(out.get("mcp") or {})
    mcp.pop("url", None)
    mcp.pop("error", None)
    body = mcp.get("body")
    if isinstance(body, dict):
        body = dict(body)
        body.pop("domains", None)
        mcp["body"] = body
    out["mcp"] = mcp

    gate = dict(out.get("public_gate") or {})
    gate.pop("url", None)
    gate.pop("error", None)
    out["public_gate"] = gate

    auth = dict(out.get("auth") or {})
    names = auth.get("domain_token_names") or []
    auth["domain_token_names"] = [name for name in names if isinstance(name, str) and principal.allows_scope(name)]
    out["auth"] = auth

    write = dict(out.get("write") or {})
    write["tokens_file"] = _strip_file_path(write.get("tokens_file"))
    write["kill_file"] = _strip_file_path(write.get("kill_file"))
    out["write"] = write

    public = dict(out.get("public") or {})
    public["tokens_file"] = _strip_file_path(public.get("tokens_file"))
    public["allowed_file"] = _strip_file_path(public.get("allowed_file"))
    allowed = public.get("allowed_domains") or []
    public["allowed_domains"] = [name for name in allowed if isinstance(name, str) and principal.allows_scope(name)]
    out["public"] = public
    return out


class SecurityHeadersMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                headers.append((b"content-security-policy", MANAGEMENT_CSP.encode("latin-1")))
                headers.append((b"x-content-type-options", b"nosniff"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


async def _read_json_body(request: Request) -> dict[str, Any]:
    try:
        payload = await request.json()
    except Exception as exc:  # noqa: BLE001
        raise ValueError("JSON inválido.") from exc
    if not isinstance(payload, dict):
        raise ValueError("O corpo precisa ser um objeto JSON.")
    return payload


def create_app(cfg: AdminConfig | None = None) -> Starlette:
    config = cfg or AdminConfig()
    if config.init_runtime:
        ensure_runtime_files(config)

    async def guard(request: Request) -> JSONResponse | None:
        if not _host_allowed(request, config):
            return _json_error("Host não permitido.", 400)
        if not config.oidc.enabled:
            denied_local = _nologin_request_denied(request)
            if denied_local:
                return denied_local
        denied_csrf = _csrf_denied(request)
        if denied_csrf:
            return denied_csrf
        if request.url.path.startswith("/api/"):
            if config.oidc.enabled:
                header = (request.headers.get("authorization") or "").strip()
                bearer = header[7:].strip() if header.lower().startswith("bearer ") else ""
                if bearer and looks_like_jwt(bearer):
                    try:
                        await config.oidc.ensure_jwks()
                    except (OidcAuthError, OidcConfigError):
                        pass
            return _require_admin_auth(request, config)
        if config.oidc.enabled and request.url.path == "/":
            return None
        return None

    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "zidsvault-admin"})

    async def index(request: Request) -> Response:
        denied = await guard(request)
        if denied:
            return denied
        index_path = STATIC_DIR / "index.html"
        if not index_path.is_file():
            return JSONResponse({"error": "Interface não encontrada."}, status_code=500)
        return FileResponse(index_path)

    async def api_status(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "viewer")
        if denied_role:
            return denied_role
        principal = _principal(request)
        payload = _status_for_principal(build_status(config), principal, config)
        payload["principal"] = {
            "role": principal.role,
            "scopes": list(principal.scopes),
            "auth": principal.auth,
        }
        return JSONResponse(payload)

    async def api_domains(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        if request.method == "GET":
            denied_role = _rbac(request, "viewer")
            if denied_role:
                return denied_role
            return JSONResponse({"ok": True, "domains": _visible_domains(request, list_domains(config.vault_dir))})
        denied_role = _rbac(request, "scope_admin")
        if denied_role:
            return denied_role
        try:
            body = await _read_json_body(request)
            name = str(body.get("name") or "")
            denied_scope = _rbac(request, "scope_admin", name.strip() or None)
            if denied_scope:
                return denied_scope
            created = create_domain_from_template(config.vault_dir, name)
        except ValueError as exc:
            return _json_error(str(exc))
        except OSError as exc:
            return _json_error(f"Falha ao criar domínio: {exc}", 500)
        return JSONResponse({"ok": True, "domain": created}, status_code=201)

    async def api_domain_detail(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "viewer", request.path_params["name"])
        if denied_role:
            return denied_role
        try:
            detail = read_domain_manifest(config.vault_dir, request.path_params["name"])
        except ValueError as exc:
            return _json_error(str(exc), 404)
        return JSONResponse({"ok": True, "domain": detail})

    async def api_runtime_init(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        try:
            created = ensure_runtime_files(config)
        except (OSError, ValueError) as exc:
            return _json_error(str(exc), 500)
        return JSONResponse({"ok": True, "created": created, "status": build_status(config)})

    async def api_write(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "viewer")
        if denied_role:
            return denied_role
        tokens_view: list[dict[str, Any]] = []
        error = None
        if mcp_local_write_enabled():
            try:
                if config.write_tokens.exists():
                    _, tokens = _load_tokens(config.write_tokens)
                    principal = _principal(request)
                    tokens_view = [
                        _token_public_view(t, "write")
                        for t in tokens
                        if principal.allows_scope(str(t.get("domain") or ""))
                    ]
            except (OSError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
                error = str(exc)
        principal = _principal(request)
        write_status = build_status(config)["write"]
        if principal.role != "admin":
            write_status = dict(write_status)
            write_status["tokens_file"] = _strip_file_path(write_status.get("tokens_file"))
            write_status["kill_file"] = _strip_file_path(write_status.get("kill_file"))
        return JSONResponse({"ok": error is None, "error": error, "tokens": tokens_view, "write": write_status})

    async def api_write_kill(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        if not mcp_local_write_enabled():
            return _json_error(MCP_WRITE_POSTGRES_DISABLED, 409)
        try:
            body = await _read_json_body(request)
            if "kill_switch" not in body or not isinstance(body.get("kill_switch"), bool):
                raise ValueError("Envie kill_switch booleano.")
            ensure_runtime_files(config)
            _write_json_file(config.write_kill, {"version": 1, "kill_switch": body["kill_switch"]})
        except ValueError as exc:
            return _json_error(str(exc))
        except OSError as exc:
            return _json_error(str(exc), 500)
        return JSONResponse({"ok": True, "write": build_status(config)["write"]})

    async def api_write_token_create(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "editor")
        if denied_role:
            return denied_role
        if not mcp_local_write_enabled():
            return _json_error(MCP_WRITE_POSTGRES_DISABLED, 409)
        try:
            body = await _read_json_body(request)
            domain = validate_domain_name(str(body.get("domain") or ""))
            denied_scope = _rbac(request, "editor", domain)
            if denied_scope:
                return denied_scope
            existing = {d["name"] for d in list_domains(config.vault_dir)}
            if domain not in existing:
                raise ValueError(f"Crie o domínio '{domain}' antes de emitir token de escrita.")
            days = _clamp_days(body.get("days"), 30)
            ensure_runtime_files(config)
            obj, tokens = _load_tokens(config.write_tokens)
            bearer = secrets.token_urlsafe(32)
            now = _now()
            rec = {
                "id": secrets.token_hex(8),
                "domain": domain,
                "hash": _sha256_hex(bearer),
                "created_at": _iso(now),
                "expires_at": _iso(now + timedelta(days=days)),
            }
            if not WRITE_ID_RE.fullmatch(rec["id"]):
                raise ValueError("Falha ao gerar id do token.")
            tokens.append(rec)
            obj["tokens"] = tokens
            _write_json_file(config.write_tokens, obj)
        except ValueError as exc:
            return _json_error(str(exc))
        except (OSError, FileNotFoundError, json.JSONDecodeError) as exc:
            return _json_error(str(exc), 500)
        return JSONResponse(
            {
                "ok": True,
                "token": _token_public_view(rec, "write"),
                "bearer": bearer,
                "aviso": "Guarde o Bearer agora. O disco só recebe o SHA-256.",
            },
            status_code=201,
        )

    async def api_write_token_revoke(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "editor")
        if denied_role:
            return denied_role
        if not mcp_local_write_enabled():
            return _json_error(MCP_WRITE_POSTGRES_DISABLED, 409)
        token_id = request.path_params["token_id"]
        if not WRITE_ID_RE.fullmatch(token_id):
            return _json_error("Id de token inválido.")
        try:
            obj, tokens = _load_tokens(config.write_tokens)
            found = False
            now = _iso(_now())
            for rec in tokens:
                if rec.get("id") == token_id:
                    denied_scope = _rbac(request, "editor", str(rec.get("domain") or ""))
                    if denied_scope:
                        return denied_scope
                    rec["revoked_at"] = now
                    found = True
                    break
            if not found:
                return _json_error("Token não encontrado.", 404)
            obj["tokens"] = tokens
            _write_json_file(config.write_tokens, obj)
        except (OSError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
            return _json_error(str(exc), 400)
        return JSONResponse({"ok": True, "id": token_id})

    async def api_public(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        tokens_view: list[dict[str, Any]] = []
        error = None
        try:
            if config.public_tokens.exists():
                _, tokens = _load_tokens(config.public_tokens)
                tokens_view = [_token_public_view(t, "public") for t in tokens]
        except (OSError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
            error = str(exc)
        status = build_status(config)
        return JSONResponse({"ok": error is None, "error": error, "tokens": tokens_view, "public": status["public"]})

    async def api_public_kill(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        try:
            body = await _read_json_body(request)
            if "kill_switch" not in body or not isinstance(body.get("kill_switch"), bool):
                raise ValueError("Envie kill_switch booleano.")
            ensure_runtime_files(config)
            current = _read_json_file(config.public_allowed)
            domains: list[str] = []
            if isinstance(current, dict) and isinstance(current.get("domains"), list):
                domains = [d for d in current["domains"] if isinstance(d, str)]
            _write_json_file(
                config.public_allowed,
                {"version": 1, "kill_switch": body["kill_switch"], "domains": domains},
            )
        except ValueError as exc:
            return _json_error(str(exc))
        except (OSError, json.JSONDecodeError) as exc:
            return _json_error(str(exc), 500)
        return JSONResponse({"ok": True, "public": build_status(config)["public"]})

    async def api_public_allowed(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        try:
            body = await _read_json_body(request)
            domain = validate_domain_name(str(body.get("domain") or ""))
            existing = {d["name"] for d in list_domains(config.vault_dir)}
            if domain not in existing:
                raise ValueError(f"O domínio '{domain}' ainda não existe no vault.")
            ensure_runtime_files(config)
            current = _read_json_file(config.public_allowed) or {}
            domains = []
            kill = True
            if isinstance(current, dict):
                kill = not (current.get("version") == 1 and current.get("kill_switch") is False)
                if isinstance(current.get("domains"), list):
                    domains = [d for d in current["domains"] if isinstance(d, str)]
            if domain not in domains:
                domains.append(domain)
            _write_json_file(
                config.public_allowed,
                {"version": 1, "kill_switch": kill, "domains": domains},
            )
        except ValueError as exc:
            return _json_error(str(exc))
        except (OSError, json.JSONDecodeError) as exc:
            return _json_error(str(exc), 500)
        return JSONResponse({"ok": True, "public": build_status(config)["public"]})

    async def api_public_allowed_remove(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        try:
            domain = validate_domain_name(request.path_params["name"])
            current = _read_json_file(config.public_allowed)
            if not isinstance(current, dict):
                raise ValueError("allowed.json ausente ou inválido.")
            domains = [d for d in current.get("domains", []) if isinstance(d, str) and d != domain]
            kill = not (current.get("version") == 1 and current.get("kill_switch") is False)
            _write_json_file(
                config.public_allowed,
                {"version": 1, "kill_switch": kill, "domains": domains},
            )
        except ValueError as exc:
            return _json_error(str(exc))
        except (OSError, json.JSONDecodeError) as exc:
            return _json_error(str(exc), 500)
        return JSONResponse({"ok": True, "public": build_status(config)["public"]})

    async def api_public_token_create(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        try:
            body = await _read_json_body(request)
            raw_domains = body.get("domains")
            if isinstance(raw_domains, str):
                raw_domains = [p.strip() for p in raw_domains.split(",") if p.strip()]
            if not isinstance(raw_domains, list) or not raw_domains:
                raise ValueError("Informe ao menos um domínio.")
            existing = {d["name"] for d in list_domains(config.vault_dir)}
            domains = []
            for item in raw_domains:
                domain = validate_domain_name(str(item))
                if domain not in existing:
                    raise ValueError(f"O domínio '{domain}' ainda não existe no vault.")
                if domain not in domains:
                    domains.append(domain)
            days = _clamp_days(body.get("days"), 90)
            ensure_runtime_files(config)
            obj, tokens = _load_tokens(config.public_tokens)
            bearer = secrets.token_urlsafe(32)
            if not PUBLIC_TOKEN_RE.fullmatch(bearer):
                bearer = secrets.token_hex(24)
            now = _now()
            rec = {
                "id": secrets.token_hex(8),
                "domains": domains,
                "hash": _sha256_hex(bearer),
                "created_at": _iso(now),
                "expires_at": _iso(now + timedelta(days=days)),
            }
            tokens.append(rec)
            obj["tokens"] = tokens
            _write_json_file(config.public_tokens, obj)
        except ValueError as exc:
            return _json_error(str(exc))
        except (OSError, FileNotFoundError, json.JSONDecodeError) as exc:
            return _json_error(str(exc), 500)
        return JSONResponse(
            {
                "ok": True,
                "token": _token_public_view(rec, "public"),
                "bearer": bearer,
                "aviso": "Guarde o Bearer agora. O disco só recebe o SHA-256.",
            },
            status_code=201,
        )

    async def api_public_token_revoke(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "admin")
        if denied_role:
            return denied_role
        token_id = request.path_params["token_id"]
        if not WRITE_ID_RE.fullmatch(token_id):
            return _json_error("Id de token inválido.")
        try:
            obj, tokens = _load_tokens(config.public_tokens)
            found = False
            now = _iso(_now())
            for rec in tokens:
                if rec.get("id") == token_id:
                    rec["revoked_at"] = now
                    found = True
                    break
            if not found:
                return _json_error("Token não encontrado.", 404)
            obj["tokens"] = tokens
            _write_json_file(config.public_tokens, obj)
        except (OSError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
            return _json_error(str(exc), 400)
        return JSONResponse({"ok": True, "id": token_id})

    def _metrics_snapshot() -> dict[str, Any]:
        try:
            keys = _key_store(config).list_keys()
        except KeyStoreError:
            keys = []
        active = sum(1 for item in keys if not item.get("revoked_at"))
        try:
            payload = get_telemetry_store().snapshot(active_keys=active, include_events=True)
        except Exception:
            payload = empty_metrics()
            payload["overview"]["active_keys"] = active
        payload["ok"] = True
        return payload

    def _metrics_for(request: Request) -> dict[str, Any]:
        principal = _principal(request)
        payload = _metrics_snapshot()
        events = list(payload.pop("_events", []) or [])
        if principal.role == "admin":
            payload.pop("_events", None)
            return payload
        keys_meta = {}
        try:
            for item in _key_store(config).list_keys():
                keys_meta[str(item.get("id"))] = item
        except KeyStoreError:
            keys_meta = {}
        visible_ids: set[str] = set()
        visible_keys: dict[str, Any] = {}
        scoped_events = [
            item
            for item in events
            if item.get("domain") and principal.allows_scope(str(item.get("domain")))
        ]
        scoped = summarize_events(
            scoped_events,
            active_keys=sum(
                1
                for item in keys_meta.values()
                if not item.get("revoked_at")
                and principal.allows_all_scopes([str(scope) for scope in (item.get("scopes") or [])])
            ),
        )
        for key_id, stats in (scoped.get("keys") or {}).items():
            meta = keys_meta.get(str(key_id))
            if not meta:
                continue
            scopes = [str(scope) for scope in (meta.get("scopes") or [])]
            if scopes and principal.allows_all_scopes(scopes):
                visible_ids.add(str(key_id))
                visible_keys[str(key_id)] = stats
        recent = []
        for item in scoped.get("recent_activity") or []:
            row = dict(item)
            key_id = row.get("key_id")
            if key_id and str(key_id) not in visible_ids:
                row["key_id"] = None
            recent.append(row)
        return {
            "ok": True,
            "overview": scoped["overview"],
            "top_domains": scoped["top_domains"],
            "recent_activity": recent,
            "keys": visible_keys,
        }

    def _enrich_key(item: dict[str, Any], metrics: dict[str, Any], principal: Principal) -> dict[str, Any]:
        stats = (metrics.get("keys") or {}).get(str(item.get("id"))) or {}
        view = dict(item)
        view["last_used_at"] = stats.get("last_used_at") or item.get("last_used_at")
        view["total_requests"] = int(stats.get("total_requests") or 0)
        view["recent_requests"] = int(stats.get("recent_requests") or 0)
        view["errors"] = int(stats.get("errors") or 0)
        view["avg_latency_ms"] = stats.get("avg_latency_ms")
        accessed_ok = list(stats.get("domains_ok") or [])
        accessed_all = list(stats.get("domains") or [])
        allowed = [str(scope) for scope in (item.get("scopes") or [])]
        if principal.role == "admin":
            accessed = accessed_all
        else:
            pool = accessed_ok or [name for name in accessed_all if name in allowed]
            accessed = [name for name in pool if principal.allows_scope(str(name)) and str(name) in allowed]
        view["domains_accessed"] = accessed
        view["allowed_domains"] = allowed
        return view

    def _keys_for(request: Request) -> list[dict[str, Any]]:
        principal = _principal(request)
        items = _key_store(config).list_keys()
        metrics = _metrics_snapshot()
        visible = items if principal.role == "admin" else []
        if principal.role != "admin":
            for item in items:
                scopes = [str(scope) for scope in (item.get("scopes") or [])]
                if scopes and principal.allows_all_scopes(scopes):
                    visible.append(item)
        return [_enrich_key(item, metrics, principal) for item in visible]

    async def api_metrics(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "viewer")
        if denied_role:
            return denied_role
        return JSONResponse(_metrics_for(request))

    async def api_keys(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        if request.method == "GET":
            denied_role = _rbac(request, "viewer")
            if denied_role:
                return denied_role
            try:
                keys = _keys_for(request)
            except KeyStoreError as exc:
                return _json_error(str(exc), 503)
            return JSONResponse({"ok": True, "keys": keys})
        denied_role = _rbac(request, "scope_admin")
        if denied_role:
            return denied_role
        try:
            body = await _read_json_body(request)
            scopes = normalize_scopes(body.get("scopes") or body.get("domains"))
            denied_scope = None
            if not _principal(request).allows_all_scopes(scopes):
                denied_scope = _json_error("Não autorizado.", 403)
            if denied_scope:
                return denied_scope
            existing = {d["name"] for d in list_domains(config.vault_dir)}
            for scope in scopes:
                if scope not in existing:
                    raise ValueError(f"Crie o domínio '{scope}' antes de emitir a chave.")
            rec, bearer = _key_store(config).issue(
                scopes,
                name=str(body.get("name") or ""),
                actor=_principal(request).subject or _principal(request).role,
            )
        except ValueError as exc:
            return _json_error(str(exc))
        except KeyStoreError as exc:
            return _json_error(str(exc), 503)
        return JSONResponse(
            {
                "ok": True,
                "key": rec,
                "bearer": bearer,
                "aviso": "Guarde o Bearer agora. O armazenamento só recebe o SHA-256.",
            },
            status_code=201,
        )

    def _load_owned_key(request: Request, key_id: str) -> tuple[JSONResponse | None, dict[str, Any] | None]:
        try:
            keys = _key_store(config).list_keys()
        except KeyStoreError as exc:
            return _json_error(str(exc), 503), None
        found = next((item for item in keys if item.get("id") == key_id), None)
        if found is None:
            return _json_error("Chave não encontrada.", 404), None
        scopes = [str(scope) for scope in (found.get("scopes") or [])]
        if not _principal(request).allows_all_scopes(scopes):
            return _json_error("Não autorizado.", 403), None
        return None, found

    async def api_key_rotate(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "scope_admin")
        if denied_role:
            return denied_role
        key_id = request.path_params["key_id"]
        missing, _found = _load_owned_key(request, key_id)
        if missing:
            return missing
        try:
            rec, bearer = _key_store(config).rotate(
                key_id, actor=_principal(request).subject or _principal(request).role
            )
        except KeyNotFoundError:
            return _json_error("Chave não encontrada.", 404)
        except KeyStoreError as exc:
            return _json_error(str(exc), 400)
        return JSONResponse(
            {
                "ok": True,
                "key": rec,
                "bearer": bearer,
                "aviso": "Guarde o Bearer agora. O token anterior deixou de valer.",
            }
        )

    async def api_key_revoke(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "scope_admin")
        if denied_role:
            return denied_role
        key_id = request.path_params["key_id"]
        missing, _found = _load_owned_key(request, key_id)
        if missing:
            return missing
        try:
            rec = _key_store(config).revoke(
                key_id, actor=_principal(request).subject or _principal(request).role
            )
        except KeyNotFoundError:
            return _json_error("Chave não encontrada.", 404)
        except KeyStoreError as exc:
            return _json_error(str(exc), 400)
        return JSONResponse({"ok": True, "key": rec})

    async def api_key_delete(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "scope_admin")
        if denied_role:
            return denied_role
        key_id = request.path_params["key_id"]
        missing, _found = _load_owned_key(request, key_id)
        if missing:
            return missing
        try:
            _key_store(config).delete(
                key_id, actor=_principal(request).subject or _principal(request).role
            )
        except KeyNotFoundError:
            return _json_error("Chave não encontrada.", 404)
        except KeyStoreError as exc:
            return _json_error(str(exc), 400)
        return JSONResponse({"ok": True, "id": key_id})

    async def api_config(request: Request) -> JSONResponse:
        denied = await guard(request)
        if denied:
            return denied
        denied_role = _rbac(request, "viewer")
        if denied_role:
            return denied_role
        principal = _principal(request)
        bind: dict[str, Any] = {
            "host": config.host,
            "port": config.port,
            "public_url": config.public_url,
            "public_domain": config.public_domain or None,
            "auth_required": AdminAuth(config).required,
            "https": config.https,
            "oidc_enabled": config.oidc.enabled,
            "oidc_authorize_url": config.oidc.authorize_url or None,
            "oidc_client_id": config.oidc.client_id or None,
            "oidc_redirect_url": config.oidc.redirect_url or None,
        }
        if principal.role == "admin":
            bind["mcp_health_url"] = config.mcp_health_url
            bind["public_health_url"] = config.public_health_url
        else:
            bind.pop("host", None)
            bind.pop("port", None)
        return JSONResponse(
            {
                "ok": True,
                "bind": bind,
                "principal": {
                    "role": principal.role,
                    "scopes": list(principal.scopes),
                    "auth": principal.auth,
                },
            }
        )

    routes = [
        Route("/healthz", endpoint=healthz, methods=["GET"]),
        Route("/", endpoint=index, methods=["GET"]),
        Route("/api/status", endpoint=api_status, methods=["GET"]),
        Route("/api/config", endpoint=api_config, methods=["GET"]),
        Route("/api/domains", endpoint=api_domains, methods=["GET", "POST"]),
        Route("/api/domains/{name}", endpoint=api_domain_detail, methods=["GET"]),
        Route("/api/runtime/init", endpoint=api_runtime_init, methods=["POST"]),
        Route("/api/write", endpoint=api_write, methods=["GET"]),
        Route("/api/write/kill", endpoint=api_write_kill, methods=["POST"]),
        Route("/api/write/tokens", endpoint=api_write_token_create, methods=["POST"]),
        Route("/api/write/tokens/{token_id}/revoke", endpoint=api_write_token_revoke, methods=["POST"]),
        Route("/api/public", endpoint=api_public, methods=["GET"]),
        Route("/api/public/kill", endpoint=api_public_kill, methods=["POST"]),
        Route("/api/public/allowed", endpoint=api_public_allowed, methods=["POST"]),
        Route("/api/public/allowed/{name}", endpoint=api_public_allowed_remove, methods=["DELETE"]),
        Route("/api/public/tokens", endpoint=api_public_token_create, methods=["POST"]),
        Route("/api/public/tokens/{token_id}/revoke", endpoint=api_public_token_revoke, methods=["POST"]),
        Route("/api/metrics", endpoint=api_metrics, methods=["GET"]),
        Route("/api/keys", endpoint=api_keys, methods=["GET", "POST"]),
        Route("/api/keys/{key_id}/rotate", endpoint=api_key_rotate, methods=["POST"]),
        Route("/api/keys/{key_id}/revoke", endpoint=api_key_revoke, methods=["POST"]),
        Route("/api/keys/{key_id}", endpoint=api_key_delete, methods=["DELETE"]),
        Mount("/static", app=StaticFiles(directory=str(STATIC_DIR)), name="static"),
    ]
    app = Starlette(routes=routes, middleware=[Middleware(SecurityHeadersMiddleware)])
    app.state.admin_config = config
    return app


def main() -> None:
    import uvicorn

    load_env_file(default_env_file())
    cfg = AdminConfig()
    if cfg.init_runtime:
        created = ensure_runtime_files(cfg)
        if created:
            sys.stdout.write("runtime vazio criado:\n" + "\n".join(created) + "\n")
    if cfg.oidc.enabled:
        sys.stdout.write("gestão com OIDC/SSO; JWT obrigatório nas rotas /api/.\n")
        if cfg.https:
            sys.stdout.write("URL pública HTTPS: termine TLS no proxy e mantenha ADMIN_PUBLIC_URL em https://.\n")
    elif cfg.bind_is_loopback():
        sys.stdout.write("gestão local em loopback sem login (OIDC desligado).\n")
    sys.stdout.write(f"gestão em {cfg.public_url} (bind {cfg.host}:{cfg.port})\n")
    sys.stdout.flush()
    uvicorn.run(create_app(cfg), host=cfg.host, port=cfg.port)


if __name__ == "__main__":
    main()
