"""Store and checks for MCP write tokens.

Lê só os nomes exatos write-tokens.json e write-kill.json (O_NOFOLLOW).
Relê por (inode, mtime, tamanho). Fail-closed: arquivo ilegível/inválido, ou
kill ausente/não booleano, recusa todas as escritas e não conserva cache antigo.

Este módulo não importa FastMCP; as tools em server.py chamam require_write().
Nunca loga Bearer nem Authorization.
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
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")
MAX_SCOPE_LENGTH = 128
EXACT_TOKENS_NAME = "write-tokens.json"
EXACT_KILL_NAME = "write-kill.json"
MAX_JSON_FILE = 1 << 20
DEFAULT_MAX_TTL = timedelta(hours=720)  # 30 * 24 h, contrato §6 / WT-02
DEFAULT_RATE = 20
DEFAULT_MAX_BYTES = 1 << 20  # 1 MiB
FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.DOTALL)

# Sentinela: parse/leitura falhou. Não é um valor utilizável.
BROKEN = object()


def _now() -> datetime:
    return datetime.now().astimezone()


def _parse_ts(s) -> datetime | None:
    if not isinstance(s, str) or not s.strip():
        return None
    try:
        t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        return None
    return t


def _read_json_nofollow(path: str):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JSON_FILE:
            raise ValueError("arquivo invalido")
        data = b""
        while len(data) <= MAX_JSON_FILE:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > MAX_JSON_FILE:
            raise ValueError("arquivo grande demais")
        return (st.st_ino, st.st_mtime_ns, st.st_size), json.loads(data.decode("utf-8"))
    finally:
        os.close(fd)


class _Cached:
    """Cache por (inode, mtime, tamanho). Qualquer erro => BROKEN e esquece o valor anterior."""

    def __init__(self, path: str, expected_name: str, parse):
        self.path = path
        self.expected_name = expected_name
        self.parse = parse
        self.key = None
        self.value = BROKEN

    def get(self):
        try:
            if os.path.basename(self.path) != self.expected_name:
                raise ValueError("nome de arquivo nao permitido")
            st = os.lstat(self.path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError("nao e arquivo regular")
            key = (st.st_ino, st.st_mtime_ns, st.st_size)
            if key != self.key:
                k2, obj = _read_json_nofollow(self.path)
                parsed = self.parse(obj)
                if parsed is BROKEN:
                    raise ValueError("conteudo invalido")
                self.value, self.key = parsed, k2
        except Exception:
            self.key, self.value = None, BROKEN
        return self.value


def parse_write_tokens(obj):
    """Devolve lista de registros ou BROKEN se o arquivo for inválido."""
    if not isinstance(obj, dict) or obj.get("version") != 1:
        return BROKEN
    tokens = obj.get("tokens")
    if not isinstance(tokens, list):
        return BROKEN
    out: list[dict] = []
    for t in tokens:
        if not isinstance(t, dict):
            return BROKEN
        h = t.get("hash")
        tid = t.get("id")
        domain = t.get("domain")
        if not isinstance(h, str) or not HASH_RE.fullmatch(h):
            return BROKEN
        if not isinstance(tid, str) or not ID_RE.fullmatch(tid):
            return BROKEN
        if not isinstance(domain, str) or len(domain) > MAX_SCOPE_LENGTH or not DOMAIN_RE.fullmatch(domain):
            return BROKEN
        out.append(t)
    return out


def parse_write_kill(obj):
    """True = escrita desligada, False = kill off (escrita permitida pelas outras regras).

    Contrato §6 / WT-05: {}, null, kill_switch ausente ou não booleano => escrita desligada.
    Só kill_switch is False libera (do ponto de vista do kill).
    JSON ilegível cai no _Cached como BROKEN (recusa escrita).
    """
    if obj is None or not isinstance(obj, dict):
        return True
    ks = obj.get("kill_switch", BROKEN)
    if ks is False and obj.get("version") == 1:
        return False
    return True


def parse_allowed_domains(obj):
    """Conjunto de domínios publicados, ou BROKEN se o arquivo for inválido.

    Não usa o kill_switch público para decidir escrita: só a lista `domains`.
    Lista vazia = nenhum público.
    """
    if not isinstance(obj, dict) or obj.get("version") != 1:
        return BROKEN
    doms = obj.get("domains")
    if not isinstance(doms, list):
        return BROKEN
    return frozenset(
        d for d in doms if isinstance(d, str) and len(d) <= MAX_SCOPE_LENGTH and DOMAIN_RE.fullmatch(d)
    )


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def content_sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def token_write_valid(rec: dict, domain: str, now: datetime, max_ttl: timedelta) -> bool:
    """M4: revalida expires, created, teto 720 h, revoked, suspended, domínio, graça."""
    if rec.get("revoked_at"):
        return False
    if rec.get("suspended_at"):
        return False
    if rec.get("domain") != domain:
        return False
    exp = _parse_ts(rec.get("expires_at"))
    created = _parse_ts(rec.get("created_at"))
    if exp is None or created is None:
        return False
    if exp <= now:
        return False
    if exp - created > max_ttl:
        return False
    grace = rec.get("grace_until") or ""
    if isinstance(grace, str) and grace.strip():
        until = _parse_ts(grace)
        if until is None or now >= until:
            return False
        if until > exp:
            return False
    return True


def find_valid_write_token(
    tokens: list[dict], bearer: str, domain: str, now: datetime, max_ttl: timedelta
) -> dict | None:
    if not bearer or not tokens:
        return None
    digest = sha256_hex(bearer)
    found = None
    for rec in tokens:
        h = rec.get("hash")
        if not isinstance(h, str) or not hmac.compare_digest(h, digest):
            continue
        if token_write_valid(rec, domain, now, max_ttl):
            found = rec
            break
    return found


def oidc_frontmatter_id(subject: str) -> str:
    digest = hashlib.sha256((subject or "").encode("utf-8")).hexdigest()[:12]
    return "oidc:" + digest


@dataclass(frozen=True)
class AuthContext:
    domain: str
    bearer: str
    kind: str  # "domain-bearer" | "write-token" | "global-bearer" | "api-key" | "oidc"
    key_id: str | None = None
    role: str | None = None
    scopes: tuple[str, ...] = ()
    subject: str | None = None


@dataclass(frozen=True)
class WriteDecision:
    ok: bool
    error: str | None
    token_id: str | None  # id completo; logar só 4 chars


class WriteAuthStore:
    def __init__(
        self,
        tokens_file: str,
        kill_file: str,
        allowed_file: str | None,
        versions_dir: str | None,
        max_ttl: timedelta = DEFAULT_MAX_TTL,
        rate_per_min: int = DEFAULT_RATE,
        max_bytes: int = DEFAULT_MAX_BYTES,
        clock=None,
        mono=None,
    ):
        self.tokens_file = tokens_file
        self.kill_file = kill_file
        self.allowed_file = allowed_file or ""
        self.versions_dir = versions_dir or ""
        self.max_ttl = max_ttl
        self.rate_per_min = rate_per_min
        self.max_bytes = max_bytes
        self.clock = clock or _now
        self.mono = mono or time.monotonic
        self.tokens = _Cached(tokens_file, EXACT_TOKENS_NAME, parse_write_tokens)
        self.kill = _Cached(kill_file, EXACT_KILL_NAME, parse_write_kill)
        self.allowed = (
            _Cached(allowed_file, os.path.basename(allowed_file), parse_allowed_domains)
            if allowed_file
            else None
        )
        self._hits: dict[str, deque] = {}

    def session_write_token(self, bearer: str, domain: str) -> dict | None:
        """Token de escrita válido para autenticar a sessão /d/<dom>/mcp (kill e allowed não entram)."""
        tokens = self.tokens.get()
        if tokens is BROKEN or not isinstance(tokens, list):
            return None
        return find_valid_write_token(tokens, bearer, domain, self.clock(), self.max_ttl)

    def _rate_ok(self, key: str) -> bool:
        now = self.mono()
        dq = self._hits.setdefault(key, deque())
        while dq and now - dq[0] > 60:
            dq.popleft()
        if len(dq) >= self.rate_per_min:
            return False
        dq.append(now)
        return True

    def require_write(
        self,
        ctx: AuthContext,
        tool: str,
        rel_path: str,
        content: str | None,
        domain_tokens: dict[str, str],
    ) -> WriteDecision:
        if tool == "delete_memory":
            self.log(ok=False, token_id=None, tool=tool, path=rel_path, reason="delete_refused")
            return WriteDecision(False, "Error: write refused (delete_memory is disabled in v1).", None)

        # A1(b) e kill / store: sempre revalidados (M2, M4).
        tokens = self.tokens.get()
        kill = self.kill.get()
        if tokens is BROKEN or kill is BROKEN:
            self.log(ok=False, token_id=None, tool=tool, path=rel_path, reason="store_broken")
            return WriteDecision(False, "Error: write refused (write-token store unreadable).", None)
        if self.allowed is not None:
            pub = self.allowed.get()
            if pub is BROKEN:
                self.log(ok=False, token_id=None, tool=tool, path=rel_path, reason="allowed_broken")
                return WriteDecision(False, "Error: write refused (allowed.json unreadable).", None)
            if ctx.domain in pub:
                self.log(ok=False, token_id=None, tool=tool, path=rel_path, reason="public_domain")
                return WriteDecision(
                    False, "Error: write refused (domain is published; origin writes are blocked).", None
                )

        if content is not None:
            raw = content.encode("utf-8")
            if len(raw) > self.max_bytes:
                self.log(ok=False, token_id=None, tool=tool, path=rel_path, reason="too_large")
                return WriteDecision(False, "Error: write refused (content exceeds size limit).", None)

        if kill is True:
            self.log(ok=False, token_id=None, tool=tool, path=rel_path, reason="kill")
            return WriteDecision(False, "Error: write refused (write kill switch is on).", None)

        rec = find_valid_write_token(tokens, ctx.bearer, ctx.domain, self.clock(), self.max_ttl)
        if rec is None:
            self.log(ok=False, token_id=None, tool=tool, path=rel_path, reason="no_write_token")
            return WriteDecision(False, "Error: write refused (a write token is required).", None)
        tid = rec.get("id") if isinstance(rec.get("id"), str) else None
        if not self._rate_ok(tid or "unknown"):
            self.log(ok=False, token_id=tid, tool=tool, path=rel_path, reason="rate")
            return WriteDecision(False, "Error: write refused (rate limit).", tid)
        return WriteDecision(True, None, tid)

    def log(
        self,
        *,
        ok: bool,
        token_id: str | None,
        tool: str,
        path: str,
        reason: str | None = None,
        sha: str | None = None,
    ):
        rec = {
            "ts": _now().replace(microsecond=0).isoformat(),
            "evt": "rag-write",
            "ok": ok,
            "tool": tool,
            "path": path,
            "id": (token_id or "")[:4] or "-",
        }
        if reason:
            rec["reason"] = reason
        if sha:
            rec["sha256"] = sha
        sys.stdout.write(json.dumps(rec, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    def apply_frontmatter(self, content: str, token_id: str, now: datetime | None = None) -> str:
        stamp = (now or self.clock()).astimezone().replace(microsecond=0).isoformat()
        # id completo não é o Bearer; o log usa só 4 chars
        new_keys = {"zids_write_id": token_id, "zids_write_at": stamp}
        m = FRONTMATTER_RE.match(content)
        if not m:
            body = "".join(f"{k}: {v}\n" for k, v in new_keys.items())
            return f"---\n{body}---\n{content}"
        existing = m.group(1)
        lines = existing.splitlines()
        seen = set()
        out_lines = []
        for line in lines:
            if ":" not in line:
                out_lines.append(line)
                continue
            k = line.split(":", 1)[0].strip()
            if k in new_keys:
                out_lines.append(f"{k}: {new_keys[k]}")
                seen.add(k)
            else:
                out_lines.append(line)
        for k, v in new_keys.items():
            if k not in seen:
                out_lines.append(f"{k}: {v}")
        rest = content[m.end() :]
        return "---\n" + "\n".join(out_lines) + "\n---\n" + rest

    def version_copy(self, src: Path, domain: str) -> None:
        """Copia a nota anterior para fora da árvore do domínio (antes de replace/update)."""
        if not self.versions_dir:
            raise OSError("MCP_WRITE_VERSIONS_DIR is not configured")
        root = Path(self.versions_dir)
        dest_dir = root / domain
        dest_dir.mkdir(parents=True, exist_ok=True)
        # recusa se dest_dir ou root forem symlink
        if dest_dir.is_symlink() or root.is_symlink():
            raise OSError("versions dir must not be a symlink")
        stamp = self.clock().strftime("%Y%m%d%H%M%S")
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", src.name)[:80] or "note.md"
        dest = dest_dir / f"{stamp}-{secrets.token_hex(4)}-{safe}"
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError("source is not a regular file")
            data = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                data += chunk
        finally:
            os.close(fd)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        out = os.open(dest, flags, 0o640)
        try:
            os.write(out, data)
            os.fsync(out)
        finally:
            os.close(out)


def store_from_env(env: dict[str, str] | None = None) -> WriteAuthStore:
    e = os.environ if env is None else env
    tokens = (e.get("MCP_WRITE_TOKENS_FILE") or "").strip()
    kill = (e.get("MCP_WRITE_KILL_FILE") or "").strip()
    allowed = (e.get("MCP_PUBLIC_ALLOWED_FILE") or "").strip()
    versions = (e.get("MCP_WRITE_VERSIONS_DIR") or "").strip()
    if not tokens or not kill:
        raise ValueError("MCP_WRITE_TOKENS_FILE and MCP_WRITE_KILL_FILE are required")
    if os.path.basename(tokens) != EXACT_TOKENS_NAME or os.path.basename(kill) != EXACT_KILL_NAME:
        raise ValueError("write token/kill files must be named write-tokens.json and write-kill.json")
    if tokens == kill:
        raise ValueError("MCP_WRITE_TOKENS_FILE and MCP_WRITE_KILL_FILE must be different paths")
    try:
        max_days = int(e.get("MCP_WRITE_MAX_DAYS") or "30")
    except ValueError:
        max_days = 30
    max_days = max(1, min(max_days, 30))
    try:
        rate = int(e.get("MCP_WRITE_RATE_PER_MIN") or str(DEFAULT_RATE))
    except ValueError:
        rate = DEFAULT_RATE
    rate = rate if rate > 0 else DEFAULT_RATE
    try:
        max_bytes = int(e.get("MCP_WRITE_MAX_BYTES") or str(DEFAULT_MAX_BYTES))
    except ValueError:
        max_bytes = DEFAULT_MAX_BYTES
    max_bytes = max_bytes if max_bytes > 0 else DEFAULT_MAX_BYTES
    return WriteAuthStore(
        tokens_file=tokens,
        kill_file=kill,
        allowed_file=allowed or None,
        versions_dir=versions or None,
        max_ttl=timedelta(hours=24 * max_days),
        rate_per_min=rate,
        max_bytes=max_bytes,
    )
