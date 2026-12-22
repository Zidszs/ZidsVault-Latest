"""Public read-only gate in front of the unauthenticated RAG instance.

- Per-client Bearer: SHA-256 of the token against public-tokens.json,
  re-read by (inode, mtime, size). Rejects revoked, missing expiry, expired,
  or tokens above the TTL cap.
- Authorizes only token.domains ∩ allowed.json ∩ names outside the denylist.
- Limits: body, response, timeout, req/min and concurrency per token, global
  concurrency, and an auth-failure ceiling.
- Never logs token, Authorization, or query string. Never forwards Authorization/Cookie.
Fail-closed: any file read error means no tokens / no domains.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import time
from collections import deque
from datetime import datetime, timedelta

import httpx

SCOPE_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")
ROUTE_RE = re.compile(r"^/d/([^/]+)/mcp/?$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,256}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
FIXED_DENY = {"_template", ".lixeira", ".trash", ".obsidian", ".git"}
MAX_SCOPE_LENGTH = 128
FWD_REQ_HEADERS = (b"content-type", b"accept", b"mcp-session-id", b"mcp-protocol-version")
FWD_RESP_HEADERS = ("content-type", "mcp-session-id", "mcp-protocol-version")
MAX_JSON_FILE = 1 << 20


def _env_int(name: str, default: int) -> int:
    try:
        v = int(os.environ.get(name, "") or default)
    except ValueError:
        v = default
    return v if v > 0 else default


class Settings:
    def __init__(self, env: dict[str, str] | None = None):
        e = os.environ if env is None else env
        self.tokens_file = e.get("GATE_TOKENS_FILE", "/tokens/public-tokens.json")
        self.allowed_file = e.get("GATE_ALLOWED_FILE", "/state/allowed.json")
        self.upstream = e.get("GATE_UPSTREAM", "http://rag-public:8090").rstrip("/")
        self.upstream_host = e.get("GATE_UPSTREAM_HOST", "rag-public:8090")
        self.max_days = int(e.get("GATE_MAX_DAYS", "90") or 90)
        self.deny = FIXED_DENY | {d.strip().lower() for d in e.get("GATE_DENIED", "").split(",") if d.strip()}
        self.max_body = int(e.get("GATE_MAX_BODY", str(64 * 1024)))
        self.max_resp = int(e.get("GATE_MAX_RESP", str(1 << 20)))
        self.timeout = float(e.get("GATE_TIMEOUT", "20"))
        self.rate_per_min = int(e.get("GATE_RATE_PER_MIN", "30"))
        self.conc_per_token = int(e.get("GATE_CONC_PER_TOKEN", "2"))
        self.conc_global = int(e.get("GATE_CONC_GLOBAL", "8"))
        self.authfail_per_min = int(e.get("GATE_AUTHFAIL_PER_MIN", "60"))


def _read_json_nofollow(path: str):
    """Le JSON pequeno sem seguir symlink. Devolve (chave_de_cache, objeto) ou levanta."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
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
        return (st.st_ino, st.st_mtime_ns, st.st_size), json.loads(data)
    finally:
        os.close(fd)


def _parse_ts(s) -> datetime | None:
    if not isinstance(s, str) or not s:
        return None
    try:
        t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo is not None else None


class _Cached:
    def __init__(self, path: str, parse):
        self.path, self.parse = path, parse
        self.key = None
        self.value = parse(None)

    def get(self):
        try:
            st = os.lstat(self.path)
            key = (st.st_ino, st.st_mtime_ns, st.st_size)
            if key != self.key:
                k2, obj = _read_json_nofollow(self.path)
                self.value, self.key = self.parse(obj), k2
        except Exception:  # fail-closed
            self.key, self.value = None, self.parse(None)
        return self.value


def parse_tokens(obj) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not isinstance(obj, dict) or obj.get("version") != 1 or not isinstance(obj.get("tokens"), list):
        return out
    for t in obj["tokens"]:
        if not isinstance(t, dict):
            continue
        h, doms = t.get("hash"), t.get("domains")
        if not isinstance(h, str) or not HASH_RE.fullmatch(h) or not isinstance(doms, list):
            continue
        out[h] = t
    return out


def parse_allowed(obj) -> frozenset[str]:
    if not isinstance(obj, dict) or obj.get("version") != 1 or obj.get("kill_switch") is not False:
        return frozenset()
    doms = obj.get("domains")
    if not isinstance(doms, list):
        return frozenset()
    return frozenset(
        d
        for d in doms
        if isinstance(d, str) and len(d) <= MAX_SCOPE_LENGTH and SCOPE_RE.fullmatch(d)
    )


def token_valid(rec: dict, domain: str, now: datetime, max_days: int) -> bool:
    if rec.get("revoked_at"):
        return False
    exp, created = _parse_ts(rec.get("expires_at")), _parse_ts(rec.get("created_at"))
    if exp is None or created is None or exp <= now:
        return False
    if exp - created > timedelta(days=max_days, minutes=5):
        return False
    doms = rec.get("domains")
    return isinstance(doms, list) and domain in doms


class Gate:
    def __init__(self, s: Settings, client: httpx.AsyncClient | None = None, clock=time.monotonic):
        self.s = s
        self.tokens = _Cached(s.tokens_file, parse_tokens)
        self.allowed = _Cached(s.allowed_file, parse_allowed)
        self.client = client
        self.clock = clock
        self.global_inflight = 0
        self.tok_inflight: dict[str, int] = {}
        self.tok_hits: dict[str, deque] = {}
        self.authfail: deque = deque()

    # ---- utilidades -------------------------------------------------------
    @staticmethod
    def _log(**kv):
        kv["ts"] = datetime.now().astimezone().isoformat(timespec="seconds")
        sys.stdout.write(json.dumps(kv, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    @staticmethod
    async def _send(send, status: int, body: dict | bytes, headers: list | None = None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode()),
                (b"cache-control", b"no-store")] + (headers or [])
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": raw})

    def _window(self, dq: deque, limit: int) -> bool:
        now = self.clock()
        while dq and now - dq[0] > 60:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        return True

    async def _deny(self, send, status, reason, t0, dom="-", tid="-"):
        self._log(st=status, why=reason, dom=dom, tid=tid, ms=int((self.clock() - t0) * 1000))
        hdr = [(b"www-authenticate", b"Bearer")] if status == 401 else None
        msg = {401: "unauthorized", 404: "not found", 405: "method not allowed", 400: "bad request",
               413: "payload too large", 429: "too many requests", 503: "busy", 502: "bad gateway",
               504: "upstream timeout"}.get(status, "error")
        await self._send(send, status, {"error": msg}, hdr)

    # ---- ASGI -------------------------------------------------------------
    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                m = await receive()
                if m["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif m["type"] == "lifespan.shutdown":
                    if self.client is not None:
                        await self.client.aclose()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        t0 = self.clock()
        path = scope.get("path", "")
        raw = scope.get("raw_path") or b""
        if path == "/healthz" and scope.get("method") == "GET":
            return await self._send(send, 200, {"ok": True})
        m = ROUTE_RE.fullmatch(path)
        # caminho tem que chegar ja normalizado (sem %xx, sem query)
        if not m or raw != path.encode() or scope.get("query_string"):
            return await self._deny(send, 404, "rota", t0)
        dom = m.group(1)
        if len(dom) > MAX_SCOPE_LENGTH or not SCOPE_RE.fullmatch(dom):
            return await self._deny(send, 404, "rota", t0)
        if scope.get("method") != "POST":
            return await self._deny(send, 405, "metodo", t0, dom)

        auth = None
        for k, v in scope.get("headers", []):
            if k == b"authorization":
                if auth is not None:
                    auth = b""  # cabecalho duplicado = recusa
                else:
                    auth = v
        tok = None
        if auth and auth.startswith(b"Bearer "):
            cand = auth[7:].decode("latin-1")
            if TOKEN_RE.fullmatch(cand):
                tok = cand
        rec = None
        if tok is not None:
            h = hashlib.sha256(tok.encode()).hexdigest()
            r = self.tokens.get().get(h)
            if r is not None and hmac.compare_digest(r["hash"], h):
                rec = r
        now = datetime.now().astimezone()
        denied = {part.lower() for part in dom.split(".")} & self.s.deny or dom.lower() in self.s.deny
        ok = (
            rec is not None
            and not denied
            and not any(part.startswith(".") for part in dom.split("."))
            and dom in self.allowed.get()
            and token_valid(rec, dom, now, self.s.max_days)
        )
        if not ok:
            if not self._window(self.authfail, self.s.authfail_per_min):
                return await self._deny(send, 429, "authfail-teto", t0, dom)
            return await self._deny(send, 401, "auth", t0, dom)

        tid = str(rec.get("id") or "")[:4] or "????"
        key = rec["hash"]
        if not self._window(self.tok_hits.setdefault(key, deque()), self.s.rate_per_min):
            return await self._deny(send, 429, "rate", t0, dom, tid)
        if self.tok_inflight.get(key, 0) >= self.s.conc_per_token:
            return await self._deny(send, 429, "conc-token", t0, dom, tid)
        if self.global_inflight >= self.s.conc_global:
            return await self._deny(send, 503, "conc-global", t0, dom, tid)
        self.tok_inflight[key] = self.tok_inflight.get(key, 0) + 1
        self.global_inflight += 1
        try:
            await self._proxy(scope, receive, send, dom, tid, t0)
        finally:
            self.global_inflight -= 1
            self.tok_inflight[key] -= 1
            if not self.tok_inflight[key]:
                del self.tok_inflight[key]

    async def _proxy(self, scope, receive, send, dom, tid, t0):
        body = b""
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    if int(v) > self.s.max_body:
                        return await self._deny(send, 413, "corpo", t0, dom, tid)
                except ValueError:
                    return await self._deny(send, 400, "content-length", t0, dom, tid)
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            body += msg.get("body", b"")
            if len(body) > self.s.max_body:
                return await self._deny(send, 413, "corpo", t0, dom, tid)
            if not msg.get("more_body"):
                break
        hdrs = {"host": self.s.upstream_host}
        for k, v in scope.get("headers", []):
            if k in FWD_REQ_HEADERS:
                hdrs[k.decode()] = v.decode("latin-1")
        if self.client is None:
            self.client = httpx.AsyncClient(timeout=self.s.timeout, follow_redirects=False, trust_env=False)
        try:
            async with asyncio.timeout(self.s.timeout):
                async with self.client.stream("POST", f"{self.s.upstream}/d/{dom}/mcp", content=body,
                                              headers=hdrs) as r:
                    out = b""
                    async for chunk in r.aiter_bytes():  # decodificado; content-encoding nao e repassado
                        out += chunk
                        if len(out) > self.s.max_resp:
                            return await self._deny(send, 502, "resposta-grande", t0, dom, tid)
                    rh = [(k.encode(), r.headers[k].encode("latin-1")) for k in FWD_RESP_HEADERS if k in r.headers]
                    status = r.status_code
        except (TimeoutError, httpx.TimeoutException):
            return await self._deny(send, 504, "timeout", t0, dom, tid)
        except httpx.HTTPError:
            return await self._deny(send, 502, "upstream", t0, dom, tid)
        rh += [(b"content-length", str(len(out)).encode()), (b"cache-control", b"no-store")]
        await send({"type": "http.response.start", "status": status, "headers": rh})
        await send({"type": "http.response.body", "body": out})
        self._log(st=status, why="ok", dom=dom, tid=tid, ms=int((self.clock() - t0) * 1000))


def main() -> None:
    import uvicorn

    s = Settings()
    uvicorn.run(Gate(s), host="0.0.0.0", port=_env_int("GATE_PORT", 8088), access_log=False,
                server_header=False, date_header=False, proxy_headers=False,
                limit_concurrency=s.conc_global * 4, timeout_keep_alive=5, log_level="warning")


if __name__ == "__main__":
    main()
