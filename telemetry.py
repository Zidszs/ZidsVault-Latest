"""MCP usage telemetry and per-key last_used_at.

Filesystem mode keeps a rotated JSON file plus in-memory aggregates so the
local dashboard can show metrics. Postgres mode writes versioned tables from
zidsvault-migrate; this module never runs DDL. Records never include bearers,
tokens, request bodies, or filesystem paths.

Unauthenticated 400/401/403/404 responses are counted only in process memory.
They are never persisted as events.
"""

from __future__ import annotations

import json
import os
import queue
import secrets
import stat
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from storage import InvalidScopeError, ScopeError, validate_scope_id

MAX_JSON_FILE = 2 << 20
MAX_EVENTS = 2000
RECENT_WINDOW = timedelta(hours=24)
LAST_USED_THROTTLE_SECONDS = 5.0
EVENT_FLUSH_SECONDS = 1.0
DEFAULT_METRICS_NAME = "mcp-calls.json"
TELEMETRY_PARSE_BYTES = 64 * 1024
POSTGRES_QUEUE_MAXSIZE = 256
POSTGRES_RETENTION_DAYS = 14
POSTGRES_RETENTION_BATCH = 500
POSTGRES_RETENTION_EVERY = 50

KNOWN_TOOLS = frozenset(
    {
        "search_memories",
        "list_memory_paths",
        "read_memory_path",
        "list_memories",
        "add_memory",
        "replace_memory_content",
        "update_memory",
        "delete_memory",
        "search_vault_knowledge",
        "list_authorized_domains",
        "initialize",
        "ping",
        "tools/list",
        "tools/call",
        "notifications/initialized",
        "mcp",
    }
)
PREAUTH_STATUSES = frozenset({400, 401, 403, 404})


def _now() -> datetime:
    return datetime.now().astimezone().replace(microsecond=0)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _parse_ts(raw: Any) -> datetime | None:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def percentile(values: list[int], pct: float) -> int | None:
    if not values:
        return None
    ordered = sorted(int(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return int(round(ordered[low] * (1.0 - weight) + ordered[high] * weight))


def normalize_tool(raw: Any) -> str:
    tool = str(raw or "mcp").strip()[:80] or "mcp"
    if tool in KNOWN_TOOLS:
        return tool
    return "other"


def normalize_domain(raw: Any, *, exists: bool | None = None) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip() or raw.strip() in {"-", "invalid"}:
        return "invalid" if isinstance(raw, str) and raw.strip() else None
    domain = raw.strip()[:128]
    try:
        validate_scope_id(domain)
    except (InvalidScopeError, ScopeError, ValueError):
        return "invalid"
    if exists is False:
        return "invalid"
    return domain


def sanitize_event(raw: dict[str, Any]) -> dict[str, Any]:
    tool = normalize_tool(raw.get("tool"))
    key_id = raw.get("key_id")
    if not isinstance(key_id, str) or not key_id.strip():
        key_id = None
    else:
        key_id = key_id.strip()[:64]
    domain = normalize_domain(raw.get("domain"))
    try:
        status = int(raw.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    try:
        latency_ms = max(0, int(raw.get("latency_ms") or 0))
    except (TypeError, ValueError):
        latency_ms = 0
    result = str(raw.get("result") or _result_for_status(status))[:32]
    ts = _parse_ts(raw.get("ts")) or _now()
    return {
        "ts": _iso(ts),
        "tool": tool,
        "key_id": key_id,
        "domain": domain,
        "status": status,
        "latency_ms": latency_ms,
        "result": result,
    }


def _result_for_status(status: int) -> str:
    if status in {401, 403, 429}:
        return "blocked"
    if 200 <= status < 400:
        return "ok"
    if status >= 400:
        return "error"
    return "unknown"


def tool_from_jsonrpc(body: bytes) -> str:
    if not body:
        return "mcp"
    window = body[:TELEMETRY_PARSE_BYTES]
    try:
        parsed = json.loads(window.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return "mcp"
    items = parsed if isinstance(parsed, list) else [parsed]
    names: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        method = str(item.get("method") or "").strip()
        if method == "tools/call":
            params = item.get("params") if isinstance(item.get("params"), dict) else {}
            name = str(params.get("name") or "tools/call").strip() or "tools/call"
            names.append(normalize_tool(name))
        elif method:
            names.append(normalize_tool(method))
    return names[0] if names else "mcp"


def empty_metrics() -> dict[str, Any]:
    return {
        "ok": True,
        "overview": {
            "total_requests": 0,
            "recent_requests": 0,
            "p50_latency_ms": None,
            "p95_latency_ms": None,
            "error_rate": 0.0,
            "blocked_401": 0,
            "blocked_403": 0,
            "blocked_429": 0,
            "active_keys": 0,
        },
        "top_domains": [],
        "recent_activity": [],
        "keys": {},
    }


def summarize_events(
    events: list[dict[str, Any]],
    *,
    active_keys: int = 0,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or _now()
    cutoff = current - RECENT_WINDOW
    clean = [sanitize_event(item) for item in events]
    recent = [item for item in clean if (_parse_ts(item["ts"]) or current) >= cutoff]
    latencies = [int(item["latency_ms"]) for item in recent] or [int(item["latency_ms"]) for item in clean]
    blocked_401 = sum(1 for item in recent if item["status"] == 401)
    blocked_403 = sum(1 for item in recent if item["status"] == 403)
    blocked_429 = sum(1 for item in recent if item["status"] == 429)
    blocked = blocked_401 + blocked_403 + blocked_429
    recent_count = len(recent)
    domain_counts: dict[str, int] = defaultdict(int)
    key_stats: dict[str, dict[str, Any]] = {}
    for item in clean:
        if item.get("domain"):
            domain_counts[str(item["domain"])] += 1
        key_id = item.get("key_id")
        if not key_id:
            continue
        stats = key_stats.setdefault(
            key_id,
            {
                "total_requests": 0,
                "recent_requests": 0,
                "errors": 0,
                "blocked_401": 0,
                "blocked_403": 0,
                "blocked_429": 0,
                "latency_sum": 0,
                "domains": [],
                "domains_ok": [],
                "last_used_at": None,
            },
        )
        stats["total_requests"] += 1
        stats["latency_sum"] += int(item["latency_ms"])
        ts = item.get("ts")
        if not stats["last_used_at"] or str(ts) > str(stats["last_used_at"]):
            stats["last_used_at"] = ts
        if (_parse_ts(ts) or current) >= cutoff:
            stats["recent_requests"] += 1
        status = int(item["status"])
        if status >= 400:
            stats["errors"] += 1
        if status == 401:
            stats["blocked_401"] += 1
        elif status == 403:
            stats["blocked_403"] += 1
        elif status == 429:
            stats["blocked_429"] += 1
        domain = item.get("domain")
        if domain and domain not in stats["domains"]:
            stats["domains"].append(domain)
        if domain and 200 <= status < 300 and domain not in stats["domains_ok"]:
            stats["domains_ok"].append(domain)
    keys_out: dict[str, Any] = {}
    for key_id, stats in key_stats.items():
        total = int(stats["total_requests"])
        keys_out[key_id] = {
            "total_requests": total,
            "recent_requests": int(stats["recent_requests"]),
            "errors": int(stats["errors"]),
            "blocked_401": int(stats["blocked_401"]),
            "blocked_403": int(stats["blocked_403"]),
            "blocked_429": int(stats["blocked_429"]),
            "avg_latency_ms": int(round(stats["latency_sum"] / total)) if total else None,
            "domains": list(stats["domains"]),
            "domains_ok": list(stats["domains_ok"]),
            "last_used_at": stats["last_used_at"],
        }
    top_domains = [
        {"domain": name, "requests": count}
        for name, count in sorted(domain_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:10]
    ]
    recent_activity = list(reversed(clean[-25:]))
    return {
        "ok": True,
        "overview": {
            "total_requests": len(clean),
            "recent_requests": recent_count,
            "p50_latency_ms": percentile(latencies, 50),
            "p95_latency_ms": percentile(latencies, 95),
            "error_rate": round(blocked / recent_count, 4) if recent_count else 0.0,
            "blocked_401": blocked_401,
            "blocked_403": blocked_403,
            "blocked_429": blocked_429,
            "active_keys": active_keys,
        },
        "top_domains": top_domains,
        "recent_activity": recent_activity,
        "keys": keys_out,
    }


def default_metrics_path() -> Path:
    raw = (os.getenv("MCP_METRICS_FILE") or "").strip()
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parent / "data" / "metrics" / DEFAULT_METRICS_NAME


def _read_json_nofollow(path: Path) -> Any:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JSON_FILE:
        raise ValueError("arquivo de métricas inválido")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        data = b""
        while len(data) <= MAX_JSON_FILE:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        if len(data) > MAX_JSON_FILE:
            raise ValueError("arquivo de métricas grande demais")
        return json.loads(data.decode("utf-8"))
    finally:
        os.close(fd)


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.is_symlink():
        raise ValueError("recusa gravar métricas em symlink")
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _file_signature(path: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return (int(st.st_mtime_ns), int(st.st_size))


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= minimum else default


class FileTelemetryStore:
    """In-memory aggregates with a debounced JSON snapshot for local mode."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_metrics_path()
        self._lock = threading.Lock()
        self._events: deque[dict[str, Any]] = deque(maxlen=MAX_EVENTS)
        self._preauth: dict[int, int] = defaultdict(int)
        self._dirty = False
        self._flush_timer: threading.Timer | None = None
        self._file_sig = _file_signature(self.path)
        self._load(replace=True)

    def _load(self, *, replace: bool = False) -> None:
        try:
            obj = _read_json_nofollow(self.path)
        except (OSError, ValueError, json.JSONDecodeError):
            if replace:
                self._events.clear()
            return
        if not isinstance(obj, dict) or obj.get("version") != 1:
            if replace:
                self._events.clear()
            return
        events = obj.get("events")
        if not isinstance(events, list):
            if replace:
                self._events.clear()
            return
        loaded: list[dict[str, Any]] = []
        for item in events[-MAX_EVENTS:]:
            if isinstance(item, dict):
                loaded.append(sanitize_event(item))
        if replace:
            self._events = deque(loaded, maxlen=MAX_EVENTS)
        else:
            for item in loaded:
                self._events.append(item)
        self._file_sig = _file_signature(self.path)

    def record(self, event: dict[str, Any]) -> None:
        clean = sanitize_event(event)
        with self._lock:
            self._events.append(clean)
            self._dirty = True
            self._schedule_flush_locked()

    def count_preauth(self, status: int) -> None:
        with self._lock:
            self._preauth[int(status)] += 1

    def preauth_counts(self) -> dict[int, int]:
        with self._lock:
            return dict(self._preauth)

    def _schedule_flush_locked(self) -> None:
        if self._flush_timer is not None:
            return
        timer = threading.Timer(EVENT_FLUSH_SECONDS, self._flush_from_timer)
        timer.daemon = True
        self._flush_timer = timer
        timer.start()

    def _flush_from_timer(self) -> None:
        with self._lock:
            self._flush_timer = None
            if self._dirty:
                self._flush_locked()

    def _flush_locked(self) -> None:
        payload = {"version": 1, "events": list(self._events)}
        try:
            _write_json_atomic(self.path, payload)
            self._dirty = False
            self._file_sig = _file_signature(self.path)
        except (OSError, ValueError):
            return

    def flush(self) -> None:
        with self._lock:
            timer = self._flush_timer
            self._flush_timer = None
            if timer is not None:
                timer.cancel()
            self._flush_locked()

    def _reload_if_changed_locked(self) -> None:
        if self._dirty:
            return
        current = _file_signature(self.path)
        if current != self._file_sig:
            self._load(replace=True)

    def snapshot(self, *, active_keys: int = 0, include_events: bool = False) -> dict[str, Any]:
        with self._lock:
            self._reload_if_changed_locked()
            events = list(self._events)
            preauth = dict(self._preauth)
        payload = summarize_events(events, active_keys=active_keys)
        payload["overview"]["blocked_401"] = int(payload["overview"]["blocked_401"]) + int(preauth.get(401, 0))
        if include_events:
            payload["_events"] = events
        return payload

    def close(self) -> None:
        self.flush()


class PostgresTelemetryStore:
    """Call events and last_used_at in PostgreSQL. Schema comes from migrate."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        maxsize = _env_int("MCP_TELEMETRY_QUEUE_MAXSIZE", POSTGRES_QUEUE_MAXSIZE)
        self._queue: queue.Queue[tuple[str, Any] | None] = queue.Queue(maxsize=maxsize)
        self._dropped = 0
        self._preauth: dict[int, int] = defaultdict(int)
        self._last_used: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._conn = None
        self._inserts_since_retention = 0
        self._retention_days = _env_int("MCP_TELEMETRY_RETENTION_DAYS", POSTGRES_RETENTION_DAYS)
        self._worker = threading.Thread(target=self._run, name="zv-telemetry", daemon=True)
        self._worker.start()

    def _connect(self):
        from db import connect

        return connect(self.database_url)

    def _ensure_conn(self):
        conn = self._conn
        if conn is None or getattr(conn, "closed", False):
            conn = self._connect()
            self._conn = conn
        return conn

    def _drop_conn(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            return

    def record(self, event: dict[str, Any]) -> None:
        clean = sanitize_event(event)
        try:
            self._queue.put_nowait(("event", clean))
        except queue.Full:
            with self._lock:
                self._dropped += 1

    def count_preauth(self, status: int) -> None:
        with self._lock:
            self._preauth[int(status)] += 1

    def preauth_counts(self) -> dict[int, int]:
        with self._lock:
            return dict(self._preauth)

    def dropped_count(self) -> int:
        with self._lock:
            return int(self._dropped)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=0.4)
            except queue.Empty:
                self._maybe_retain(force=False)
                continue
            try:
                if item is None:
                    break
                kind, payload = item
                if kind == "event":
                    self._insert_event(payload)
                    self._inserts_since_retention += 1
                    self._maybe_retain(force=False)
                elif kind == "last_used":
                    self._update_last_used(str(payload))
            finally:
                self._queue.task_done()
        self._drain_remaining()
        self._drop_conn()

    def _drain_remaining(self) -> None:
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                return
            try:
                if item is None:
                    continue
                kind, payload = item
                if kind == "event":
                    self._insert_event(payload)
                elif kind == "last_used":
                    self._update_last_used(str(payload))
            finally:
                self._queue.task_done()

    def _insert_event(self, event: dict[str, Any]) -> None:
        try:
            conn = self._ensure_conn()
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO mcp_call_events (ts, tool, key_id, domain, status, latency_ms, result)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        _parse_ts(event["ts"]) or _now(),
                        event["tool"],
                        event["key_id"],
                        event["domain"],
                        event["status"],
                        event["latency_ms"],
                        event["result"],
                    ),
                )
            conn.commit()
        except Exception:
            try:
                if self._conn is not None:
                    self._conn.rollback()
            except Exception:
                pass
            self._drop_conn()

    def _maybe_retain(self, *, force: bool) -> None:
        if not force and self._inserts_since_retention < POSTGRES_RETENTION_EVERY:
            return
        self._inserts_since_retention = 0
        try:
            conn = self._ensure_conn()
            with conn.cursor() as cur:
                cur.execute(
                    """
                    DELETE FROM mcp_call_events
                    WHERE id IN (
                        SELECT id FROM mcp_call_events
                        WHERE ts < now() - (%s * interval '1 day')
                        ORDER BY ts ASC
                        LIMIT %s
                    )
                    """,
                    (self._retention_days, POSTGRES_RETENTION_BATCH),
                )
            conn.commit()
        except Exception:
            try:
                if self._conn is not None:
                    self._conn.rollback()
            except Exception:
                pass
            self._drop_conn()

    def touch_last_used(self, key_id: str) -> None:
        if not key_id:
            return
        now = time.monotonic()
        with self._lock:
            previous = self._last_used.get(key_id, 0.0)
            if now - previous < LAST_USED_THROTTLE_SECONDS:
                return
            self._last_used[key_id] = now
        try:
            self._queue.put_nowait(("last_used", key_id))
        except queue.Full:
            with self._lock:
                self._dropped += 1

    def _update_last_used(self, key_id: str) -> None:
        try:
            conn = self._ensure_conn()
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE api_keys
                    SET last_used_at = now()
                    WHERE id = %s
                      AND revoked_at IS NULL
                      AND (last_used_at IS NULL OR last_used_at < now() - interval '5 seconds')
                    """,
                    (key_id,),
                )
            conn.commit()
        except Exception:
            try:
                if self._conn is not None:
                    self._conn.rollback()
            except Exception:
                pass
            self._drop_conn()

    def snapshot(self, *, active_keys: int = 0, include_events: bool = False) -> dict[str, Any]:
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT ts, tool, key_id, domain, status, latency_ms, result
                        FROM mcp_call_events
                        ORDER BY ts DESC, id DESC
                        LIMIT %s
                        """,
                        (MAX_EVENTS,),
                    )
                    rows = cur.fetchall()
        except Exception:
            payload = empty_metrics()
            payload["overview"]["active_keys"] = active_keys
            return payload
        events = [
            {
                "ts": _iso(row[0]),
                "tool": row[1],
                "key_id": row[2],
                "domain": row[3],
                "status": row[4],
                "latency_ms": row[5],
                "result": row[6],
            }
            for row in reversed(rows)
        ]
        payload = summarize_events(events, active_keys=active_keys)
        with self._lock:
            preauth_401 = int(self._preauth.get(401, 0))
            dropped = int(self._dropped)
        payload["overview"]["blocked_401"] = int(payload["overview"]["blocked_401"]) + preauth_401
        payload["dropped_events"] = dropped
        if include_events:
            payload["_events"] = [sanitize_event(item) for item in events]
        return payload

    def close(self) -> None:
        self._stop.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        self._worker.join(timeout=2.0)
        self._drop_conn()


_STORE: FileTelemetryStore | PostgresTelemetryStore | None = None
_STORE_LOCK = threading.Lock()


def build_telemetry_store() -> FileTelemetryStore | PostgresTelemetryStore:
    from db import require_database_url, storage_backend

    if storage_backend() == "postgres":
        return PostgresTelemetryStore(require_database_url())
    return FileTelemetryStore(default_metrics_path())


def get_telemetry_store() -> FileTelemetryStore | PostgresTelemetryStore:
    global _STORE
    with _STORE_LOCK:
        if _STORE is None:
            _STORE = build_telemetry_store()
        return _STORE


def reset_telemetry_store() -> None:
    global _STORE
    with _STORE_LOCK:
        store = _STORE
        _STORE = None
    if isinstance(store, FileTelemetryStore):
        store.close()
    if isinstance(store, PostgresTelemetryStore):
        store.close()


def record_call(
    *,
    tool: str,
    status: int,
    latency_ms: int,
    domain: str | None = None,
    key_id: str | None = None,
    persist: bool = True,
    domain_exists: bool | None = None,
) -> None:
    try:
        store = get_telemetry_store()
        if not persist:
            counter = getattr(store, "count_preauth", None)
            if callable(counter):
                counter(status)
            return
        store.record(
            {
                "ts": _iso(_now()),
                "tool": tool,
                "key_id": key_id,
                "domain": normalize_domain(domain, exists=domain_exists),
                "status": status,
                "latency_ms": latency_ms,
                "result": _result_for_status(status),
            }
        )
    except Exception:
        return
