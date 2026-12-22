#!/usr/bin/env python3
"""Concurrent usability and multi-role load harness for ZidsVault MCP.

Exercises allowed reads, out-of-scope 403, invalid/revoked 401, and a
controlled burst that should hit 429. Prints a terminal summary and
populates server metrics for the management dashboard.

Does not print bearers. Pass keys through the environment, a JSON file, or
stdin. Do not put tokens on the command line.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from storage import ScopeError, validate_scope_id  # noqa: E402

MCP_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "usability-bench", "version": "0"},
    },
}
MCP_SEARCH = {
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {"name": "search_vault_knowledge", "arguments": {"query": "isolamento", "limit": 3}},
}
MCP_LIST = {
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {"name": "list_memories", "arguments": {}},
}
MCP_LIST_DOMAINS = {
    "jsonrpc": "2.0",
    "id": 4,
    "method": "tools/call",
    "params": {"name": "list_authorized_domains", "arguments": {}},
}

ENV_KEYS = {
    "single": "ZV_BENCH_KEY_SINGLE",
    "multi": "ZV_BENCH_KEY_MULTI",
    "revoked": "ZV_BENCH_KEY_REVOKED",
    "burst": "ZV_BENCH_KEY_BURST",
}


@dataclass
class Sample:
    role: str
    expected: int | None
    status: int
    latency_ms: float
    ok: bool


@dataclass
class RolePlan:
    name: str
    bearer: str | None
    domain: str
    payload: dict[str, Any]
    expected: int | None
    repeats: int = 4
    multi: bool = False


@dataclass
class Summary:
    samples: list[Sample] = field(default_factory=list)
    started: float = 0.0
    ended: float = 0.0

    def add(self, sample: Sample) -> None:
        self.samples.append(sample)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def mcp_call(
    base_url: str,
    domain: str,
    bearer: str | None,
    payload: dict[str, Any],
    timeout: float,
    *,
    multi: bool = False,
) -> tuple[int, float]:
    url = base_url.rstrip("/") + ("/mcp" if multi else f"/d/{domain}/mcp")
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    body = json.dumps(payload).encode("utf-8")
    req = Request(url, data=body, headers=headers, method="POST")
    started = time.perf_counter()
    try:
        with urlopen(req, timeout=timeout) as resp:
            resp.read(65536)
            status = int(getattr(resp, "status", 200))
    except HTTPError as exc:
        status = int(exc.code)
        try:
            exc.read(1024)
        except Exception:
            pass
    except (URLError, TimeoutError, OSError):
        status = 0
    latency_ms = (time.perf_counter() - started) * 1000.0
    return status, latency_ms


def _ok_status(status: int, expected: int | None) -> bool:
    if expected is None:
        return status in {200, 202, 406}
    if expected == 200:
        return status in {200, 202, 406}
    return status == expected


def run_plan(base_url: str, plan: RolePlan, timeout: float, summary: Summary, lock: threading.Lock) -> None:
    for _ in range(max(1, plan.repeats)):
        status, latency = mcp_call(
            base_url, plan.domain, plan.bearer, plan.payload, timeout, multi=plan.multi
        )
        sample = Sample(
            role=plan.name,
            expected=plan.expected,
            status=status,
            latency_ms=latency,
            ok=_ok_status(status, plan.expected),
        )
        with lock:
            summary.add(sample)


def print_summary(summary: Summary) -> None:
    elapsed = max(0.001, summary.ended - summary.started)
    total = len(summary.samples)
    latencies = [item.latency_ms for item in summary.samples]
    throughput = total / elapsed
    sys.stdout.write("ZidsVault usability bench\n")
    sys.stdout.write(f"requests: {total}\n")
    sys.stdout.write(f"throughput_rps: {throughput:.2f}\n")
    sys.stdout.write(f"p50_latency_ms: {_percentile(latencies, 50):.1f}\n")
    sys.stdout.write(f"p95_latency_ms: {_percentile(latencies, 95):.1f}\n")
    by_role: dict[str, list[Sample]] = {}
    for item in summary.samples:
        by_role.setdefault(item.role, []).append(item)
    sys.stdout.write("role                  n   success  expected_block  other\n")
    for role, items in by_role.items():
        success = sum(1 for item in items if item.ok and (item.expected in {None, 200}))
        blocked = sum(1 for item in items if item.ok and item.expected in {401, 403, 429})
        other = len(items) - success - blocked
        sys.stdout.write(
            f"{role:<20} {len(items):>3}  {success:>7}  {blocked:>14}  {other:>5}\n"
        )
    matched = sum(1 for item in summary.samples if item.ok)
    sys.stdout.write(f"matched_expectations: {matched}/{total}\n")
    if latencies:
        sys.stdout.write(f"avg_latency_ms: {statistics.mean(latencies):.1f}\n")
    sys.stdout.flush()


def _parse_keys_payload(raw: str) -> dict[str, str]:
    text = raw.strip()
    if not text:
        return {}
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SystemExit("Arquivo/stdin de chaves precisa ser um objeto JSON.") from exc
    if not isinstance(obj, dict):
        raise SystemExit("Arquivo/stdin de chaves precisa ser um objeto JSON.")
    out: dict[str, str] = {}
    aliases = {
        "single": ("single", "key_single", "ZV_BENCH_KEY_SINGLE"),
        "multi": ("multi", "key_multi", "ZV_BENCH_KEY_MULTI"),
        "revoked": ("revoked", "key_revoked", "ZV_BENCH_KEY_REVOKED"),
        "burst": ("burst", "key_burst", "ZV_BENCH_KEY_BURST"),
        "invalid": ("invalid", "key_invalid", "ZV_BENCH_KEY_INVALID"),
    }
    for dest, names in aliases.items():
        for name in names:
            value = obj.get(name)
            if isinstance(value, str) and value.strip():
                out[dest] = value.strip()
                break
    return out


def load_keys(args: argparse.Namespace) -> dict[str, str]:
    keys = {
        "single": (os.getenv(ENV_KEYS["single"]) or "").strip(),
        "multi": (os.getenv(ENV_KEYS["multi"]) or "").strip(),
        "revoked": (os.getenv(ENV_KEYS["revoked"]) or "").strip(),
        "burst": (os.getenv(ENV_KEYS["burst"]) or "").strip(),
        "invalid": (os.getenv("ZV_BENCH_KEY_INVALID") or "zv_invalid_usability_bench_token").strip(),
    }
    payload: dict[str, str] = {}
    if args.keys_file:
        path = Path(args.keys_file)
        payload = _parse_keys_payload(path.read_text(encoding="utf-8"))
    elif args.keys_stdin:
        payload = _parse_keys_payload(sys.stdin.read())
    for name, value in payload.items():
        if value:
            keys[name] = value
    return keys


def validate_domains(domain_a: str, domain_b: str) -> tuple[str, str]:
    try:
        left = validate_scope_id(domain_a)
        right = validate_scope_id(domain_b)
    except ScopeError as exc:
        raise SystemExit(f"Domínio inválido: {exc}") from exc
    return left, right


def default_plans(args: argparse.Namespace, keys: dict[str, str]) -> list[RolePlan]:
    plans: list[RolePlan] = []
    if keys.get("single"):
        plans.append(RolePlan("single-domain", keys["single"], args.domain_a, MCP_SEARCH, 200, args.repeats))
        plans.append(RolePlan("single-read", keys["single"], args.domain_a, MCP_LIST, 200, args.repeats))
        plans.append(RolePlan("single-oos", keys["single"], args.domain_b, MCP_INIT, 403, args.repeats))
    if keys.get("multi"):
        plans.append(RolePlan("multi-domain-a", keys["multi"], args.domain_a, MCP_SEARCH, 200, args.repeats))
        plans.append(RolePlan("multi-domain-b", keys["multi"], args.domain_b, MCP_LIST, 200, args.repeats))
        search_a = {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "search_vault_knowledge",
                "arguments": {"domain": args.domain_a, "query": "isolamento", "limit": 3},
            },
        }
        plans.append(
            RolePlan("multi-endpoint", keys["multi"], args.domain_a, MCP_LIST_DOMAINS, 200, args.repeats, True)
        )
        plans.append(RolePlan("multi-endpoint-search", keys["multi"], args.domain_a, search_a, 200, args.repeats, True))
    if keys.get("invalid"):
        plans.append(RolePlan("invalid-key", keys["invalid"], args.domain_a, MCP_INIT, 401, args.repeats))
    if keys.get("revoked"):
        plans.append(RolePlan("revoked-key", keys["revoked"], args.domain_a, MCP_INIT, 401, args.repeats))
    if keys.get("burst"):
        plans.append(
            RolePlan("burst-429", keys["burst"], args.domain_a, MCP_INIT, 429, max(args.burst, args.repeats))
        )
    if not any(keys.get(name) for name in ("single", "multi", "revoked", "burst")):
        raise SystemExit(
            "Informe ao menos uma chave em ZV_BENCH_KEY_SINGLE, ZV_BENCH_KEY_MULTI, "
            "ZV_BENCH_KEY_REVOKED ou ZV_BENCH_KEY_BURST, ou via --keys-file/--keys-stdin."
        )
    return plans


def run_harness(args: argparse.Namespace) -> Summary:
    args.domain_a, args.domain_b = validate_domains(args.domain_a, args.domain_b)
    keys = load_keys(args)
    plans = default_plans(args, keys)
    summary = Summary(started=time.perf_counter())
    lock = threading.Lock()
    workers = max(1, int(args.concurrency))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_plan, args.mcp_url, plan, args.timeout, summary, lock) for plan in plans]
        for future in as_completed(futures):
            future.result()
    summary.ended = time.perf_counter()
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Concurrent ZidsVault MCP usability harness.")
    parser.add_argument("--mcp-url", default="http://127.0.0.1:18091")
    parser.add_argument("--domain-a", default="alpha")
    parser.add_argument("--domain-b", default="beta")
    parser.add_argument("--keys-file", default="")
    parser.add_argument("--keys-stdin", action="store_true")
    parser.add_argument("--concurrency", type=int, default=6)
    parser.add_argument("--repeats", type=int, default=4)
    parser.add_argument("--burst", type=int, default=12)
    parser.add_argument("--timeout", type=float, default=8.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    summary = run_harness(args)
    print_summary(summary)
    matched = sum(1 for item in summary.samples if item.ok)
    return 0 if matched == len(summary.samples) else 1


if __name__ == "__main__":
    raise SystemExit(main())
