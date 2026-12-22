#!/usr/bin/env bash
# Sobe ou para a demo local no WSL/Linux: gestão, MCP e gate público.
# Não exige tokens reais. Os JSON de runtime ficam fora do git.
set -euo pipefail

find_repo_root() {
  local dir
  dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  while [[ "$dir" != "/" ]]; do
    if [[ -f "$dir/admin.py" && -f "$dir/server.py" ]]; then
      printf '%s\n' "$dir"
      return 0
    fi
    dir="$(dirname "$dir")"
  done
  return 1
}

ROOT="$(find_repo_root)"
RUNTIME_DIR="${ZIDSVAULT_RUNTIME_DIR:-$ROOT/.runtime}"
PID_DIR="$RUNTIME_DIR/pids"
LOG_DIR="$RUNTIME_DIR/logs"
VENV_DIR="$ROOT/.venv"
PYTHON_BIN="$VENV_DIR/bin/python"

usage() {
  cat <<'EOF'
Uso: bash scripts/local-wsl.sh start|stop|status

  start   Sobe gestão, MCP, RAG público e gate.
  stop    Encerra os processos gravados em .runtime/pids.
  status  Mostra se cada processo ainda está no ar.
EOF
}

load_dotenv() {
  local file="$ROOT/.env"
  local line key value
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    value="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    key="${key#"${key%%[![:space:]]*}"}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    if [[ "$value" == \"*\" && "$value" == *\" ]]; then
      value="${value:1:${#value}-2}"
    elif [[ "$value" == \'*\' && "$value" == *\' ]]; then
      value="${value:1:${#value}-2}"
    fi
    if [[ -z "${!key+x}" ]]; then
      export "$key=$value"
    fi
  done < "$file"
}

is_loopback() {
  case "${1,,}" in
    127.0.0.1|localhost|::1|\[::1\]) return 0 ;;
    *) return 1 ;;
  esac
}

port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -ltn | awk '{print $4}' | grep -Eq "[:.]${port}$"
  else
    "$PYTHON_BIN" - "$port" <<'PY'
import socket, sys
port = int(sys.argv[1])
sock = socket.socket()
sock.settimeout(0.3)
try:
    sock.connect(("127.0.0.1", port))
except OSError:
    raise SystemExit(1)
else:
    raise SystemExit(0)
finally:
    sock.close()
PY
  fi
}

pid_alive() {
  local pid="$1"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

read_pid() {
  local file="$PID_DIR/$1.pid"
  [[ -f "$file" ]] || return 1
  tr -d '[:space:]' < "$file"
}

write_runtime_json() {
  local path="$1"
  local payload="$2"
  mkdir -p "$(dirname "$path")"
  if [[ ! -e "$path" ]]; then
    printf '%s\n' "$payload" > "$path"
    chmod 640 "$path" || true
  fi
}

ensure_venv() {
  if [[ ! -x "$PYTHON_BIN" ]]; then
    if ! command -v python3 >/dev/null 2>&1; then
      echo "python3 não encontrado. No WSL: sudo apt install python3 python3-venv python3-pip" >&2
      exit 1
    fi
    python3 -m venv "$VENV_DIR"
  fi
  if ! "$PYTHON_BIN" -c "import starlette, uvicorn, mcp, httpx" >/dev/null 2>&1; then
    "$PYTHON_BIN" -m pip install -q "$ROOT"
  fi
}

wait_http() {
  local url="$1"
  local name="$2"
  local i
  for i in $(seq 1 40); do
    if "$PYTHON_BIN" - "$url" <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=1) as resp:
        raise SystemExit(0 if 200 <= resp.status < 300 else 1)
except Exception:
    raise SystemExit(1)
PY
    then
      return 0
    fi
    sleep 0.25
  done
  echo "Falha: $name não respondeu em $url" >&2
  echo "Veja os logs em $LOG_DIR" >&2
  return 1
}

start_proc() {
  local name="$1"
  shift
  local pid_file="$PID_DIR/$name.pid"
  local log_file="$LOG_DIR/$name.log"
  local existing=""
  if existing="$(read_pid "$name" 2>/dev/null)" && pid_alive "$existing"; then
    echo "$name já está no ar (pid $existing)."
    return 0
  fi
  # setsid/nohup: o processo precisa continuar depois que o .bat fecha a sessão do WSL.
  (
    cd "$ROOT"
    exec setsid "$@"
  ) >>"$log_file" 2>&1 < /dev/null &
  echo $! > "$pid_file"
}

stop_proc() {
  local name="$1"
  local pid=""
  if ! pid="$(read_pid "$name" 2>/dev/null)"; then
    return 0
  fi
  if pid_alive "$pid"; then
    kill "$pid" 2>/dev/null || true
    local i
    for i in $(seq 1 20); do
      pid_alive "$pid" || break
      sleep 0.15
    done
    if pid_alive "$pid"; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$PID_DIR/$name.pid"
}

prepare_public_vault() {
  PUBLIC_VAULT="$VAULT_DIR"
  PUBLIC_READ_ONLY=false
  local ro_dir="$RUNTIME_DIR/vault-ro"
  mkdir -p "$ro_dir"
  if mountpoint -q "$ro_dir" 2>/dev/null; then
    PUBLIC_VAULT="$ro_dir"
    PUBLIC_READ_ONLY=true
    return 0
  fi
  if mount --bind "$VAULT_DIR" "$ro_dir" 2>/dev/null && mount -o remount,ro,bind "$ro_dir" 2>/dev/null; then
    PUBLIC_VAULT="$ro_dir"
    PUBLIC_READ_ONLY=true
    return 0
  fi
  if command -v sudo >/dev/null 2>&1 && sudo -n mount --bind "$VAULT_DIR" "$ro_dir" 2>/dev/null \
    && sudo -n mount -o remount,ro,bind "$ro_dir" 2>/dev/null; then
    PUBLIC_VAULT="$ro_dir"
    PUBLIC_READ_ONLY=true
    return 0
  fi
  echo "Aviso: não foi possível montar o vault público como somente leitura. O RAG público sobe só em 127.0.0.1, atrás do gate."
}

cmd_start() {
  load_dotenv
  mkdir -p "$PID_DIR" "$LOG_DIR"

  ADMIN_PORT="${ADMIN_PORT:-18090}"
  MCP_HOST="${MCP_HOST:-127.0.0.1}"
  MCP_PORT="${MCP_PUBLISH_PORT:-${MCP_PORT:-18091}}"
  PUBLIC_MCP_PORT="${ZIDSVAULT_PUBLIC_MCP_PORT:-18092}"
  GATE_PORT="${RAG_PUBLIC_PUBLISH_PORT:-${GATE_PORT:-18088}}"
  VAULT_DIR="${RAG_MEMORY_VAULT_DIR:-${VAULT_DIR:-$ROOT/vault}}"

  # Sem OIDC, a gestão só sobe em loopback. O WSL2 encaminha 127.0.0.1 do Windows.
  ADMIN_HOST="${ADMIN_HOST:-127.0.0.1}"

  ensure_venv

  oidc_on=0
  case "${OIDC_ENABLED:-}" in
    1|true|TRUE|yes|YES|on|ON) oidc_on=1 ;;
  esac
  if [[ -n "${OIDC_ISSUER:-}" ]]; then
    oidc_on=1
  fi
  if [[ -n "${ADMIN_TOKEN:-}" || -n "${ADMIN_TOKEN_FILE:-}" ]]; then
    echo "ADMIN_TOKEN foi removido. Use OIDC ou bind em loopback." >&2
    exit 1
  fi
  if [[ "$oidc_on" != "1" ]] && ! is_loopback "$ADMIN_HOST"; then
    echo "OIDC_ENABLED=false só é permitido com ADMIN_HOST em loopback (127.0.0.1 / ::1 / localhost)." >&2
    exit 1
  fi

  write_runtime_json "$ROOT/data/write/write-tokens.json" '{"version": 1, "tokens": []}'
  write_runtime_json "$ROOT/data/write/write-kill.json" '{"version": 1, "kill_switch": true}'
  write_runtime_json "$ROOT/mcp-rag-public/data/tokens/public-tokens.json" '{"version": 1, "tokens": []}'
  write_runtime_json "$ROOT/mcp-rag-public/data/state/allowed.json" '{"version": 1, "kill_switch": true, "domains": []}'
  mkdir -p "$ROOT/data/write-versions" "$ROOT/data/keys" "$ROOT/data/metrics"
  write_runtime_json "$ROOT/data/keys/api-keys.json" '{"version": 1, "keys": []}'

  local mcp_auth_env=()
  if [[ -n "${MCP_DOMAIN_TOKENS_JSON:-}" || -n "${MCP_DOMAIN_TOKENS_FILE:-}" || -n "${MCP_AUTH_TOKEN:-}" || -n "${MCP_AUTH_TOKEN_FILE:-}" ]]; then
    mcp_auth_env=()
  else
    mcp_auth_env=(MCP_ALLOW_UNAUTHENTICATED=true)
    echo "MCP local: o arquivo de tokens de escrita está ativo, então a rota MCP exige Bearer."
  fi

  local existing_admin=""
  if port_in_use "$ADMIN_PORT"; then
    existing_admin="$(read_pid admin 2>/dev/null || true)"
    if ! pid_alive "$existing_admin"; then
      echo "Porta $ADMIN_PORT já está em uso." >&2
      exit 1
    fi
  fi

  export RAG_MEMORY_VAULT_DIR="$VAULT_DIR"
  export MCP_WRITE_TOKENS_FILE="$ROOT/data/write/write-tokens.json"
  export MCP_WRITE_KILL_FILE="$ROOT/data/write/write-kill.json"
  export MCP_WRITE_VERSIONS_DIR="$ROOT/data/write-versions"
  export GATE_TOKENS_FILE="$ROOT/mcp-rag-public/data/tokens/public-tokens.json"
  export GATE_ALLOWED_FILE="$ROOT/mcp-rag-public/data/state/allowed.json"
  export ADMIN_INIT_RUNTIME=true
  export MCP_API_KEYS_FILE="$ROOT/data/keys/api-keys.json"
  export MCP_METRICS_FILE="$ROOT/data/metrics/mcp-calls.json"
  export MCP_HEALTH_URL="http://127.0.0.1:${MCP_PORT}/readyz"
  export RAG_PUBLIC_HEALTH_URL="http://127.0.0.1:${GATE_PORT}/healthz"
  export ADMIN_PUBLIC_URL="${ADMIN_PUBLIC_URL:-http://127.0.0.1:${ADMIN_PORT}}"

  start_proc mcp env \
    MCP_HOST="$MCP_HOST" \
    MCP_PORT="$MCP_PORT" \
    MCP_TRANSPORT=http \
    MCP_ALLOWED_HOSTS="localhost:*,127.0.0.1:*" \
    MCP_API_KEYS_FILE="$MCP_API_KEYS_FILE" \
    MCP_METRICS_FILE="$MCP_METRICS_FILE" \
    "${mcp_auth_env[@]}" \
    "$PYTHON_BIN" "$ROOT/server.py"

  prepare_public_vault
  local public_env=(
    RAG_MEMORY_VAULT_DIR="$PUBLIC_VAULT"
    MCP_HOST=127.0.0.1
    MCP_PORT="$PUBLIC_MCP_PORT"
    MCP_TRANSPORT=http
    MCP_ALLOW_UNAUTHENTICATED=true
    MCP_ALLOWED_HOSTS="localhost:*,127.0.0.1:*,127.0.0.1:${PUBLIC_MCP_PORT}"
  )
  if [[ "$PUBLIC_READ_ONLY" == true ]]; then
    public_env+=(MCP_READ_ONLY=true)
  fi
  start_proc rag-public env "${public_env[@]}" "$PYTHON_BIN" "$ROOT/server.py"

  start_proc gate env \
    GATE_TOKENS_FILE="$GATE_TOKENS_FILE" \
    GATE_ALLOWED_FILE="$GATE_ALLOWED_FILE" \
    GATE_UPSTREAM="http://127.0.0.1:${PUBLIC_MCP_PORT}" \
    GATE_UPSTREAM_HOST="127.0.0.1:${PUBLIC_MCP_PORT}" \
    GATE_PORT="$GATE_PORT" \
    GATE_DENIED="${GATE_DENIED:-_template}" \
    "$PYTHON_BIN" "$ROOT/mcp-rag-public/gate/gate.py"

  start_proc admin env \
    ADMIN_HOST="$ADMIN_HOST" \
    ADMIN_PORT="$ADMIN_PORT" \
    ADMIN_PUBLIC_URL="$ADMIN_PUBLIC_URL" \
    MCP_HEALTH_URL="$MCP_HEALTH_URL" \
    RAG_PUBLIC_HEALTH_URL="$RAG_PUBLIC_HEALTH_URL" \
    MCP_WRITE_TOKENS_FILE="$MCP_WRITE_TOKENS_FILE" \
    MCP_WRITE_KILL_FILE="$MCP_WRITE_KILL_FILE" \
    MCP_API_KEYS_FILE="$MCP_API_KEYS_FILE" \
    MCP_METRICS_FILE="$MCP_METRICS_FILE" \
    GATE_TOKENS_FILE="$GATE_TOKENS_FILE" \
    GATE_ALLOWED_FILE="$GATE_ALLOWED_FILE" \
    RAG_MEMORY_VAULT_DIR="$VAULT_DIR" \
    "$PYTHON_BIN" "$ROOT/admin.py"

  wait_http "http://127.0.0.1:${MCP_PORT}/healthz" "MCP"
  wait_http "http://127.0.0.1:${PUBLIC_MCP_PORT}/healthz" "RAG público"
  wait_http "http://127.0.0.1:${GATE_PORT}/healthz" "gate"
  wait_http "http://127.0.0.1:${ADMIN_PORT}/healthz" "gestão"

  echo "Gestão: ${ADMIN_PUBLIC_URL}"
  echo "MCP: http://127.0.0.1:${MCP_PORT}/healthz"
  echo "Gate: http://127.0.0.1:${GATE_PORT}/healthz"
  echo "Logs: $LOG_DIR"
}

cmd_stop() {
  mkdir -p "$PID_DIR"
  stop_proc admin
  stop_proc gate
  stop_proc rag-public
  stop_proc mcp
  local ro_dir="$RUNTIME_DIR/vault-ro"
  if mountpoint -q "$ro_dir" 2>/dev/null; then
    umount "$ro_dir" 2>/dev/null || sudo -n umount "$ro_dir" 2>/dev/null || true
  fi
  echo "Processos locais encerrados."
}

cmd_status() {
  local name pid
  for name in admin mcp rag-public gate; do
    if pid="$(read_pid "$name" 2>/dev/null)" && pid_alive "$pid"; then
      echo "$name: no ar (pid $pid)"
    else
      echo "$name: parado"
    fi
  done
}

case "${1:-}" in
  start) cmd_start ;;
  stop) cmd_stop ;;
  status) cmd_status ;;
  *) usage; exit 1 ;;
esac
