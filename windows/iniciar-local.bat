@echo off
setlocal EnableExtensions
cd /d "%~dp0\.."

where wsl >nul 2>&1
if errorlevel 1 (
  echo WSL nao encontrado. Instale o WSL com uma distro Linux e tente de novo.
  exit /b 1
)

set "OPEN_PORT=%ADMIN_PORT%"
if not defined OPEN_PORT set "OPEN_PORT=18090"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-admin-port.ps1" -Port %OPEN_PORT%
set "PORT_STATUS=%ERRORLEVEL%"
if "%PORT_STATUS%"=="1" exit /b 1
if "%PORT_STATUS%"=="2" (
  echo Gestao ja esta no ar em http://127.0.0.1:%OPEN_PORT%
  start "" "http://127.0.0.1:%OPEN_PORT%"
  exit /b 0
)

set "ZIDSVAULT_WINDOWS_LAUNCH=1"
set "WSLENV=ZIDSVAULT_WINDOWS_LAUNCH/u:ADMIN_HOST/u:ADMIN_PORT/u:ADMIN_PUBLIC_URL/u:MCP_HOST/u:MCP_PORT/u:MCP_PUBLISH_PORT/u:MCP_DOMAIN_TOKENS_JSON/u:MCP_DOMAIN_TOKENS_FILE/u:MCP_AUTH_TOKEN/u:MCP_AUTH_TOKEN_FILE/u:RAG_PUBLIC_PUBLISH_PORT/u:GATE_PORT/u:GATE_DENIED/u:ZIDSVAULT_PUBLIC_MCP_PORT/u:RAG_MEMORY_VAULT_DIR/u"

rem Copy through tr so a CRLF checkout still runs under bash.
wsl --cd "%CD%" -- bash -lc "mkdir -p .runtime && tr -d '\r' < scripts/local-wsl.sh > .runtime/local-wsl.sh && bash .runtime/local-wsl.sh start"
if errorlevel 1 (
  echo Falha ao iniciar a demo local no WSL.
  exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0wait-admin.ps1" -Port %OPEN_PORT%
if errorlevel 1 exit /b 1

echo Tela no Windows: http://127.0.0.1:%OPEN_PORT%
start "" "http://127.0.0.1:%OPEN_PORT%"
exit /b 0
