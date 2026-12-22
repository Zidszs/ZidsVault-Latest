@echo off
setlocal EnableExtensions
cd /d "%~dp0\.."

where wsl >nul 2>&1
if errorlevel 1 (
  echo WSL nao encontrado.
  exit /b 1
)

wsl --cd "%CD%" -- bash -lc "mkdir -p .runtime && tr -d '\r' < scripts/local-wsl.sh > .runtime/local-wsl.sh && bash .runtime/local-wsl.sh stop"
if errorlevel 1 (
  echo Falha ao parar a demo local no WSL.
  exit /b 1
)
echo Demo local parada.
exit /b 0
