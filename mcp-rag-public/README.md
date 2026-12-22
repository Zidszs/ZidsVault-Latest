# mcp-rag-public

Instância pública do RAG: o mesmo servidor em modo somente leitura (`MCP_READ_ONLY=true`) atrás do gate (`gate/gate.py`). Usa o vault da pasta pai (`../vault`).

`public-tokens.json` e `allowed.json` não vêm no repositório: são estado de runtime. Sem esses arquivos o gate sobe e responde `401` nas rotas MCP. `_template` continua bloqueado. Outros nomes entram na denylist por `GATE_DENIED`.

## Replicar

Copie a pasta pai inteira (este diretório e `../vault`). Os binds do compose são relativos.

## Subir

Na pasta `mcp-rag-public`:

Linux / WSL:

```bash
docker compose up -d --build
curl -s http://127.0.0.1:18088/healthz
```

PowerShell:

```powershell
docker compose up -d --build
curl.exe -s http://127.0.0.1:18088/healthz
```

O gate escuta só em `127.0.0.1:18088` por padrão. Para outra interface, defina `RAG_PUBLIC_PUBLISH_HOST`. O RAG público não publica porta própria.

Crie um escopo a partir de `../vault/Dominios/_template/` antes de chamar o MCP. Exemplo depois de criar `notas`: `POST http://127.0.0.1:18088/d/notas/mcp` com `Authorization: Bearer <token>`.

Para autorizar um cliente local:

1. Crie o escopo no vault, se ainda não existir.
2. Crie `data/state/allowed.json` com `{"version": 1, "kill_switch": false, "domains": ["notas"]}`.
3. Crie `data/tokens/public-tokens.json` com `{"version": 1, "tokens": []}`.
4. Gere um Bearer (16-256 caracteres, `[A-Za-z0-9_-]`).
5. Grave em `data/tokens/public-tokens.json` só o SHA-256 hex do Bearer, com `id`, `domains` do escopo criado, `created_at` e `expires_at` (ISO-8601 com fuso, teto 90 dias).
6. Recrie o gate ou espere a releitura do arquivo.

Parar:

Linux / WSL:

```bash
docker compose down
```

PowerShell:

```powershell
docker compose down
```
