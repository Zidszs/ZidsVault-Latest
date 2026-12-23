# Raio-X do Projeto

Mapa denso do ZidsVault para modelos e agentes de código. Toda afirmação abaixo foi conferida na árvore de `main`. Não invente módulos, rotas nem variáveis. Em conflito com este arquivo, o código e os testes da árvore atual prevalecem.

## 1. Resumo executivo e stack real

ZidsVault é um servidor MCP multi-escopo sobre um vault Markdown (Obsidian), com gestão local e instância pública somente leitura. Pacote Python `mcp-rag-memory` `1.7.0` (`pyproject.toml`), Python `>=3.11`. Imagem: `python:3.12-slim`. ASGI: Starlette + Uvicorn. MCP: `mcp` 1.x. JWT: PyJWT. Banco: `psycopg` 3.

Plataformas: Linux, WSL ou Docker. A execução nativa no Windows **não é suportada** (`os.O_NOFOLLOW` e `os.O_CLOEXEC` são POSIX).

Dois backends de documento, via `DocumentStore`:

- `filesystem` (padrão): pastas em `vault/Dominios/<escopo>/`.
- `postgres`: PostgreSQL 16 com extensão `ltree` e busca textual nativa (`tsvector` `portuguese` + `simple`, índice GIN).

Processos: `server.py` (MCP HTTP/SSE/stdio), `admin.py` (tela e API de gestão), `mcp-rag-public/gate/gate.py` (gate público). Persistência extra: chaves de API, tokens de escrita, telemetria, allowlist pública.

Deploy:

- Compose de desenvolvimento: `compose.yaml` (MCP padrão; perfis `admin` e `postgres`).
- Compose de produção: `deploy/compose/compose.prod.yaml` + Caddy TLS.
- Helm: `deploy/helm/zidsvault/` (MCP e gestão sem estado; Postgres externo).
- Terraform: `deploy/terraform/` instala o chart com providers `kubernetes` e `helm`. Sem lock-in de nuvem.

A API **nunca** executa DDL na subida. Schema só via `zidsvault-migrate`.

## 2. Mapa de pastas e papéis

| Caminho | Papel |
| :--- | :--- |
| `server.py` | App MCP: rotas, tools, auth, `/health`, `/healthz`, `/readyz`. |
| `admin.py` | Gestão: bind, OIDC, RBAC, rotas `/api/*`, runtime JSON. |
| `admin_static/` | UI em português (`index.html`, `app.js`, `style.css`). |
| `storage.py` | Protocolo `DocumentStore`, `FileSystemDocumentStore`, `validate_scope_id`, jail de caminho. |
| `postgres_store.py` | `PostgresDocumentStore`: `ltree`, FTS, versões. |
| `db.py` | `.env`, `STORAGE_BACKEND`, `DATABASE_URL`/`_FILE`, prontidão Postgres, fábrica do store. |
| `migrate.py` | CLI `zidsvault-migrate`; aplica `migrations/*.sql`. |
| `migrations/` | `0001_initial.sql` (ltree, documentos, FTS, versões), `0002_api_keys.sql`, `0003_telemetry.sql`. |
| `vault_io.py` | CLIs `zidsvault-import` e `zidsvault-export`. |
| `write_auth.py` | Tokens de escrita, kill switch, limites, recusa de `delete_memory`. |
| `api_keys.py` | Chaves por grupo de escopo (SHA-256), taxa e concorrência. |
| `oidc_auth.py` | OIDC/SSO fail-closed, roles `viewer`/`editor`/`scope_admin`/`admin`. |
| `telemetry.py` | Métricas MCP; nunca grava Bearer, corpo ou caminho interno. |
| `vault/` | Esqueleto: índice, protocolo, templates, `Dominios/_template/`. Escopos de runtime não entram no git. |
| `data/` | Pastas de runtime (`write`, `write-versions`, `keys`, `metrics`) com `.gitkeep`. JSON fora do git. |
| `mcp-rag-public/` | RAG `MCP_READ_ONLY=true` + gate. README próprio. |
| `scripts/local-wsl.sh` | Sobe/para gestão, MCP, RAG público e gate no Linux/WSL. |
| `scripts/usability_bench.py` | Harness concorrente de chaves (401/403/429). |
| `windows/` | Só lançadores Windows (`iniciar-local.bat`, `parar-local.bat`, scripts de porta). |
| `compose.yaml`, `Dockerfile` | Dev local. |
| `deploy/compose/`, `deploy/sql/`, `deploy/helm/`, `deploy/terraform/` | Produção. |
| `tests/` | Pytest. Postgres: `test_postgres.py`, `test_lote3_postgres.py`, `test_lote5_postgres.py`. |
| `.env.example` | Nomes e propósito. Nunca commitar `.env`. |
| `.github/workflows/ci.yml` | Jobs: `lint`, `test`, `test-postgres`, `docker`, `helm`, `terraform`. |

Entrypoints em `pyproject.toml`: `mcp-rag-memory`, `zidsvault-admin`, `zidsvault-migrate`, `zidsvault-import`, `zidsvault-export`.

## 3. Fluxos, rotas e contratos

### Escopo

Identificador: um segmento (`notas`) ou hierarquia com ponto (`setor.projeto`). Regex em `storage.py`: `[A-Za-z0-9_-]+` com pontos. Máximo 128 caracteres. `_template` e nomes reservados são recusados. Pasta em disco = id do escopo, inclusive o ponto. Um escopo pai não vê arquivos do filho. Profundidade máxima Postgres: `MCP_SCOPE_MAX_DEPTH` (padrão 3).

Pastas de nota: `Contextos/` (memória) e `Conhecimento/` (RAG). `search_memories` / `list_memories` só `Contextos/`. `search_vault_knowledge` só `Conhecimento/`.

### HTTP do MCP (`server.py`)

| Rota | Contrato |
| :--- | :--- |
| `GET /healthz` | Liveness. `{"status":"ok","service":"mcp-rag-memory"}`. |
| `GET /readyz` | Vault + auth. Campos: `auth_mode`, `token_required`, `storage_backend`, `domains_count`. Sem lista de nomes. Postgres: exige banco, `ltree` e migrações; senão 503. |
| `GET /health` | Resumo compatível (`vault_configured`, `domains_count`, `auth_mode`). |
| `POST /d/{escopo}/mcp` | Streamable HTTP de um escopo. Tools **não** aceitam `domain`/`scope`. Token de domínio só nesta rota. |
| `GET /d/{escopo}/sse` + `POST /d/{escopo}/messages/` | Transporte SSE do mesmo escopo. |
| `POST /mcp` | Multi-domínio. Exige chave de API ou JWT OIDC. Auth **antes** de ler o corpo. `tools/list` anuncia `list_authorized_domains`; tools de conteúdo exigem `domain`. Escopo fora do grupo ou inexistente para quem não tem acesso: 403 com a mesma mensagem. |

Corpos 401/403/429 das rotas MCP usam envelope JSON-RPC 2.0 e mantêm o status HTTP. 429 inclui `Retry-After`. Corpo máximo: 1 MiB.

Tools: `list_authorized_domains` (só `/mcp`), `search_memories`, `list_memory_paths`, `read_memory_path`, `list_memories`, `search_vault_knowledge`, e escritas `add_memory`, `replace_memory_content`, `update_memory`. `delete_memory` permanece desligado. Sessão só leitura (chave ou OIDC `viewer`) não anuncia tools de escrita; `tools/call` continua fail-closed.

Stdio: `MCP_TRANSPORT=stdio` exige `MCP_DEFAULT_DOMAIN`.

### Gestão (`admin.py` + `admin_static/`)

Painel em `/`. Liveness: `GET /healthz` (`service`: `zidsvault-admin`). API (JWT obrigatório com OIDC):

- `GET /api/status`, `GET /api/config`, `GET /api/metrics`
- `GET|POST /api/domains`, `GET /api/domains/{name}`, `POST /api/runtime/init`
- escrita: `/api/write`, `/api/write/kill`, `/api/write/tokens`, revoke
- público: `/api/public`, kill, allowlist, tokens
- chaves: `GET|POST /api/keys`, rotate, revoke, `DELETE /api/keys/{key_id}`

`/api/metrics` mostra totais, p50/p95, bloqueios 401/403/429, ranking de domínios e atividade recente. A UI pede JWT via `prompt` e guarda em `sessionStorage`; não há rota HTTP `/oidc/callback` em `admin.py` (o helper só monta `redirect_url` para `/api/config`).

Bind padrão: loopback. Sem OIDC, só loopback, sem hostname público, sem cabeçalhos de proxy, cliente loopback. Com OIDC, JWT obrigatório. `ADMIN_TOKEN` / `ADMIN_TOKEN_FILE` foram removidos: se definidos, a subida falha. Não há flag de bypass da gestão. Mutações `/api/` exigem `Content-Type: application/json` e recusam `Origin`/`Sec-Fetch-Site` de outro sítio.

Compose de desenvolvimento **não** sobe a gestão no `up` padrão. Perfil `admin` faz bind `0.0.0.0` no container, então exige `OIDC_ENABLED=true`. Sem IdP: `python admin.py` ou o launcher em loopback.

### Gate público

`mcp-rag-public/compose.yaml`: RAG em `MCP_READ_ONLY` atrás do gate. Gate: `GET /healthz` e `POST /d/{escopo}/mcp`. Fail-closed sem `public-tokens.json` / `allowed.json`. `_template` sempre bloqueado.

### CLIs

Todos chamam `load_env_file(default_env_file())`: preferem `.env` do **cwd**; senão o arquivo ao lado do módulo. Não sobrescrevem variáveis já no processo. Não use `source .env` no Bash: o JSON de `MCP_DOMAIN_TOKENS_JSON` quebra.

| CLI | Função |
| :--- | :--- |
| `zidsvault-migrate` | Aplica SQL pendente. `--database-url` opcional; senão `DATABASE_URL` ou `DATABASE_URL_FILE`. |
| `zidsvault-import --vault DIR` | Importa Markdown de `Dominios/` para Postgres. Ignora `_template` e inválidos. |
| `zidsvault-export --vault DIR` | Exporta Postgres de volta para Markdown, preservando o ponto no id. |

### Variáveis (nome e propósito; nunca valores)

Vault: `RAG_MEMORY_VAULT_DIR` / `VAULT_DIR`. Backend: `STORAGE_BACKEND`, `DATABASE_URL`, `DATABASE_URL_FILE` (exclusivos), `MCP_SCOPE_MAX_DEPTH`. MCP: `MCP_HOST`, `MCP_PORT`, `MCP_TRANSPORT`, `MCP_PUBLISH_HOST`/`PORT`, `MCP_DOMAIN_TOKENS_JSON`/`FILE`, `MCP_AUTH_TOKEN`/`FILE` (exclusivo com tokens por escopo), `MCP_ALLOW_UNAUTHENTICATED` (só dev; incompatível com tokens), `MCP_ALLOW_DEFAULT_ROUTE`, `MCP_DEFAULT_DOMAIN`, `MCP_ALLOWED_HOSTS`, `MCP_READ_ONLY`. Escrita: `MCP_WRITE_TOKENS_FILE`, `MCP_WRITE_KILL_FILE`, `MCP_WRITE_VERSIONS_DIR`, `MCP_WRITE_MAX_DAYS`, `MCP_WRITE_RATE_PER_MIN`, `MCP_WRITE_MAX_BYTES`, `MCP_PUBLIC_ALLOWED_FILE`. Chaves: `MCP_API_KEYS_FILE`, `MCP_METRICS_FILE`, `MCP_KEY_RATE_PER_MIN`, `MCP_KEY_MAX_CONCURRENCY`. OIDC: `OIDC_ENABLED`, `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`/`FILE`, `OIDC_MCP_AUDIENCE` (obrigatório no MCP com OIDC; distinto da audience da gestão), `OIDC_JWKS_URL`, `OIDC_ROLE_CLAIM`, `OIDC_SCOPE_CLAIM`, `OIDC_AUTHORIZE_URL`, `OIDC_TOKEN_URL`. Gestão: `ADMIN_HOST`, `ADMIN_PORT`, `ADMIN_PUBLIC_URL`, `ADMIN_PUBLIC_DOMAIN`, `ADMIN_PUBLISH_HOST`/`PORT`, `ADMIN_ALLOWED_HOSTS`, `ADMIN_INIT_RUNTIME`, `MCP_HEALTH_URL`, `RAG_PUBLIC_HEALTH_URL`. Gate: `GATE_TOKENS_FILE`, `GATE_ALLOWED_FILE`, `GATE_DENIED`, `GATE_UPSTREAM`, `GATE_UPSTREAM_HOST`, `GATE_MAX_DAYS`, `GATE_PORT`, limites `GATE_MAX_*` / `GATE_RATE_*` / `GATE_CONC_*` / `GATE_AUTHFAIL_PER_MIN`, publicação `RAG_PUBLIC_PUBLISH_*`. Produção Compose: `POSTGRES_*`, `ZIDSVAULT_OWNER_PASSWORD`, `ZIDSVAULT_APP_PASSWORD`, `DATABASE_URL_MIGRATE`/`FILE`, hosts públicos do proxy. Helm: DSN e secrets só em `existingSecret`; `values.yaml` não leva credencial.

Disco e banco guardam só SHA-256. Bearer aparece uma vez na emissão. Nunca logar Authorization.

## 4. Onde alterar X

| Quero… | Arquivos | Testes / checagens |
| :--- | :--- | :--- |
| Nova tool MCP ou rota | `server.py` (`build_fastmcp`, dispatcher, filtros de `tools/list`). Isolamento em `storage.py` / `postgres_store.py`. Telemetria: `telemetry.py`. | `pytest -q tests/test_server.py tests/test_lote6.py tests/test_storage.py`; se Postgres: `tests/test_postgres.py`. |
| Nova rota da gestão ou campo da UI | `admin.py` (rotas + RBAC), `admin_static/app.js`, `index.html`. | `pytest -q tests/test_admin.py tests/test_oidc_rbac.py tests/test_lote5.py tests/test_zidssec_pr4.py tests/test_lote5_zidssec.py` |
| Schema / migração | Novo `migrations/000N_*.sql`. Aplicar só com `zidsvault-migrate`. Atualizar `postgres_store.py`, `api_keys.py` ou `telemetry.py` se o acesso mudar. Grants: `deploy/sql/roles.sql`. Helm Job: `deploy/helm/zidsvault/templates/migrate-job.yaml`. Compose prod: serviços `zidsvault-migrate` e `zidsvault-grants`. | `pytest -q tests/test_postgres.py tests/test_lote3_postgres.py tests/test_lote5_postgres.py` com `DATABASE_URL`. Confirmar `/readyz` 503 sem migração. |
| Chaves, cotas, 429 | `api_keys.py`, `server.py` (auth antes do corpo), `admin.py` (emissão). | `pytest -q tests/test_api_keys.py tests/test_lote5.py tests/test_lote3_postgres.py` |
| Escrita MCP / kill switch | `write_auth.py`, `server.py` (`_enforce_write`), `admin.py` (`mcp_local_write_enabled`). | `pytest -q tests/test_write_auth.py tests/test_server.py tests/test_postgres.py` |
| Adaptação SSO / IdP (ex.: Keycloak) | **Hoje não há código Keycloak.** OIDC genérico: `oidc_auth.py`, `admin.py`, `server.py` (`OIDC_MCP_AUDIENCE`), `admin_static/app.js`. Discovery: `/.well-known/openid-configuration`. Claims: `OIDC_ROLE_CLAIM`, `OIDC_SCOPE_CLAIM`. Audience MCP ≠ gestão. Compose/Helm/prod só passam `OIDC_*`. | `pytest -q tests/test_oidc_rbac.py tests/test_oidc_client_secret.py` (`tests/oidc_helpers.py` só gera JWT de teste). |
| Ajuste Compose dev | `compose.yaml`, `.env.example`. Perfil `admin` exige OIDC. Perfil `postgres` publica só loopback. | CI job `docker`: `docker compose -f compose.yaml config` |
| Ajuste Compose prod / Caddy / papéis SQL | `deploy/compose/compose.prod.yaml`, `deploy/compose/.env.prod.example`, `deploy/compose/Caddyfile`, `deploy/sql/roles.sql`, `deploy/sql/apply-roles.sh`. Ordem: roles → migrate → grants. Porta 5432 não publicada. | `docker compose -f deploy/compose/compose.prod.yaml --env-file deploy/compose/.env.prod.example config`; `pytest -q tests/test_lote7_boot.py` |
| Ajuste Helm | `deploy/helm/zidsvault/values.yaml`, templates (`deployment.yaml`, `deployment-admin.yaml`, `migrate-job.yaml`, `ingress.yaml`, `networkpolicy.yaml`, `configmap.yaml`). Chart recusa `config.oidcEnabled` ≠ true; Ingress sem TLS; NetworkPolicy com OIDC sem `idpCidrs`. | `helm lint deploy/helm/zidsvault`; `helm template zidsvault deploy/helm/zidsvault` |
| Ajuste Terraform | `deploy/terraform/*.tf`, `examples/basic/`. Instala o chart; Postgres fica fora. | `terraform fmt -check -recursive deploy/terraform`; `terraform init -backend=false` + `validate` em `examples/basic` |
| CLI migrate/import/export ou carga de `.env` | `migrate.py`, `vault_io.py`, `db.py` (`default_env_file`). | `pytest -q tests/test_env_cwd.py tests/test_lote7_boot.py tests/test_postgres.py` |
| Gate / RAG público | `mcp-rag-public/gate/gate.py`, `mcp-rag-public/compose.yaml`, `mcp-rag-public/Dockerfile`. | Lint inclui `mcp-rag-public/gate/gate.py`. |
| Launcher local | `scripts/local-wsl.sh`, `windows/*`. Desenvolvimento Linux segue o script WSL. | Não quebrar bind loopback da gestão sem OIDC. |

Lint CI: `ruff check` nos módulos listados em `.github/workflows/ci.yml`. Suite filesystem: `pytest -q`. Imagem: `docker build`.

## 5. Invariantes (não quebrar)

1. **Isolamento de domínio.** `/d/{escopo}/mcp` não aceita parâmetro de escopo. Jail de caminho: sem traversal, sem symlink. Pai não lê filho. `_template` recusado no MCP e no gate.
2. **`POST /mcp` não vaza existência.** 403 igual para escopo fora do grupo e inexistente. `list_authorized_domains` só lista o permitido à credencial.
3. **Auth MCP fail-closed.** Sem tokens, chaves, OIDC ou bypass explícito de desenvolvimento, a rota recusa. `MCP_ALLOW_UNAUTHENTICATED` é só dev, incompatível com tokens, e **não** vale se o store de escrita estiver ativo.
4. **Gestão fail-closed, sem flag de bypass.** Sem `ADMIN_TOKEN`. Fora de loopback, OIDC obrigatório. Com OIDC: JWT inválido/expirado/IdP mal configurado → 401; role desconhecida → 403. Helm e Compose de produção: gestão só SSO.
5. **CLIs leem `.env` do cwd** quando o arquivo existe (`db.default_env_file`). Processo já definido vence o arquivo. Ver `tests/test_env_cwd.py`.
6. **Sem DDL na API.** `migrate.py`, `api_keys.py` e `telemetry.py` documentam isso. `/readyz` Postgres exige migrações aplicadas.
7. **Papéis SQL distintos em produção:** owner (DDL) vs app (DML). Runtime não usa a URL de migração.
8. **Escrita.** Store fail-closed se JSON ilegível ou kill inválido. `delete_memory` desligado. Domínio na allowlist pública: escrita na origem recusada. `STORAGE_BACKEND=postgres`: a gestão recusa administrar tokens e kill switch (409, `mcp_local_write_enabled` em `admin.py`) e os manifests de produção não configuram o token de escrita. `server.py` **não** bloqueia por backend: com `MCP_WRITE_TOKENS_FILE` e `MCP_WRITE_KILL_FILE` válidos, a escrita MCP grava em `documents` e versiona em `document_versions`.
9. **Segredos.** Só hash em disco/banco. Telemetria sem Bearer. `.env`, tokens de runtime e escopos reais fora do git. Imagem Docker copia só o esqueleto do vault (CI verifica vazamento).
10. **`MCP_READ_ONLY=true`** recusa escrita e, no filesystem, exige vault `:ro`.
11. **Limites de taxa/concorrência** são em memória **por processo/réplica**; Helm documenta que não são compartilhados entre pods.
12. **OIDC MCP** exige `OIDC_MCP_AUDIENCE` distinto de `OIDC_AUDIENCE` / `OIDC_CLIENT_ID`.
13. **Não commitar** `.env`, JSON de runtime, `tfstate`, nem notas de escopo além de `_template`.
14. **Documentação operacional completa** continua em `README.md` e nos READMEs de `deploy/` e `mcp-rag-public/`. Este raio-X não substitui esses contratos.

Antes de mudar comportamento: leia o módulo da tabela da seção 4, rode os testes citados e não afrouxe fail-closed, isolamento de escopo nem a regra de não executar DDL na subida.
