# ZidsVault

**Dê memória aos seus agentes de IA sem entregar a eles todas as suas notas.**

O ZidsVault é um servidor que deixa agentes de IA consultarem, pelo protocolo MCP, notas em Markdown (por exemplo, um vault do Obsidian). As notas são separadas em escopos, e cada credencial só abre os escopos que recebeu. Pense num arquivo com várias gavetas: o agente do projeto recebe a chave da gaveta do projeto, e a do RH continua trancada.

| Antes | Com o ZidsVault |
| :--- | :--- |
| Você cola contexto no chat a cada conversa | O agente busca a nota quando precisa |
| Dar acesso à pasta é dar acesso a tudo | Cada credencial vê só os seus escopos |
| O agente pode gravar o que quiser | Gravar exige um token de escrita com validade |

## Como funciona na prática

Exemplo com dois escopos fictícios, `demo-projeto` e `demo-rh`, já criados e com o servidor no ar (Linux/WSL). `$TOKEN_A` é o token de leitura de `demo-projeto`, `$CHAVE` é uma chave de API limitada a ele e `$TOKEN_ESCRITA` grava nele.

```bash
call() {  # rota, credencial, tool, argumentos
  curl -s -w '\nHTTP %{http_code}\n' "http://127.0.0.1:18091$1" \
    -H "Authorization: Bearer $2" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$3\",\"arguments\":$4}}"
}
```

**1. O agente busca no próprio escopo**

```bash
call /d/demo-projeto/mcp "$TOKEN_A" search_vault_knowledge '{"query":"rollback","limit":1}'
```

Texto devolvido em `result.content[0].text`:

```text
Knowledge search results in Conhecimento/ of scope 'demo-projeto' (top 1):
1. path: Conhecimento/Guia de deploy.md
   truncated: false
   § Rollback (score=5.11)
   Se o healthcheck falhar, volte para a imagem anterior e registre o incidente.
   read_memory_path path="Conhecimento/Guia de deploy.md"
```

**2. O mesmo token não abre outro escopo**

```bash
call /d/demo-rh/mcp "$TOKEN_A" search_vault_knowledge '{"query":"ferias"}'
```

```text
{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized: invalid Bearer token for domain."}}
HTTP 401
```

**3. A chave de API também fica presa ao seu grupo**

```bash
call /mcp "$CHAVE" search_vault_knowledge '{"domain":"demo-rh","query":"ferias"}'
```

```text
{"jsonrpc":"2.0","id":1,"error":{"code":-32003,"message":"Forbidden: domain is not authorized for this session."}}
HTTP 403
```

Um escopo inexistente recebe a mesma resposta, então a chave não revela o que existe.

**4. Segredo não entra na memória**

```bash
FAKE="sk-$(printf 'x%.0s' $(seq 32))"   # valor fictício
call /d/demo-projeto/mcp "$TOKEN_ESCRITA" add_memory "{\"context_id\":\"nota-002\",\"content\":\"chave $FAKE\"}"
```

```text
Error: Refused to write content: detected potential raw secret (OpenAI/API secret key (sk-...)). Store only non-secret references or placeholders.
```

## Por baixo dos panos

Servidor Python (Starlette + Uvicorn) com o SDK `mcp`. Cada escopo é uma pasta em `vault/Dominios/`, com `Contextos/` (memória) e `Conhecimento/` (base de consulta).

```mermaid
flowchart LR
    A[Agente de IA] -->|Bearer + JSON-RPC| B["server.py<br/>valida o escopo"]
    B --> C{Credencial<br/>permite o escopo?}
    C -->|não| D[401 ou 403]
    C -->|sim| E[Tool MCP]
    E --> F["DocumentStore<br/>disco ou Postgres"]
    E -->|escrita| G["write_auth.py<br/>token e kill switch"]
    G --> F
```

**Fluxo de uma requisição**
- Há duas portas: `/d/{escopo}/mcp`, onde o escopo vem da URL e as tools não aceitam trocá-lo, e `/mcp`, para chave de API ou OIDC, onde cada tool informa `domain`.
- `server.py` valida o nome do escopo e a credencial antes de executar a tool. Chaves e identidades OIDC têm limite de taxa e concorrência, em memória e por processo.
- A busca em `Conhecimento/` divide as notas por título. No disco, ordena com BM25 (`storage.py`); no Postgres, usa a busca textual nativa. É busca por palavras, sem embeddings nem banco vetorial.

**Segurança**
- Sem autenticação configurada, a rota recusa o acesso. Placeholders `REPLACE_WITH_*` impedem a subida.
- Tokens e chaves são comparados por SHA-256 (`server.py`, `api_keys.py`).
- Caminhos com `..` e links simbólicos são recusados (`storage.py`).
- Escrita exige token com validade ou papel OIDC autorizado, e respeita o kill switch (`write_auth.py`). `delete_memory` está desligado.
- Antes de gravar, o conteúdo passa por um filtro de formatos comuns de segredo (chave privada, `sk-`, GitHub, AWS, Slack). Não é um scanner completo.

**Persistência**
- Padrão: arquivos Markdown no disco, com escrita atômica e cópia da versão anterior ao alterar uma nota.
- Opcional: PostgreSQL 16+ com `ltree` e busca textual nativa (`postgres_store.py`, `migrations/`). Os manifests de produção deixam a escrita pelo MCP desligada (ver [Postgres](#postgres)).

**Outras peças:** `admin.py` (tela de gestão), `oidc_auth.py` (SSO), `telemetry.py` (métricas sem token) e `mcp-rag-public/` (instância somente leitura com gate).

Requer Linux, WSL ou Docker.

Mapa para modelos e agentes: [`docs/RAIO-X.md`](docs/RAIO-X.md).

A instância pública está em `mcp-rag-public/` (RAG somente leitura + gate). Instruções em `mcp-rag-public/README.md`.

## Replicar em outro local

1. Copie esta pasta inteira para o destino. Não leve um `.env` antigo.
2. No destino, copie `.env.example` para `.env` e gere tokens novos.
3. Suba com Docker Compose a partir da pasta copiada. Os binds são relativos (`./vault`, `./data`).

## Variáveis de ambiente

Todas as variáveis usadas pelo Compose, pelo servidor MCP, pela gestão e pelo gate:

| Variável | Padrão | Função |
| :--- | :--- | :--- |
| `RAG_MEMORY_VAULT_DIR` / `VAULT_DIR` | `./vault` ou `/vault` | Raiz do vault. Precisa existir e conter `Dominios/`. |
| `STORAGE_BACKEND` | `filesystem` | `filesystem` ou `postgres`. O padrão mantém o vault em disco. |
| `DATABASE_URL` | vazio | URL do PostgreSQL quando `STORAGE_BACKEND=postgres`. |
| `DATABASE_URL_FILE` | vazio | Lê `DATABASE_URL` de um arquivo. Exclusivo com `DATABASE_URL`. |
| `MCP_SCOPE_MAX_DEPTH` | `3` | Profundidade máxima do escopo no backend Postgres (`setor` = 1, `setor.projeto` = 2). |
| `MCP_HOST` | `0.0.0.0` | Bind do processo MCP. |
| `MCP_PORT` | `8090` | Porta do processo MCP. |
| `MCP_TRANSPORT` | `http` | `http` ou `stdio`. |
| `MCP_PUBLISH_HOST` / `MCP_PUBLISH_PORT` | `127.0.0.1` / `18091` | Publicação Docker do MCP. |
| `MCP_DOMAIN_TOKENS_JSON` | vazio | Mapa JSON escopo → token. Aceita plaintext ou SHA-256 hex. |
| `MCP_DOMAIN_TOKENS_FILE` | vazio | Arquivo com o mesmo JSON. Exclusivo com `MCP_DOMAIN_TOKENS_JSON`. |
| `MCP_AUTH_TOKEN` | vazio | Bearer global. Exclusivo com tokens por escopo. |
| `MCP_AUTH_TOKEN_FILE` | vazio | Lê `MCP_AUTH_TOKEN` de um arquivo. |
| `MCP_ALLOW_UNAUTHENTICATED` | `false` | Bypass só para desenvolvimento. Incompatível com tokens. |
| `MCP_ALLOW_DEFAULT_ROUTE` | `false` | Compatibilidade: se não houver chave de API, OIDC, token global nem bypass, `/mcp` continua no escopo padrão. Com chave de API ou OIDC, `/mcp` é o endpoint multi-domínio. |
| `MCP_DEFAULT_DOMAIN` | vazio | Obrigatório para stdio ou rota padrão. |
| `MCP_ALLOWED_HOSTS` | vazio | Hosts aceitos quando a proteção DNS rebinding está ligada. |
| `MCP_READ_ONLY` | `false` | Recusa ferramentas de escrita e exige vault `:ro`. |
| `MCP_WRITE_TOKENS_FILE` | — | Caminho de `write-tokens.json`. |
| `MCP_WRITE_KILL_FILE` | — | Caminho de `write-kill.json`. |
| `MCP_WRITE_VERSIONS_DIR` | — | Cópias anteriores das notas gravadas. |
| `MCP_WRITE_MAX_DAYS` | `30` | Teto de validade do token de escrita. |
| `MCP_WRITE_RATE_PER_MIN` | `20` | Limite de escritas por token. |
| `MCP_WRITE_MAX_BYTES` | `1048576` | Teto de tamanho do conteúdo. |
| `MCP_PUBLIC_ALLOWED_FILE` | vazio | Allowlist pública usada para bloquear escrita em escopo publicado. |
| `MCP_API_KEYS_FILE` | vazio | JSON de chaves por grupo de escopo. Só o SHA-256 fica no arquivo. |
| `MCP_METRICS_FILE` | `./data/metrics/mcp-calls.json` | Telemetria local das chamadas MCP. Sem Bearer nem caminho interno. |
| `MCP_KEY_RATE_PER_MIN` | `60` | Teto de pedidos por minuto para cada chave. |
| `MCP_KEY_MAX_CONCURRENCY` | `8` | Pedidos simultâneos por chave. |
| `OIDC_ENABLED` | `false` | Liga o IdP. Também liga se `OIDC_ISSUER` estiver definido. |
| `OIDC_ISSUER` | vazio | Issuer OIDC. Discovery em `/.well-known/openid-configuration`. |
| `OIDC_AUDIENCE` / `OIDC_CLIENT_ID` | vazio | Audience e client id da gestão. Um dos dois é obrigatório com OIDC. |
| `OIDC_CLIENT_SECRET` | vazio | Secret do client OIDC da gestão. Exclusivo com `OIDC_CLIENT_SECRET_FILE`. |
| `OIDC_CLIENT_SECRET_FILE` | vazio | Lê `OIDC_CLIENT_SECRET` de um arquivo. Exclusivo com `OIDC_CLIENT_SECRET`. |
| `OIDC_MCP_AUDIENCE` | vazio | Audience dos JWT no MCP. Obrigatório quando OIDC está ligado no MCP, e deve ser diferente da audience da gestão. |
| `OIDC_JWKS_URL` | vazio | JWKS. Se vazio, usa o `jwks_uri` do discovery. |
| `OIDC_ROLE_CLAIM` | `role` | Claim da role: `viewer`, `editor`, `scope_admin` ou `admin`. |
| `OIDC_SCOPE_CLAIM` | `scopes` | Claim com os escopos permitidos. Admin ignora a lista. |
| `OIDC_AUTHORIZE_URL` / `OIDC_TOKEN_URL` | vazio | Endpoints se o discovery não for usado. |
| `ADMIN_HOST` | `127.0.0.1` | Bind da gestão. Sem OIDC, só loopback (`127.0.0.1`, `::1`, `localhost`). Qualquer outro bind exige `OIDC_ENABLED=true`. |
| `ADMIN_PORT` | `18090` | Porta da gestão. |
| `ADMIN_PUBLIC_URL` | `http://127.0.0.1:18090` | URL do navegador. Use `https://` atrás de um proxy TLS. |
| `ADMIN_PUBLIC_DOMAIN` | vazio | Hostname público se a URL completa não for informada. |
| `ADMIN_PUBLISH_HOST` / `ADMIN_PUBLISH_PORT` | `127.0.0.1` / `18090` | Publicação Docker da gestão. |
| `ADMIN_ALLOWED_HOSTS` | loopback + URL pública | Cabeçalhos `Host` aceitos. |
| `ADMIN_INIT_RUNTIME` | `true` | Cria JSON de runtime vazios e fail-closed se ainda não existirem. |
| `MCP_HEALTH_URL` | `http://127.0.0.1:18091/readyz` | Readiness consultado pela tela (`auth_mode`, `storage_backend`, `domains_count`). |
| `RAG_PUBLIC_HEALTH_URL` | `http://127.0.0.1:18088/healthz` | Health do gate consultado pela tela. |
| `RAG_PUBLIC_PUBLISH_HOST` / `RAG_PUBLIC_PUBLISH_PORT` | `127.0.0.1` / `18088` | Publicação Docker do gate. |
| `GATE_TOKENS_FILE` | `/tokens/public-tokens.json` | Tokens públicos (só SHA-256 no disco). |
| `GATE_ALLOWED_FILE` | `/state/allowed.json` | Allowlist e kill switch públicos. |
| `GATE_DENIED` | `_template` | Escopos recusados pelo gate, separados por vírgula. |
| `GATE_UPSTREAM` / `GATE_UPSTREAM_HOST` | RAG local | Destino do proxy. |
| `GATE_MAX_DAYS` | `90` | Teto de validade do token público. |
| `GATE_PORT` | `8088` | Porta do gate. |

Tokens de escopo: no JSON, grave o SHA-256 hex do Bearer. O servidor também aceita plaintext e calcula o hash na subida. Compare sempre o Bearer recebido com o hash. Não registre o Bearer em log.

`GET /healthz` é liveness. `GET /readyz` exige vault e autenticação configurada, e informa `auth_mode`, `token_required`, `storage_backend` e `domains_count`. A lista de nomes de domínio não entra nesse endpoint público. Com `STORAGE_BACKEND=postgres`, `/readyz` também exige conexão com o banco e migrações aplicadas; se falhar, responde 503. Se `MCP_WRITE_TOKENS_FILE` estiver ativo, a rota MCP exige Bearer mesmo com `MCP_ALLOW_UNAUTHENTICATED=true`. `GET /health` permanece como resumo compatível.

## Chaves por grupo de escopo

Uma chave pode cobrir um ou mais escopos (`setor`, `setor.projeto`). O armazenamento guarda só o SHA-256. O Bearer aparece uma única vez na emissão ou na rotação. Acesso a um escopo fora do grupo responde 403. Chave ausente, inválida ou revogada responde 401. Rotacionar invalida o token anterior. Remover apaga o registro. Os corpos 401/403/429 das rotas MCP usam envelope JSON-RPC 2.0 (`jsonrpc`, `id`, `error.code`, `error.message`) e mantêm o status HTTP. A autenticação continua antes da leitura do corpo.

No filesystem, use `MCP_API_KEYS_FILE`. No Postgres, aplique `zidsvault-migrate`; o servidor não executa DDL na subida. Cada chave tem limite de taxa e de concorrência. O excesso responde 429 com `Retry-After`, sem detalhe interno.

## OIDC e papéis

Com OIDC desligado, a gestão só sobe em loopback e abre sem login. Bind em `0.0.0.0` ou outro IP com `OIDC_ENABLED=false` recusa a subida. O mesmo modo recusa `ADMIN_PUBLIC_DOMAIN`, `ADMIN_ALLOWED_HOSTS` fora de loopback e `ADMIN_PUBLIC_URL` em `https://` ou hostname não-loopback. Pedidos com `Forwarded`, `X-Forwarded-For` ou `X-Real-IP`, ou cujo cliente não é loopback, recebem 403. Com OIDC ligado, qualquer bind é aceito e o JWT do IdP é obrigatório, com as roles `viewer`, `editor`, `scope_admin` e `admin`. Token inválido, expirado ou IdP mal configurado falha fechado. Role desconhecida responde 403. Não existe token local de gestão. Rotas mutáveis da API exigem `Content-Type: application/json` e recusam `Origin` ou `Sec-Fetch-Site` de outro sítio.

A gestão valida JWT com `OIDC_AUDIENCE`. O MCP exige `OIDC_MCP_AUDIENCE` quando OIDC está ligado, e recusa a subida se esse valor coincidir com `OIDC_AUDIENCE` ou `OIDC_CLIENT_ID`. Escritas e recusas OIDC registram o `sub` do token. O frontmatter da nota guarda `oidc:` mais os 12 primeiros hex do SHA-256 do `sub`. Cada `sub` entra nos mesmos limites de taxa e concorrência das chaves de API.

| Role | Pode |
| :--- | :--- |
| `viewer` | Ler status e conteúdo nos escopos da claim. |
| `editor` | O mesmo, e escrever nos escopos, respeitando o kill switch. |
| `scope_admin` | Gerir domínios e chaves nos próprios escopos. |
| `admin` | Acesso global. |

Atrás de HTTPS, defina `ADMIN_PUBLIC_URL` com `https://`. O processo continua em HTTP; o proxy termina TLS.

## Subir com Docker

Requisitos: Docker com Compose.

Linux / WSL:

```bash
cd <pasta-do-pacote>
cp .env.example .env
```

PowerShell:

```powershell
cd <pasta-do-pacote>
Copy-Item .env.example .env
```

Edite `.env`: troque o token de exemplo por um Bearer gerado localmente e grave o SHA-256 no JSON, ou deixe o plaintext que o servidor hasheia na subida. Crie o escopo a partir de `_template` antes de chamar o MCP.

O `docker compose up` padrão sobe só o MCP. A gestão no Compose escuta `0.0.0.0` dentro do container, então o perfil `admin` exige `OIDC_ENABLED=true` e um IdP. Sem IdP, use o launcher WSL ou `python admin.py` em `127.0.0.1`. Seguir este caminho não sobe a gestão e não entra em crash-loop.

Linux / WSL:

```bash
docker compose up -d --build
curl -s http://127.0.0.1:18091/healthz
curl -s http://127.0.0.1:18091/readyz
```

PowerShell:

```powershell
docker compose up -d --build
curl.exe -s http://127.0.0.1:18091/healthz
curl.exe -s http://127.0.0.1:18091/readyz
```

O MCP escuta só em `127.0.0.1:18091` por padrão. Para outra interface, defina `MCP_PUBLISH_HOST` e, se o acesso for por outro nome, `MCP_ALLOWED_HOSTS`.

MCP de um escopo criado, por exemplo `notas`:

- Streamable HTTP: `http://127.0.0.1:18091/d/notas/mcp`
- SSE: `http://127.0.0.1:18091/d/notas/sse`
- Header: `Authorization: Bearer <token>`

`POST /mcp` atende agentes multi-domínio com chave de API ou JWT OIDC. A autenticação ocorre antes de ler o corpo. `tools/list` anuncia `list_authorized_domains` e as tools de conteúdo exigem `domain`. O parâmetro é validado contra o formato e o escopo da credencial. Domínio fora do grupo ou inexistente para quem não tem acesso responde 403 com a mesma mensagem, sem listar outros escopos. Token de domínio continua só em `/d/{escopo}/mcp`.

- Streamable HTTP multi-domínio: `http://127.0.0.1:18091/mcp`
- Tools de leitura: `search_memories` e `list_memories` consultam só `Contextos/`; `search_vault_knowledge` consulta só `Conhecimento/`
- Sessão somente leitura (chave de API ou OIDC `viewer`) não anuncia `add_memory`, `update_memory` nem as demais tools de escrita. `tools/call` continua fail-closed.

Gestão no Compose, só com OIDC:

Linux / WSL:

```bash
docker compose --profile admin up -d --build
```

PowerShell:

```powershell
docker compose --profile admin up -d --build
```

Parar:

Linux / WSL:

```bash
docker compose --profile admin --profile postgres down
```

PowerShell:

```powershell
docker compose --profile admin --profile postgres down
```

## Sem Docker

A execução nativa no Windows (PowerShell) não é suportada: o código usa `os.O_NOFOLLOW`, que só existe em sistemas POSIX. No Windows, use o [WSL](#teste-local-no-windows-com-wsl) ou o [Docker](#subir-com-docker).

Python 3.11+. No Ubuntu 24.04 mínimo, instale o interpretador, o venv e o pip:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip
```

Linux / WSL:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install .
cp .env.example .env
python server.py
```

`python server.py` e `python admin.py` leem `.env` na pasta do repositório e não sobrescrevem variáveis já definidas no processo. Não use `source .env` no Bash: o JSON de `MCP_DOMAIN_TOKENS_JSON` quebra no shell. O vault padrão é `./vault` ao lado de `server.py`.

## Postgres

O backend padrão continua sendo o vault em disco. Para persistir no PostgreSQL:

1. Suba um PostgreSQL 16 ou mais novo, com permissão para `CREATE EXTENSION ltree`.
2. Defina `STORAGE_BACKEND=postgres` e `DATABASE_URL` ou `DATABASE_URL_FILE`.
3. Aplique as migrações. O servidor não executa DDL na subida.

PostgreSQL 16 com Docker, publicado só em loopback:

Linux / WSL:

```bash
docker run -d --name zidsvault-postgres \
  -e POSTGRES_USER=zidsvault \
  -e POSTGRES_PASSWORD=REPLACE_WITH_DB_PASSWORD \
  -e POSTGRES_DB=zidsvault \
  -p 127.0.0.1:5432:5432 \
  postgres:16
docker exec zidsvault-postgres pg_isready -U zidsvault -d zidsvault
```

PowerShell:

```powershell
docker run -d --name zidsvault-postgres `
  -e POSTGRES_USER=zidsvault `
  -e POSTGRES_PASSWORD=REPLACE_WITH_DB_PASSWORD `
  -e POSTGRES_DB=zidsvault `
  -p 127.0.0.1:5432:5432 `
  postgres:16
docker exec zidsvault-postgres pg_isready -U zidsvault -d zidsvault
```

Opção Compose local (perfil `postgres`, também só em `127.0.0.1:5432`):

```bash
docker compose --profile postgres up -d postgres
```

Ubuntu 24.04 sem Docker:

```bash
sudo apt-get update
sudo apt-get install -y postgresql-16 postgresql-contrib
sudo systemctl enable --now postgresql
sudo -u postgres psql -c "CREATE USER zidsvault WITH PASSWORD 'REPLACE_WITH_DB_PASSWORD';"
sudo -u postgres psql -c "CREATE DATABASE zidsvault OWNER zidsvault;"
sudo -u postgres psql -d zidsvault -c "CREATE EXTENSION IF NOT EXISTS ltree;"
```

Linux / WSL:

```bash
export STORAGE_BACKEND=postgres
export DATABASE_URL='postgresql://zidsvault:REPLACE_WITH_DB_PASSWORD@127.0.0.1:5432/zidsvault'
zidsvault-migrate
zidsvault-import --vault ./vault
python server.py
```

Os escopos usam `ltree` (`setor`, `setor.projeto`). As rotas continuam `/d/{escopo}/mcp`. A busca de conhecimento combina os dicionários `portuguese` e `simple`, com índice GIN, para stemming em português e termos exatos como siglas e códigos.

Escrita pelo MCP no modo Postgres:

- Os manifests de produção (Compose e Helm) não configuram o token de escrita, então o MCP recusa gravar.
- A tela de gestão não emite tokens nem altera o kill switch nesse modo (responde 409).
- O servidor MCP em si não bloqueia o backend: com `MCP_WRITE_TOKENS_FILE` e `MCP_WRITE_KILL_FILE` configurados e válidos, ele grava, e cada alteração guarda a versão anterior na tabela `document_versions`. O `compose.yaml` de desenvolvimento já define os dois caminhos; os arquivos precisam ser criados à mão. Os arquivos e o limite de taxa são locais a cada réplica.

Para exportar o banco de volta para Markdown:

Linux / WSL:

```bash
zidsvault-export --vault ./vault-export
```

A importação e a exportação preservam o identificador do escopo, inclusive o ponto.

## Criar um escopo

1. Copie `vault/Dominios/_template/` para `vault/Dominios/<nome>/` (`notas` ou `setor.projeto`).
2. Atualize `DOMAIN.md`.
3. Acrescente o escopo e o token em `MCP_DOMAIN_TOKENS_JSON` ou `MCP_DOMAIN_TOKENS_FILE` e recrie o processo.

## Token de escrita (opcional)

O diretório `data/write/` já está montado. Os JSON de escrita não vêm no repositório. Para gravar pelo MCP:

1. Crie `data/write/write-tokens.json` com `{"version": 1, "tokens": []}`.
2. Crie `data/write/write-kill.json` com `{"version": 1, "kill_switch": false}`.
3. Gere um Bearer de escrita (não grave o Bearer no JSON; só o SHA-256).
4. Acrescente em `data/write/write-tokens.json` um item com `id`, `domain` (um escopo já criado), `hash` (hex SHA-256 do Bearer), `created_at` e `expires_at` (ISO-8601 com fuso), teto de 30 dias.
5. Use esse Bearer no `/d/<escopo>/mcp`.

`write-kill.json` com `"kill_switch": false` deixa a escrita sujeita às outras regras. `true` recusa escrita por token. Arquivo ausente ou inválido recusa escrita.

## Teste local no Windows com WSL

Requisitos: Windows com WSL 2 e uma distro Linux com `python3`, `python3-venv` e `python3-pip`. Não precisa de token real nem de Docker.

Na pasta do repositório, no PowerShell:

```powershell
.\windows\iniciar-local.bat
```

O launcher abre o WSL, cria `.venv` se ainda não existir, sobe a gestão, o MCP, o RAG público e o gate, confere `http://127.0.0.1:18090` e só então abre o navegador. A URL padrão é `http://127.0.0.1:18090`.

Para parar:

```powershell
.\windows\parar-local.bat
```

Host e porta da tela são configuráveis. No PowerShell, defina as variáveis antes de iniciar:

```powershell
$env:ADMIN_PORT = "18090"
$env:MCP_PUBLISH_PORT = "18091"
$env:RAG_PUBLIC_PUBLISH_PORT = "18088"
.\windows\iniciar-local.bat
```

No Windows, a gestão escuta em `127.0.0.1` no WSL. O encaminhamento de localhost do WSL2 permite abrir `http://127.0.0.1:18090` no navegador, sem login enquanto OIDC estiver desligado. Se a porta do Windows já estiver ocupada por outro processo, o launcher falha e não abre o navegador. O script cria o arquivo de tokens de escrita do runtime. Com esse arquivo ativo, `/readyz` e a rota MCP exigem Bearer; a tela pode emitir o token de escrita. Os JSON de runtime (`data/write/`, allowlist, tokens públicos, métricas, `.runtime/` e `.venv/`) ficam fora do git.

Dentro do Linux ou do WSL, o start/stop de desenvolvimento continua:

```bash
bash scripts/local-wsl.sh start
bash scripts/local-wsl.sh stop
```

Esse caminho padrão escuta a gestão em `127.0.0.1`. Sem OIDC, qualquer outro bind recusa a subida.

## Tela de gestão

A tela em português opera o esqueleto: status do MCP e do gate, métricas de uso, lista e criação de escopo a partir de `_template`, JSON de runtime vazios, kill switch, allowlist pública, tokens e chaves por grupo de escopo (emitir, rotacionar, revogar, remover). O armazenamento guarda só o SHA-256. O cartão do MCP principal lê `/readyz` e mostra `auth_mode`, `storage_backend` e `domains_count`. `/api/metrics` mostra totais, p50/p95, bloqueios 401/403/429, ranking de domínios e atividade recente. A lista de chaves inclui `last_used_at`, chamadas, erros e domínios permitidos.

Bind padrão: `127.0.0.1:18090`. Nesse caso, com OIDC desligado, a API abre sem login. Qualquer outro bind exige OIDC.

Linux / WSL:

```bash
export RAG_MEMORY_VAULT_DIR="$(pwd)/vault"
python admin.py
```

Abra `http://127.0.0.1:18090`. No Compose de localhost, a gestão só sobe com `--profile admin` e OIDC. Sem IdP, use este comando em loopback.

Para HTTPS em outro domínio:

Linux / WSL:

```bash
export ADMIN_HOST=0.0.0.0
export ADMIN_PORT=18090
export ADMIN_PUBLIC_URL=https://vault.example.local
export ADMIN_PUBLIC_DOMAIN=vault.example.local
export ADMIN_ALLOWED_HOSTS=vault.example.local,127.0.0.1,localhost
export OIDC_ENABLED=true
export OIDC_ISSUER=https://idp.example.local
export OIDC_AUDIENCE=zidsvault-admin
export OIDC_CLIENT_ID=zidsvault-admin
export OIDC_JWKS_URL=https://idp.example.local/jwks
python admin.py
```

O processo continua em HTTP. O proxy na frente termina TLS e encaminha o Host público. Fora do loopback, OIDC é obrigatório.

## Produção

O Compose de localhost (`compose.yaml`) e os launchers em `windows/` continuam iguais.
O deploy de produção usa Postgres, migração explícita e TLS. A API nunca executa DDL na subida.

### Compose com TLS

Arquivos: `deploy/compose/compose.prod.yaml`, `deploy/compose/.env.prod.example`, `deploy/compose/Caddyfile`.

1. Copie `deploy/compose/.env.prod.example` para `deploy/compose/.env.prod` e troque os placeholders.
2. O exemplo liga OIDC. A gestão de produção é só SSO.
3. `OIDC_MCP_AUDIENCE` precisa ser diferente de `OIDC_AUDIENCE` / `OIDC_CLIENT_ID`.
4. `ADMIN_PUBLIC_URL` fica em `https://`.
5. Postgres 16 usa volume persistente, healthcheck e rede interna. A porta 5432 não é publicada.
6. No primeiro `up`, `zidsvault-roles` aplica `deploy/sql/roles.sql` com as senhas de `.env.prod`. Não precisa de `psql` no host. `zidsvault-migrate` aplica o schema com `DATABASE_URL_MIGRATE` (papel `zidsvault_owner`). `zidsvault-grants` reaplica os GRANT depois da migração. MCP e gestão usam `DATABASE_URL` (papel `zidsvault_app`). Prefira `*_FILE` ou Docker secrets.
7. MCP e gestão usam a rede `egress` para o IdP. Postgres permanece só na rede `internal`.
8. O Caddy usa ACME HTTPS, cabeçalhos de segurança, corpo máximo de 2MB e encaminha SSE.
9. Escrita MCP em produção Postgres fica desligada por configuração (nenhum token de escrita é definido) até existir um armazenamento de escrita compartilhado.

Linux / WSL:

```bash
cp deploy/compose/.env.prod.example deploy/compose/.env.prod
# Edite deploy/compose/.env.prod: troque cada REPLACE_WITH_* e mantenha as senhas
# de ZIDSVAULT_OWNER_PASSWORD / ZIDSVAULT_APP_PASSWORD iguais às das URLs.
docker compose -f deploy/compose/compose.prod.yaml --env-file deploy/compose/.env.prod up -d --build
```

PowerShell:

```powershell
Copy-Item deploy/compose/.env.prod.example deploy/compose/.env.prod
# Edite deploy/compose/.env.prod: troque cada REPLACE_WITH_* e mantenha as senhas
# de ZIDSVAULT_OWNER_PASSWORD / ZIDSVAULT_APP_PASSWORD iguais às das URLs.
docker compose -f deploy/compose/compose.prod.yaml --env-file deploy/compose/.env.prod up -d --build
```

O Caddy usa ACME HTTPS por padrão. Em laboratório sem DNS público, descomente `tls internal` no Caddyfile. Hosts de exemplo: `vault.example.local` e `mcp.example.local`. Gestão: `https://vault.example.local`. MCP: `https://mcp.example.local`.

### Helm

O chart está em `deploy/helm/zidsvault/`. O Deployment é sem estado, sem PVC no pod.
Liveness usa `/healthz` e readiness do MCP usa `/readyz`. Credenciais ficam em `existingSecret`:
`database-url` no runtime e `database-url-migrate` no Job.
O Job de migração pode rodar como hook `pre-install` / `pre-upgrade`.
Ingress com `enabled=true` exige `tls`, salvo `allowInsecure=true`.
NetworkPolicy segmenta MCP, gestão e migrate; com OIDC, `idpCidrs` é obrigatório.

Os limites de taxa e concorrência do Lote 3 são **em memória por réplica**. Eles não são compartilhados entre pods.

```bash
helm lint deploy/helm/zidsvault
helm template zidsvault deploy/helm/zidsvault -f deploy/helm/zidsvault/values-prod.example.yaml
```

Crie o Secret antes do install. Detalhes em `deploy/helm/zidsvault/README.md`.

### Terraform

`deploy/terraform/` instala o chart com os providers `kubernetes` e `helm` em qualquer cluster.
Não há lock-in de nuvem. Ligue um Postgres gerenciado (RDS, Cloud SQL ou Azure Flexible Server)
e grave a URL só no Secret. Exemplo: `deploy/terraform/examples/basic/main.tf`.

```bash
terraform fmt -check -recursive deploy/terraform
cd deploy/terraform/examples/basic
terraform init -backend=false
terraform validate
```

## Harness de usabilidade

Com MCP e gestão no ar, o script `scripts/usability_bench.py` dispara clientes concorrentes com chaves de um domínio e de vários domínios. Ele tenta leitura permitida, acesso fora do grupo (espera 403), chave inválida ou revogada (espera 401) e uma rajada controlada para o limite de taxa (espera 429). O resumo no terminal mostra throughput, p50/p95 e as taxas de sucesso e de bloqueio esperado. As chamadas alimentam as métricas da dashboard.

Linux / WSL:

```bash
export ZV_BENCH_KEY_SINGLE="$KEY_SINGLE"
export ZV_BENCH_KEY_MULTI="$KEY_MULTI"
export ZV_BENCH_KEY_REVOKED="$KEY_REVOKED"
export ZV_BENCH_KEY_BURST="$KEY_BURST"
python scripts/usability_bench.py \
  --mcp-url http://127.0.0.1:18091 \
  --domain-a alpha \
  --domain-b beta
```

PowerShell:

```powershell
$env:ZV_BENCH_KEY_SINGLE = $env:KEY_SINGLE
$env:ZV_BENCH_KEY_MULTI = $env:KEY_MULTI
$env:ZV_BENCH_KEY_REVOKED = $env:KEY_REVOKED
$env:ZV_BENCH_KEY_BURST = $env:KEY_BURST
python scripts/usability_bench.py `
  --mcp-url http://127.0.0.1:18091 `
  --domain-a alpha `
  --domain-b beta
```

Também aceita `--keys-file` (JSON com `single`/`multi`/`revoked`/`burst`) ou `--keys-stdin`. `--domain-a` e `--domain-b` passam pela mesma regex de escopo do servidor. Não cole Bearer real em documentação, log ou linha de comando.

## Testes

Linux / WSL:

```bash
pip install ".[dev]"
ruff check server.py write_auth.py storage.py admin.py db.py postgres_store.py migrate.py vault_io.py api_keys.py oidc_auth.py telemetry.py scripts/usability_bench.py mcp-rag-public/gate/gate.py tests
pytest -q
docker build -t zidsvault-mcp-rag-memory:local .
```

Os testes de filesystem não exigem banco. Os testes Postgres precisam de `DATABASE_URL` e das migrações aplicadas pelo próprio teste:

Linux / WSL:

```bash
export DATABASE_URL='postgresql://zidsvault:REPLACE_WITH_DB_PASSWORD@127.0.0.1:5432/zidsvault'
pytest -q tests/test_postgres.py tests/test_lote3_postgres.py tests/test_lote5_postgres.py
```

## Vault

Abra `vault/` no Obsidian se quiser editar notas à mão. O container monta essa pasta em `/vault`.
