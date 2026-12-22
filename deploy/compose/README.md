# Compose de produção

Este diretório sobe Postgres 16, migração explícita, MCP, gestão e Caddy com TLS.
O caminho localhost continua em `compose.yaml` e `windows/`.

1. Copie `.env.prod.example` para `.env.prod` e troque os placeholders. As senhas em `ZIDSVAULT_OWNER_PASSWORD` e `ZIDSVAULT_APP_PASSWORD` devem coincidir com `DATABASE_URL_MIGRATE` e `DATABASE_URL`.
2. Produção exige `OIDC_ENABLED=true`. A gestão é só SSO; não há token local.
3. `OIDC_MCP_AUDIENCE` precisa ser diferente da audience da gestão.
4. A API não executa DDL. No primeiro `up`, `zidsvault-roles` aplica `deploy/sql/roles.sql` na rede interna. `zidsvault-migrate` aplica o schema com `DATABASE_URL_MIGRATE`. `zidsvault-grants` reaplica os GRANT. Não é necessário `psql` no host.
5. A porta 5432 não é publicada. Só o proxy publica 80/443.
6. Postgres fica só na rede `internal`. MCP e gestão também entram na rede `egress` para alcançar o IdP (JWKS/OIDC).
7. Use papéis distintos: `zidsvault_owner` para migração (DDL) e `zidsvault_app` para runtime (DML). O exemplo sanitizado está em `deploy/sql/roles.sql`. Prefira `DATABASE_URL_FILE` / `DATABASE_URL_MIGRATE_FILE` / `OIDC_CLIENT_SECRET_FILE` ou Docker secrets em `/run/secrets/...`.
8. Escrita MCP em produção Postgres permanece fail-closed até existir um armazenamento de escrita compartilhado.

```bash
cp deploy/compose/.env.prod.example deploy/compose/.env.prod
# Troque cada REPLACE_WITH_* antes do primeiro up.
docker compose -f deploy/compose/compose.prod.yaml --env-file deploy/compose/.env.prod up -d --build
```

O Caddy usa ACME HTTPS por padrão, limita o corpo a 2MB e encaminha SSE sem timeout curto de leitura.
Em laboratório sem DNS público, descomente `tls internal` no Caddyfile.
Hosts de exemplo: `vault.example.local` e `mcp.example.local`.
