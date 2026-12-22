# Chart Helm do ZidsVault

Instala o MCP e a gestão como Deployments sem estado. O Postgres fica fora do chart
(serviço gerenciado ou outro release). A API não executa DDL: o Job `zidsvault-migrate`
roda como hook `pre-install` / `pre-upgrade` quando `migrate.hook=true`.

## Limites do Lote 3

Os limites de taxa e concorrência do Lote 3 ficam **em memória em cada réplica**.
Eles não são compartilhados entre pods. Aumentar `replicaCount` multiplica o teto
efetivo por chave ou por `sub` OIDC, até existir um limitador compartilhado.

Escrita MCP em produção Postgres permanece fail-closed até existir um armazenamento
de escrita compartilhado. O MCP não monta `write-tokens.json` local.

## Segredos

`values.yaml` não contém DSN, senha nem token. Crie o Secret apontado por `existingSecret`:

```bash
kubectl create secret generic zidsvault-secrets \
  --from-literal=database-url='postgresql://zidsvault_app:REPLACE_WITH_APP_DB_PASSWORD@postgres.example.local:5432/zidsvault' \
  --from-literal=database-url-migrate='postgresql://zidsvault_owner:REPLACE_WITH_OWNER_DB_PASSWORD@postgres.example.local:5432/zidsvault' \
  --from-literal=oidc-client-secret='REPLACE_WITH_OIDC_CLIENT_SECRET'
```

`secretKeys.databaseUrl` alimenta MCP e gestão. `secretKeys.databaseUrlMigrate` alimenta
só o Job de migração. Use papéis distintos: `zidsvault_owner` (DDL) e `zidsvault_app` (DML).
O exemplo sanitizado está em `deploy/sql/roles.sql`.
Opcional: `mcp-domain-tokens-json` e `mcp-auth-token`.

## Instalar

```bash
helm lint deploy/helm/zidsvault
helm template zidsvault deploy/helm/zidsvault -f deploy/helm/zidsvault/values-prod.example.yaml
helm upgrade --install zidsvault deploy/helm/zidsvault \
  -f deploy/helm/zidsvault/values-prod.example.yaml \
  --namespace zidsvault --create-namespace
```

O chart recusa `config.oidcEnabled` diferente de `true`. A gestão em Kubernetes é só SSO.
`OIDC_MCP_AUDIENCE` precisa ser diferente da audience da gestão. Use `ADMIN_PUBLIC_URL` em `https://`.

## Ingress

`ingress.enabled=true` sem `ingress.tls` falha no template, salvo `ingress.allowInsecure=true`.
O overlay de produção liga TLS e cert-manager. Anotações úteis:

- `nginx.ingress.kubernetes.io/force-ssl-redirect: "true"`
- `nginx.ingress.kubernetes.io/whitelist-source-range` com os CIDRs permitidos

## NetworkPolicy

Opcional e segmentada por componente:

- Gestão: entrada só do namespace do Ingress controller; saída para DNS `kube-dns`, MCP na porta 8090, Postgres e IdP.
- MCP: entrada do Ingress controller e da gestão; saída para DNS, Postgres e IdP.
- Migrate: sem entrada; saída para DNS e Postgres.

Com `networkPolicy.enabled=true`, `ingressNamespace` é obrigatório. Com OIDC ligado,
`idpCidrs` vazio falha no template. Os CIDRs de `values-prod.example.yaml` são
documentação TEST-NET; troque pelos da sua rede.
