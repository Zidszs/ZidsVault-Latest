# Terraform do ZidsVault

Módulo cloud-agnostic: providers `kubernetes` e `helm` instalam o chart
`deploy/helm/zidsvault` em qualquer cluster. Não há provider AWS, GCP ou Azure.

O Postgres fica fora deste módulo. Use um serviço gerenciado e grave só a URL no
Secret do cluster:

- Amazon RDS for PostgreSQL
- Google Cloud SQL for PostgreSQL
- Azure Database for PostgreSQL Flexible Server
- Postgres no próprio cluster ou em outra VM

Requisitos do banco: PostgreSQL 16+, extensão `ltree`, e um usuário que consiga
aplicar as migrações (`CREATE EXTENSION ltree` na primeira vez, ou a extensão
já criada pelo administrador). Papéis de exemplo: `deploy/sql/roles.sql`
(`zidsvault_owner` para DDL, `zidsvault_app` para DML).

A API não executa DDL. O chart aplica `zidsvault-migrate` no hook de install/upgrade.

## Ligar em qualquer cluster

1. Tenha um kubeconfig válido para o cluster.
2. Crie o Secret `zidsvault-secrets` com `database-url` (runtime), `database-url-migrate` (DDL) e `oidc-client-secret` se OIDC estiver ligado.
3. Ajuste `values-prod.example.yaml` com hosts `example.local` trocados pelos seus.
4. Aplique o exemplo:

```bash
cd deploy/terraform/examples/basic
terraform init
terraform apply \
  -var="kubeconfig_path=$HOME/.kube/config"
```

O exemplo usa `examples/basic/main.tf` e o overlay `values-prod.example.yaml`, que liga `oidcEnabled=true`.
O chart recusa OIDC desligado. Sem credencial de nuvem: `terraform fmt -check` e `terraform validate`.

Os limites de taxa e concorrência do Lote 3 são em memória por réplica. Veja o README do chart.
