---
tags:
  - rea-memory
  - index
  - template
domain: root
type: index
---

# RAG_Memory — índice do vault

Estrutura do RAG isolado. Sem notas de contexto preenchidas.

## O que fica aqui

- [[AGENT_REA_MODE|Protocolo REA-Mode]]
- [[Templates/Nota de Conhecimento|Template de nota]]
- [[Dominios/_template/DOMAIN|Pasta `_template`]] — copie para criar um domínio. O servidor recusa esse nome.

## Como criar um domínio

1. Copie `Dominios/_template/` para `Dominios/<novo_dominio>/` (letras, números, `-`, `_` e `.` entre segmentos).
2. Atualize `DOMAIN.md`.
3. Se usar `MCP_DOMAIN_TOKENS_JSON`, acrescente o domínio e o token e recarregue o serviço.
