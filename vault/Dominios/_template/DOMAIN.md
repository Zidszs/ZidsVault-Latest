---
tags:
  - domain
  - template
domain: "{{domain}}"
type: domain-manifest
---

# Domínio: `{{domain}}`

- **Identificador (`domain_id`):** `{{domain}}`
- **Pastas:** `Contextos/` e `Conhecimento/`
- **Base documental (`[Vault/Doc]`):** [[Conhecimento/00 - Base de Conhecimento|00 - Base de Conhecimento]]
- **Protocolo aplicável:** [[../../AGENT_REA_MODE|AGENT_REA_MODE]]

## Escopo
Descreva aqui o escopo específico deste domínio isolado.

## Regras de Isolamento
1. Todas as leituras, buscas e gravações do agente neste domínio ficam restritas a `vault/Dominios/{{domain}}/`.
2. É proibido acessar, cruzar ou vazar dados de outros domínios.
3. Nunca armazene segredos, senhas, tokens ou dados pessoais desnecessários.
