# Security Policy

## Reporting a vulnerability

Report suspected vulnerabilities privately. Do not open a public GitHub issue
for a security report.

Use GitHub's private vulnerability reporting for this repository when it is
available (**Security → Report a vulnerability**). If that channel is not
available, contact the repository owner through GitHub and include:

- a short description of the issue
- steps to reproduce
- affected component (MCP server, admin UI, public gate, deploy configs)
- impact you observed

Please do not include live tokens, `.env` contents, vault notes, or other
secrets in the report.

## Secrets and vault data

Never commit:

- `.env` or other local environment files with real values
- Bearer tokens, API keys, OIDC client secrets, or database passwords
- real vault notes, domain folders, or exports of vault content

`.env.example` and deploy examples contain `REPLACE_WITH_*` placeholders only.
Those placeholders are refused as MCP Bearer tokens. Keep runtime state,
backups, dumps, and local `secrets/` out of git.

If a secret was committed, rotate it immediately and treat the git history as
exposed.
