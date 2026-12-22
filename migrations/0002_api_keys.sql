-- Scope-group API keys. Applied only by zidsvault-migrate. Never on server boot.
-- Stores SHA-256 hex of the bearer. Raw tokens are never persisted.

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    key_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT api_keys_hash_sha256 CHECK (key_hash ~ '^[0-9a-f]{64}$')
);

CREATE TABLE IF NOT EXISTS api_key_scopes (
    key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
    scope_id TEXT NOT NULL,
    PRIMARY KEY (key_id, scope_id)
);

CREATE INDEX IF NOT EXISTS api_key_scopes_scope_idx ON api_key_scopes (scope_id);
