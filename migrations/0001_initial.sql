-- Initial schema for PostgresDocumentStore.
-- Applied only by the dedicated migrate CLI. The server never runs this file.

CREATE EXTENSION IF NOT EXISTS ltree;

CREATE TABLE IF NOT EXISTS scopes (
    id TEXT PRIMARY KEY,
    path LTREE NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT scopes_id_matches_path CHECK (id = path::text),
    CONSTRAINT scopes_depth_positive CHECK (nlevel(path) >= 1)
);

CREATE INDEX IF NOT EXISTS scopes_path_gist ON scopes USING GIST (path);

CREATE TABLE IF NOT EXISTS documents (
    id BIGSERIAL PRIMARY KEY,
    scope_id TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    folder TEXT NOT NULL,
    content TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    search_vector tsvector GENERATED ALWAYS AS (
        to_tsvector('portuguese', coalesce(content, ''))
        || to_tsvector('simple', coalesce(content, ''))
    ) STORED,
    CONSTRAINT documents_scope_path_unique UNIQUE (scope_id, rel_path),
    CONSTRAINT documents_version_positive CHECK (version >= 1)
);

CREATE INDEX IF NOT EXISTS documents_search_gin ON documents USING GIN (search_vector);
CREATE INDEX IF NOT EXISTS documents_scope_folder_idx ON documents (scope_id, folder);

CREATE TABLE IF NOT EXISTS document_versions (
    id BIGSERIAL PRIMARY KEY,
    scope_id TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    rel_path TEXT NOT NULL,
    version INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT document_versions_unique UNIQUE (scope_id, rel_path, version)
);

CREATE INDEX IF NOT EXISTS document_versions_lookup
    ON document_versions (scope_id, rel_path, version);
