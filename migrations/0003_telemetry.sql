-- MCP call telemetry and per-key last_used_at. Applied only by zidsvault-migrate.

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS mcp_call_events (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ NOT NULL DEFAULT now(),
    tool TEXT NOT NULL DEFAULT 'mcp',
    key_id TEXT,
    domain TEXT,
    status INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    result TEXT NOT NULL DEFAULT 'unknown'
);

CREATE INDEX IF NOT EXISTS mcp_call_events_ts_idx ON mcp_call_events (ts DESC);
CREATE INDEX IF NOT EXISTS mcp_call_events_key_idx ON mcp_call_events (key_id, ts DESC);
CREATE INDEX IF NOT EXISTS mcp_call_events_domain_idx ON mcp_call_events (domain, ts DESC);
