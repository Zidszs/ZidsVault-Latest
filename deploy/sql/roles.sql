-- Example production roles. Replace every REPLACE_WITH_* placeholder before running.
-- Apply as a Postgres administrator. Do not commit real passwords.
-- Database name below matches POSTGRES_DB=zidsvault in the production example.
-- Production Compose applies this file automatically (zidsvault-roles before migrate,
-- zidsvault-grants after). Host psql is not required. Manual apply remains supported.

-- Administrator creates the extension once. Roles below do not need superuser.
CREATE EXTENSION IF NOT EXISTS ltree;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zidsvault_owner') THEN
    CREATE ROLE zidsvault_owner LOGIN PASSWORD 'REPLACE_WITH_OWNER_DB_PASSWORD';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zidsvault_app') THEN
    CREATE ROLE zidsvault_app LOGIN PASSWORD 'REPLACE_WITH_APP_DB_PASSWORD';
  END IF;
END
$$;

ALTER ROLE zidsvault_owner LOGIN PASSWORD 'REPLACE_WITH_OWNER_DB_PASSWORD';
ALTER ROLE zidsvault_app LOGIN PASSWORD 'REPLACE_WITH_APP_DB_PASSWORD';

GRANT CONNECT ON DATABASE zidsvault TO zidsvault_owner, zidsvault_app;

-- DDL / migrations
GRANT USAGE, CREATE ON SCHEMA public TO zidsvault_owner;

-- Runtime DML only
GRANT USAGE ON SCHEMA public TO zidsvault_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO zidsvault_app;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO zidsvault_app;
-- After 0003_telemetry: DML only on the new table/sequence. No DDL for zidsvault_app.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'mcp_call_events'
  ) THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE mcp_call_events TO zidsvault_app;
    GRANT USAGE, SELECT, UPDATE ON SEQUENCE mcp_call_events_id_seq TO zidsvault_app;
  END IF;
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'api_keys' AND column_name = 'last_used_at'
  ) THEN
    GRANT UPDATE (last_used_at) ON TABLE api_keys TO zidsvault_app;
  END IF;
END
$$;

-- Future objects created by zidsvault_owner inherit the same DML grants.
ALTER DEFAULT PRIVILEGES FOR ROLE zidsvault_owner IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO zidsvault_app;
ALTER DEFAULT PRIVILEGES FOR ROLE zidsvault_owner IN SCHEMA public
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO zidsvault_app;
